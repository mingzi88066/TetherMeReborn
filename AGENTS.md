# 构建说明（本机 Apelin 工作区）

由 `apelin_project_build` 运行 `apelin/build.sh`（声明在 `apelin-project.json` 的 `external` 里），产出唯一一个 deb。
不要用 Theos（本机没有，也不要装）。源码本来就是纯 Objective-C/C++（MSHookFunction，无 Logos）。

## 脚本做了什么
1. 生成链接桩：SDK（iphoneos27.0）自带的 `.tbd` 带 `arm64e.x1-ios`，本机 ld（ld64-951）不认识会把整个文件丢弃。
   脚本把 `libSystem`、`libobjc.A`、`CoreFoundation`、`Foundation`、`SystemConfiguration` 的 tbd 里该 triple 去掉，放进 `$TMPDIR` 的暂存目录。
2. 编译：`-arch arm64e`（roothide）/ `arm64 + arm64e`（rootless），`lipo` 合并。
   - 不用 `-fmodules`：SDK 的 modulemap 与本机 clang 16 不兼容。
   - 不用 `-fobjc-arc`：源码是 MRC 风格，SDK 的 `xpc_release` 是宏，ARC 下报错。
   - 链接用 `-nostdlib -lSystem -lobjc -L<桩目录>`，`-F` 只经 `-Wl,` 传给链接器（`-F` 同时影响头文件查找会出问题）。
3. `ldid -S` 签名；`nm -u` 断言无 `__Z` 未解析符号。
4. 布局：`Library/MobileSubstrate/DynamicLibraries/TetherMeReborn.{dylib,plist}`、`Library/PreferenceLoader/Preferences/`、`usr/bin/toggletether`；control 来自仓库 `control`，Architecture 用 `$APELIN_ARCHITECTURE`。

## 关键修复
`Tweak.mm` 与 `tool/toggletether.m` 顶部手写的裸 `extern` xpc/sysctl 声明在 C++ 下会被修饰（`__Z11xpc_releasePv`），
已改成 `#import <xpc/xpc.h>`、`#import <sys/sysctl.h>`，并给 `Tweak.mm` 的 `environ` 加 `extern "C"`。

## 1.13.0：安全模式/黑屏的真正原因（已修）
1. **悬空指针**：`TMRProcTag()` / `TMRLogPaths()` 把 `stringWithFormat`、`@[...]` 这类自释放对象存进 static
   （MRC 下没有 ARC 的强引用），autorelease 池倒掉后就是野指针，下一次 `TMRLOG` 格式化 `%@` 直接崩。
   实测 chronod 每 10 秒崩一次、ReportCrash 被反复拉起。→ 存 static 一律 `retain`。
2. **dyld 锁里挂函数**：`_dyld_register_func_for_add_image` 的回调是在 dyld 锁里跑的，原来直接在回调里
   `dlopen`/`dlsym`/`MSHookFunction`，会重入 dyld。→ 回调只翻标志位，挂钩全部 `dispatch_async` 到
   自己的串行队列 `TMRHookQueue()`。
3. **注入瞬间做 I/O**：constructor 里写沙盒文件 + 同步 cfprefsd，等于给看门狗递刀子（12:57 那次 SpringBoard
   卡在 jbserver 的 trust XPC 上被判死机，ellekit 随即写了 `/var/mobile/.eksafemode` 进安全模式）。
   → 注入阶段只 `NSLog`，文件/偏好两路延迟 2 秒（`TMREnableFileLogging()`）再把缓冲补写出去。
4. **roothide 注入比过滤器宽松**：实测 ReportCrash、chronod 这类不在 plist 里的进程也会被注入。
   → constructor 第一件事按进程名/包名过白名单 `TMRProcessIsTarget()`，不是目标进程立刻返回、不打日志。

## 本机怎么验证
1. `apelin_project_build`（脚本产出唯一 deb）。
2. `apelin_package_install`。
3. SpringBoard 里的插件要 respring 才生效：`apelin_device_respring`。
   CommCenter / misd 只在自己重启后才加载，respring 不会重启它们。
4. 证据只认日志文件：
   - 真实根：`/rootfs/var/mobile/Library/Logs/TetherMeReborn.log`（SpringBoard/Preferences 能写这里）
   - `/rootfs/var/mobile/Media/TetherMeReborn.log`（权限够的进程会写这里，超过 512KB 会被自动删掉重开）
   `apelin_package_confirm_loaded` 找的是 `ApelinLoaded <buildID>` 这种标记行，本工作区的 dylib 没有，
   所以它永远报 loaded:false，别用它的 filter/loaded 判断。
5. 进了安全模式 = ellekit 写了标记文件 `/var/mobile/.eksafemode`（在 jbroot 的 var/mobile 里）。
   删掉这个空文件再 respring 就退出；删之前要用户明确同意。
   注意它和 CCSupport 那类崩溃无关：`SpringBoard-2026-12-08-005459.ips` 那次是
   `ControlCenterUI / CCSupport` 的 `setValue:forKey:` 抛异常，不是本插件。

## 热点侧实测（iOS 17.0.2 + roothide，2026-12-08）

### misd 的 PF 事务长什么样
`misd`（`com.apple.MobileInternetSharing`，`/usr/libexec/misd`）通过 PacketFilter 框架
的 `PFUserBeginRules / PFUserAddRule / PFUserCommitRules` 装规则。**所有字段都是
`XPC_TYPE_UINT64`**，用 `xpc_dictionary_get_int64` 读会得到 0——必须用
`xpc_dictionary_get_uint64`（改写逻辑一开始就是被这个坑废掉的）。

IPv4 那组（transaction id 的第一个参数、第二参数 0）里，NAT 规则是：

```
action     = 4
interface  = "pdp_ip0"
nat-rdr-address { address-dyninterface = "pdp_ip0:0", address-lowPort = 32768, … }
from            { address-number = "172.20.10.1/28" }
```

还有 `action = 2` 的 scrub（pdp_ip0 / bridge100）、`action = 5` 的 DHCP、
`action = 8` 的端口转发、`action = 0` 的 pass。IPv6 那组（第二参数 1）只有
family 30 的 pass 规则（interface=bridge100，有的带 `rtableid`）。

### 试过但**不通**的两条路（都已默认关闭，留作开关）
1. `pfBlockRules`：整组丢弃 misd 的 pf 事务 → misd 直接放弃这次热点启动：
   netrb 报 1023 但 `bridge100` 不出现，客户端连不上；之后连
   `SetGlobalServiceState(1022)` 都会卡死在 XPC 里，设置页闪退（看门狗杀进程，
   没有崩溃报告）。**绝对不要再默认打开。**
2. `rewriteNat`：把 NAT 规则的 `interface` / `address-dyninterface` 改成 `utunN`
   → 改写确实生效（日志 `NAT 规则已改写：pdp_ip0 → utun5`），热点也能正常起来，
   但客户端连 IPv4 都不通，Shadowrocket 的连接列表里一条都没有：转发进 TUN 的包
   没被 VPN 处理。所以默认关闭。

### 其它踩到的坑
- **不要在热点开着的时候重启 misd**：misd 就是 netrb 的服务端，杀掉后 bridge 消失、
  状态卡在 1023，只能重启手机恢复。正确顺序是：关热点 → 重启 misd → 开热点。
- iPhone 开着 Wi-Fi 关联时开热点，`bridge100` 有可能建不起来；关掉 Wi-Fi 再开就正常。
- misd 里 `getifaddrs`/`sysctl` 可能被沙盒挡住，找不到隧道名；兜底是让
  SpringBoard / 设置进程把 `lastTunnel` 写进偏好域，misd 读它
  （`TMRCacheTunnelPref` / `TMRTunnelForRewrite`）。
- 这台机器上**没有 pfctl、也没有 netstat**（`/sbin/pfctl` 不存在），
  只能通过 netrb 的事务接口动规则，别指望命令行兜底。
- 客户端「自动走代理」做不到：DHCP `option 252`（WPAD）只有对方手动开了
  「自动代理」才会读，iOS / Android 默认都是关的。
