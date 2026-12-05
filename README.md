# TetherMe Reborn

TetherMe（`net.tetherme.tetherme8` 2.1.1，作者 Sam Bingner）的现代重实现：**iOS 15–17 / roothide（隐根）与 rootless（无根）越狱**，重新打开被运营商屏蔽的「个人热点」，把共享出口改到手机的上网 APN 或已连接的 VPN，并保留原版的核心行为——用手机自身的 APN 承载共享流量。

> 原版 2015 年最后更新，二进制为 32/64 位通用库，已无法在 iOS 17 上加载（arm64e 指针认证、无根/隐根路径、CommCenter 架构变化）。本仓库不是搬运原二进制，而是按逆向结论重写实现。
>
> 原版逐条反汇编记录见 **[docs/reverse-2.1.1.md](docs/reverse-2.1.1.md)**（`toggleTether` 六个函数的完整还原、注入范围、上联字典的六个键、设置面板的 `MISManager` / `_shareFrom`）。

## 1.10.0：加一个不依赖注入的守护进程

1.9.0 的 hook 要成立，前提是 tweak 能注进 **misd**。隐根环境下系统守护进程的注入经常静默失败——那时所有 hook 都不存在，日志里连一行都不会有，看起来就跟"改了没用"一模一样。

1.10.0 补了一条完全不依赖注入的路：

- 装一个 LaunchDaemon（`com.tmr.tethermereborn.daemon`），以 root 拉起 `toggletether daemon`；
- 每 1–3 秒检查：热点内部接口在不在、默认路由是不是走隧道；
- 一旦发现 `com.apple.internet-sharing/base_v4` 这个 anchor 里还留着 `pdp_ip0` 或 `rtable`，就用我们的规则整体覆盖：

```
scrub on bridge100 all no-df max-mss 1410 fragment reassemble
nat on utun7 inet from 172.20.10.0/28 to any -> 198.18.0.1
pass on bridge100 all flags any keep state
pass on utun7 all flags keep state
```

没有 `rtable 2`，客户端流量就在主表里查路由，默认路由是隧道就进隧道。

- 日志写到 **`/var/mobile/Media/TetherMeReborn-daemon.log`**——「文件」App 里「我的 iPhone」直接能打开，不用 Filza；
- `toggletether diag` 新增 `[守护进程]` 段，直接把这 25 行日志打出来；
- 安装脚本会把 jbroot 的真实路径写进 launchd plist（隐根下 `/usr/bin` 是重定向后的虚拟路径，launchd 按字面量找不到）。

这一版之后，定位问题不再靠猜：打开「文件」App 看那两个 `.log`，第一行就会写清楚是"没注入"还是"注入了但路由不对"。

---

## 1.9.0：找到真正的堵点了——`rtable 2`

前面 1.2～1.8 全都没用，因为漏了一个东西。misd 每次开热点，都会用 PacketFilter.framework 的事务接口往 `com.apple.internet-sharing/base_v4` 装一组规则，其中两条是：

```
nat on pdp_ip0 inet from 172.20.10.0/28 to any -> (pdp_ip0:0)
pass on bridge100 all flags any keep state rtable 2
```

第二条就是死结：**它把热点客户端的流量锁进路由表 2**。VPN 的默认路由写在主表（rtable 0），所以不管把 `extName` 换成 `utunN`，还是另加 `nat on utunN`、`route-to`，包都不会进隧道——它根本不在那张表里查路由。

1.9.0 的做法：**把 misd 的 pf 事务整个拦掉**。

```c
extern int64_t PFUserBeginRules(int64_t);
extern int64_t PFUserCommitRules(int64_t, int64_t, int64_t, int64_t);
extern int64_t PFUserAddRule(int64_t, int64_t, xpc_object_t);
```

三个函数都返回 1（成功），不转发给原函数。misd 以为规则装好了，内核里其实一条都没有。anchor 空掉之后，客户端流量回落到主路由表——VPN 全代理时主表默认路由就是 `utunN`，包自然进隧道，回程也按 bridge100 直连网段回来。**不需要改 extName，也不需要自己加 NAT**。

只在「主路由表默认路由确实落在隧道上」时才拦。VPN 若是分应用/分域名模式（默认路由还是 `pdp_ip0`），拦了会既没 NAT 也不进隧道，热点直接断——这种情况一律放行，让蜂窝 NAT 照常工作。

1.9.0 同时把 `extName` 改写关掉了（`netrbRewrite=false`），避免 netrb 内部状态和实际转发路径打架；1.8.0 的 pf `route-to` 兜底降级为手动开关（`pfFallback=false`）。

> 思路来自 **[AnAgTeam/VPNShare](https://github.com/AnAgTeam/VPNShare/)**（MIT），作者在 RootHide 上验证过同样的问题。这边按其 hook 点重写并接进 TetherMe Reborn 的开关/诊断体系。

---

## 1.8.0：pf route-to（已降级为备用）

1.7.0 只把 `extName` 换成隧道，`interfaceParam` 原样透传——这条路要成立，前提是 netrb 认这件事并且愿意把它的 `nat on pdp_ip0` 让出来。实测不成立：热点照旧从蜂窝出去。

所以 1.8.0 加了一层**不依赖 netrb 判断**的兜底：

```
pass in quick on bridge100 inet from 172.20.10.0/28 to !172.20.10.0/28 \
    route-to (utun7 198.18.0.1) nat-to 198.18.0.1 keep state
```

`route-to` 在**内核转发路径**上直接把出口钉到隧道，`nat-to` 同时把源地址换成隧道本端；netrb 之后怎么刷新它自己的 anchor 都盖不掉这条规则。anchor 用 `com.apple.tmr`——iOS 的 `/etc/pf.conf` 里有 `nat-anchor "com.apple.*"` / `anchor "com.apple.*"`，通配匹配，不用改 `pf.conf` 就能被求值。

- 热点打开后延迟 3 秒（等 netrb 建完 bridge100 和 DHCP）再加载规则，延迟里重新解析一次隧道，避免这期间 VPN 重连换了 `utunN`；
- 关热点（1022）自动 `pfctl -a com.apple.tmr -F all` 清掉，不留残局；
- 内网池不写死，从 `172.20.10.0/28` 的接口现算；
- 设置面板新增「内核转发兜底（pf）」开关（默认开）。**万一热点客户端上不了网，把它关掉可以立刻恢复原状**——这条规则的唯一代价是：隧道不通时会连带热点也不通。

命令行：

```bash
toggletether pf            # 立刻按当前隧道加载兜底规则
toggletether pf show       # 看我们的 anchor 和 netrb 的 anchor 各有哪些规则
toggletether pf off        # 清掉
```

`diag` 里也新增了 `[pf 兜底规则]` 段，直接把两边 anchor 的实际内容打出来，不用再猜。

---

## 1.7.0：找到 StartService 一直失败的原因了

对着 iOS 17.6.1 的 Netrb 反编译（[docs/netrb-ios17.md](docs/netrb-ios17.md)）逐条核对参数校验，1.5/1.6 的 `StartService` 从来就不可能成功：

| 服务端校验 | 我们传的 | 结果 |
| --- | --- | --- |
| `interfaceParam` 必须含 `DeviceType`（< 7） | 只给了 `InterfaceName` + `NetworkMask` | `device type is incorrect`，直接拒 |
| 非 AUTH 类型还必须含有效的 `InterfaceName` | 有 | 过 |
| `natType` 缺省时 201→500，要求 NAT66 参数 | 没传 | 即使过了上一关也会挂 |
| 一个 client 只能 `start` 一次 | 开关后又重指 | `client already started a service` |

更关键的认知纠正：**`interfaceParam` 描述的是「共享侧（内部）接口」**——`DeviceType`、`StartAddress`/`EndAddress`（172.20.10.x 的 DHCP 池）、`NetworkMask`、`NatType`，**不是上联**。上联是 `extName`。

所以 1.7.0 只做一件事：系统调 `StartService(client, "pdp_ip0", 200, 300, param)` 时，把 `extName` 换成 `utunN`，`param` 一个字不动；隧道被拒就立刻用原 `extName` 重调，保证热点不会起不来。事后重指整段删掉（不可能成功）。

## 1.6.0：按原版的做法改上联，并让它可证伪

反汇编原版的 `toggleTether` 后确认：`SetGlobalServiceState` 调用点只有 `x0=client`、`w1=state`，`x2` 从未被写——两个参数，实锤。改上联只能是 `StartService`。1.6.0 修正两处：

1. **不要另造字典**：系统拉起热点时会传一份完整 `interfaceParam`（含 `startAddress` / `endAddress` 的 DHCP 池），现在在这份字典的副本上只换 `interfaceName` / `networkMask`，地址池原样保留——这正是原版那六个键（`interfaceName` / `interfaceAddress` / `interfaceMask` / `networkMask` / `startAddress` / `endAddress`）的用法。
2. **要能证伪**：`StartService` 返回 `true` 只代表调用没被拒。新增 `_NETRBClientGetExtName` 校验，每次改写后打印「netrb 当前外部接口」；`toggletether diag` 里也多了一段 `[netrb 实际外部接口]`。

## 1.5.0：推翻重来——netrb 根本不收字典

对着 `NETRB` 私有头（[dlevi309/NETRB.h](https://gist.github.com/dlevi309/a977b3a6ab4e8b7b66d0343bd9936252)）核对签名，1.2–1.4 的方向是错的：

```c
bool _NETRBClientSetGlobalServiceState(NETRBClientRef client, netrbState state);   /* 只有两个参数 */
bool _NETRBClientStartService(NETRBClientRef client, netrbIfName extName,
                              netrbOpMode opMode, netrbBridgeType bridgeType,
                              xpc_object_t interfaceParam);                        /* 上联在这里指定 */
```

- **`SetGlobalServiceState` 只负责开关**（1023 开 / 1022 关），**没有任何字典参数**。之前几版把第三个参数当 `CFDictionary` 去 `CFGetTypeID`，读到的是寄存器里的残留值——改什么都没用，运气不好还会把设置进程直接搞崩。
- **上联只能在 `StartService` 的 `extName`（`char[16]`）里给**，`interfaceParam` 是 xpc 字典，键名由 Netrb 导出的 `netrbClientInterfaceName` / `netrbClientInterfaceNetworkMask` 等全局变量给出（`dlsym` 取变量再解引用），手写 `interfaceName` 那套是 2015 年的写法。

所以 1.5.0 的做法是：

1. 钩 `SetGlobalServiceState`（两参数），`state == 1023` 且开着「热点走 VPN」时，紧接着调 `StartService(client, "utun7", 201, 300, param)` 把上联重指到隧道；
2. 同时钩 `StartService` 本身：系统自己拉起热点时，直接把 `extName` 换成隧道，省掉事后重指；
3. `interfaceParam` 只填接口名和掩码，起止地址留给 netrb 自己算，填错反而会把热点弄坏；
4. 全部失败也只是保持原上联（蜂窝），不会把热点弄挂。

---

## 1.4.x 修了什么（已作废的方向）

上一版（1.3.1）现场诊断拿到了关键数据：手机上有 `utun7 198.18.0.1/24`（Shadowrocket 的 TUN），工具也选对了接口，热点状态 1023，但**客户端流量依旧走蜂窝**。对着 `diag` 输出逐行比对，问题不是“改写失败”，而是**根本没改写**：

1. `diag` 里 `sourceInterface = (未设置)`、`overrideSource = NO` —— 改写逻辑被两个开关挡在门外：要先在面板拨「改写共享上联」，再把来源选成 VPN，少一步就完全不生效，而且面板默认就是关的；
2. `[默认路由接口] 读不到`、`[插件日志]` 为空 —— 说明执行 `toggletether` 的终端是**沙盒 App**：读不到路由表、读不到 `/var/mobile`，所以从那台终端调 `netrb` 也是被拒的（之前几次 `restart utun4` 没反应就是这个原因）；
3. 日志只有文件一个出口，沙盒里看不到，等于没有诊断能力。

对应改动：

| 改动 | 说明 |
| --- | --- |
| 默认共享 VPN | 新增 `shareVPN`（默认 YES），不再需要两个开关；没有隧道时自动不动，热点照常走蜂窝 |
| 按值改写字典 | 不依赖键名，先认出字典里原上联再按值替换，兼容 iOS 16 改过的键名；同时打印**原始字典**，便于确认真实键名 |
| 只改上联侧 | `bridge*`/`ap*`/`en*` 这类共享侧接口名不再被误替换 |
| 日志偏好通道 | 每条日志同时镜像到偏好域 `lastLog`，沙盒终端也能通过 `diag` 读出来 |
| `toggletether fix` | 一键写入 `shareVPN=YES` + 来源 `vpn`，并提示改走设置里的开关 |
| 1.4.1：NULL 字典 | 调用方如果直接传 `NULL`（让 netrb 自选上联），自行合成一份隧道字典；netrb 一旦返回非 0 立即回退成原样调用，不会把热点弄挂 |

---

## 1. 原版逆向结论

### 1.1 包结构

| 文件 | 作用 |
| --- | --- |
| `Library/MobileSubstrate/DynamicLibraries/TetherMe.dylib` | 主逻辑（11.9 MB，armv7/armv7s/arm64/arm64e 四架构） |
| `TetherMe.plist` | 注入过滤器 |
| `Library/PreferenceBundles/TetherMe.bundle` | 设置面板（含 `WirelessModemController`、APN 选择） |
| `Library/PreferenceLoader/Preferences/TetherMe.plist` | 设置入口 |
| `usr/bin/toggleTether` | 命令行开关热点 |
| `Library/Application Support/CCToggles/...` | 老式 CCToggles 开关 |

注入过滤（决定了它必须"骗过"哪些进程）：

```
Bundles:     com.apple.framework.netrb, com.apple.Preferences, com.apple.springboard
Executables: BTServer, CommCenter, CommCenterClassic, misd, UserEventAgent
Mode:        Any
```

即：**CommCenter（运营商配置与权限判定）、misd（个人热点守护进程）、BTServer（蓝牙 PAN）、UserEventAgent（netrb 框架宿主）、Preferences（设置界面）、SpringBoard（状态栏）**。

### 1.2 主库的混淆

主 dylib 被控制流平坦化（CFF）处理，字符串全部加密：

* `__cstring` 只有 206 字节，`__objc_methname` 只有 109 字节，11.9 MB 里几乎看不到可读字符串；
* 每个函数入口都是一段 `cmp/b.eq` 状态机，典型 OLLVM 平坦化特征；
* 符号表只剩一个导出符号 `_extrainst`，其余全部 strip。

因此**无法逐函数 1:1 还原**。但残留的明文常量足以定位机制：

```
__cstring:
    interfaceName, interfaceAddress, interfaceMask,
    networkMask, startAddress, endAddress      ← netrb NAT/桥上联字典的键
    kCTCarrierEntitlementKeyVoWiFi
    kCTRegistrationDataConnectionServices      ← CoreTelephony 运营商权限/数据连接键
__objc:
    tmCTClientDataDelegate
      - tetheringStatus:
      - connectionStateChanged:connection:dataConnectionStatusInfo:   ← CoreTelephony 私有客户端回调
```

`interfaceName / interfaceAddress / networkMask / startAddress / endAddress` 正是 `NETRBClientSetGlobalServiceState()` 第三个参数（桥上联配置字典）的键名，说明原版是**直接改写 netrb 的全局共享状态**来启动/改写热点，而不是只改 UI。

### 1.3 `toggleTether` 的作用（未混淆，可完整反汇编）

```
WiFiManagerClientCreate
WiFiManagerClientGetMISDiscoveryState      → 判断当前是否 0x3FF
NETRBClientCreate
NETRBClientSetGlobalServiceState(client, 0x3FF / 0x3FE, NULL)   → 开/关热点
WiFiManagerClientSetMISDiscoveryState(mgr, on)                  → 同步 Wi-Fi 广播
```

`0x3FF = 1023`（on）、`0x3FE = 1022`（off）就是 `com.apple.MobileInternetSharing` 状态机里的 `MIS_ON / MIS_OFF`。这条路径在 iOS 17 上依然可用，本仓库的 `toggletether` 原样复刻了它。

### 1.4 原版功能集（来自设置面板与本地化字符串）

| 设置项 | 键 | 含义 |
| --- | --- | --- |
| Enable | `enabled` | 总开关 |
| Override Data Source | `setInt` | 改写共享上联接口 |
| Share From | `intName` | `pdp_ip0` / Wi-Fi / USB 以太网 / IKEv2 / IPSec·OpenVPN / L2TP·PPTP / 自动检测 VPN |
| Show Blue Bar | `blueBarEnabled` | 共享时状态栏蓝条 |
| Keep Broadcasting | `keepWiFi` | 无设备连接时仍保持 SSID 广播 |
| Share Over USB Only | `noWiFi` | 只走 USB/蓝牙，不广播 Wi-Fi |
| APN Selection | — | 跳转系统 `EDGESettings` 改 APN |

---

## 2. 本项目的实现

| 原版机制 | 本实现 | 位置 |
| --- | --- | --- |
| 骗过运营商权限判定（`AllowTethering`） | Hook `_CTServerConnectionCopyCarrierBundleValue` / `…WithDefault` / `…WithBundleInfo`，对返回的运营商字典注入 `AllowTethering = true`、`SupportsPersonalHotspot = true`，对布尔型 tether/hotspot 键强制 true | `Tweak.mm` |
| 共享走手机 APN | 对返回的 `apns` 数组，把所有 tethering APN 的 `apn/username/password` 改写为默认上网 APN | `Tweak.mm` |
| 改写上联接口（Share From） | Hook `_NETRBClientSetGlobalServiceState`，把字典里的 `interfaceName`（默认 `pdp_ip0`）替换为所选接口，并按 `getifaddrs()` 结果重算 `interfaceAddress/interfaceMask/networkMask` | `Tweak.mm` |
| 状态栏蓝条 | Hook `-[SBTelephonyManager _setIsNetworkTethering:withNumberOfDevices:]`；关闭时不显示，开启时若热点已运行（MIS State 1023）则强制显示 | `Tweak.mm` |
| 命令行开关 | `toggletether [on\|off\|status\|toggle]`，走 Netrb + MobileWiFi，与原版 `toggleTether` 一致 | `tool/toggletether.m` |
| 注入范围 | 与原版相同的 6 个目标（CommCenter / misd / BTServer / UserEventAgent / Preferences / SpringBoard）+ wifid | `TetherMeReborn.plist` |

补充的健壮性处理：

* CoreTelephony 与 Netrb 往往在 tweak 之后才加载，使用 `_dyld_register_func_for_add_image` 在镜像加载时补挂 hook；
* `MSHookFunction` 通过 `dlsym` 解析（ElleKit / libsubstrate 均可），没有则放弃并打日志，不影响进程启动；
* 所有 hook 失败都会写系统日志，方便定位。

---

## 3. VPN 共享（核心用途）

手机连上 VPN 后，让热点客户端直接走 VPN 出网——这是原版 TetherMe 最主要的用途。证据在它的本地化字符串里（`en.lproj/TetherMe.strings`）：

```
"IKEV2_VPN"          = "IKEv2 VPN";
"IPSEC_OPENVPN_VPN"  = "IPSec/OpenVPN VPN";
"L2TP_PPTP_VPN"      = "L2TP/PPTP VPN";
"AUTOVPN"            = "Auto-Detect Active VPN";
"VPN_NOTICE"         = "Be sure to connect to the VPN while not connected to a WiFi network or your connection will drop when you enable Hotspot.";
```

### 3.1 为什么热点默认不走 VPN

iOS 的个人热点由 netrb（MobileInternetSharing）把**上联接口** NAT 给 bridge100，这个上联默认写死为 `pdp_ip0`（蜂窝）。VPN 的 utun 接口虽然握着默认路由，却不在热点的 NAT 链上，所以客户端流量绕过 VPN 直接走蜂窝。

把 `NETRBClientSetGlobalServiceState()` 字典里的 `interfaceName` 换成隧道接口，NAT 出口就变成隧道，客户端流量随 VPN 一起被加密送出：

| VPN 类型 | 接口 |
| --- | --- |
| IKEv2、IPSec、OpenVPN、WireGuard | `utun0…utunN` |
| L2TP、PPTP | `ppp0` |

### 3.2 本实现的检测与改写

1. `TMRDefaultRouteInterface()` 读内核路由表（`sysctl NET_RT_DUMP`），看默认路由落在哪个接口——开了 VPN 时通常就是 `utunN`，这是"当前活跃 VPN"最可靠的判断；
2. 路由表拿不到时，枚举 `utun*`（已启用、有非回环 IPv4、取编号最大者），再退到 `ppp*`；
3. 热点被打开（`SetGlobalServiceState(1023)`）后，用 `StartService(client, extName, 201, 300, param)` 把**外部接口**指到隧道，`param` 的键名从 Netrb 导出的 `netrbClientInterfaceName` / `netrbClientInterfaceNetworkMask` 变量里取，不猜；
4. 同时钩住系统自己发起的 `StartService`，`extName` 是 `pdp_ip*` 时直接换成隧道；
5. `interfaceParam` 只给接口名和掩码，起止地址（内部 DHCP 池）交给 netrb，填错会破坏客户端分地址。

> 原版主库被控制流平坦化混淆，无法逐指令比对；但 `toggleTether` 是干净的，加上 Netrb 私有头的签名，机制已经确定：**开关走 `SetGlobalServiceState`，上联走 `StartService`**。1.2–1.4 版误以为上联藏在 `SetGlobalServiceState` 的字典里，方向是错的。

### 3.3 用法

1. **先连上 VPN**，再到「设置 → 个人热点」把它打开（默认就共享 VPN，没有额外开关要拨）；
2. 面板里的「共享来源」保持「VPN（自动检测）」即可；自动检测不准时再手动指定接口；
3. 换 VPN 或重连之后，把「个人热点」关一次再打开（utun 编号会变，旧的上联会失效）。

> 原版那句提示 `Be sure to connect to the VPN while not connected to a WiFi network` 说的就是这里：开热点会把 Wi-Fi 切成 AP 模式，**依赖 Wi-Fi 建立的 VPN 会断线重连**，utun 编号随之变化，原先改写好的上联就失效了。最稳的做法是用蜂窝网络建立 VPN（IKEv2 / OpenVPN over cellular），再开热点。

命令行：

```bash
toggletether fix               # 一键写入正确偏好（shareVPN=YES + 来源=vpn）
toggletether source            # 看当前上联设置
toggletether source vpn        # 自动检测 VPN
toggletether source utun3      # 指定接口（自动检测不准时用）
toggletether source default    # 回到蜂窝
toggletether diag              # 看接口、隧道、热点状态、插件日志
```

成功时日志（`[插件日志]` 段）会打印：

```
[TetherMeReborn] [TetherMeReborn](412) SetGlobalServiceState：state=1023
[TetherMeReborn] [TetherMeReborn](412) SetGlobalServiceState 返回 true
[TetherMeReborn] [TetherMeReborn](412) StartService 参数：{ InterfaceName = "utun7", NetworkMask = "255.255.255.0" }
[TetherMeReborn] [TetherMeReborn](412) StartService(utun7, 201, 300) → true
```

`StartService ... → true` 是判断"上联真的换了"的唯一硬指标；`→ false` 说明 netrb 拒绝了这次重指，热点会保持原来的蜂窝出口。

### 3.4 用 Shadowrocket / Clash 这类代理 App 时的注意点

这类 App 用的是 `NEPacketTunnelProvider`（一个 `utun` 隧道 + 用户态代理），和 IKEv2 那类内核 VPN 不是一回事：

- **隧道是真实的 utun 接口**，把热点上联指过去，包就会进到 App 里被处理，原理上成立；
- **但分流规则照旧生效**。默认配置里通常有 `GEOIP,CN,DIRECT` + `FINAL,PROXY`，所以访问国内站点看到的是运营商 IP，这不是没走隧道，而是被规则判成直连了。判断方法：把 Shadowrocket 的「全局路由」切到 **代理**，再从热点客户端访问 `https://ip.sb`，出口 IP 变成节点 IP 就说明链路通了。

排查顺序（每条都有对应日志/输出）：

| 现象 | 含义 | 处理 |
| --- | --- | --- |
| `toggletether diag` 里 `[插件日志]` 说「读不到日志」且 `[默认路由接口]` 是「读不到」 | 终端是沙盒 App，读不到 `/var/mobile`、也没有读路由表的权限 | 正常现象。日志改用偏好通道回传（1.4.0），`shareVPN` 那几行能读到就说明工具本身没问题 |
| `[插件日志]` 里一条 `SetGlobalServiceState` 都没有，只有「已注入 xxx」 | 设置进程里没被注入，或热点是由别的进程拉起的 | 看日志开头的“已注入”列表，缺哪个进程就补 `TetherMeReborn.plist` 的过滤器 |
| 有 `共享上联 → utun7` 但客户端仍走蜂窝 IP | netrb 收下了字典却没据此建 NAT（iOS 16 可能自选上联），或包被代理 App 的规则直连 | 先把 Shadowrocket 切「全局路由 → 代理」再用客户端访问 `https://ip.sb` 复测；仍不行就是 netrb 侧限制 |
| `toggletether on/restart` 无效、`SetGlobalServiceState 返回 非 0` | 沙盒终端没有 netrb 的 XPC 授权 | 改用「设置 → 个人热点」开关，插件注入在设置进程里，效果一样 |

> 顺带一提：roothide 隐根下 `/var/mobile/Library/Logs` 对部分守护进程不可写，插件的日志会退到 `/var/mobile/Media/TetherMeReborn.log`、`/var/tmp/…`，最后还有偏好域里的 `lastLog` 键。用 Filza 可以直接看前两个文件。

## 4. 目录结构

```
.
├── Tweak.mm                     # 主 tweak（C + ObjC runtime）
├── TetherMeReborn.plist         # MobileSubstrate/ElleKit 过滤器
├── control                      # deb 元信息
├── layout/
│   ├── DEBIAN/postinst          # 安装后重启 CommCenter/misd/SpringBoard
│   └── Library/PreferenceLoader/Preferences/TetherMeReborn.plist   # 设置面板
└── tool/
    ├── toggletether.m           # 命令行开关 / 上联设置 / 重启热点
    └── Makefile
```

---

## 5. 编译

依赖：Linux 或 macOS + [Theos](https://theos.dev)，iOS SDK 16.5，`ldid`。

```bash
export THEOS=/opt/theos
# roothide（隐根）：
make package THEOS_PACKAGE_SCHEME=roothide FINALPACKAGE=1
# rootless（无根，Dopamine 3 / palera1n rootless）：
make package THEOS_PACKAGE_SCHEME=rootless FINALPACKAGE=1
```

产物：`packages/com.tmr.tethermereborn_1.0.0_iphoneos-arm64e.deb`

> 本仓库在 Linux + Theos(roothide fork) + LLVM 16 `ld64.lld` 下验证可编译。注意：LLVM 18 的 `ld64.lld` 解析 iOS SDK 的 `.tbd` 会死循环，请用 LLVM 16 或 cctools-port 的 `ld64`。

---

## 6. 界面语言

设置面板、`toggletether` 的提示与运行日志均为简体中文；产品名 `TetherMe Reborn` 与命令行参数（`on` / `off` / `status` / `toggle`）保持英文，便于写脚本。

## 7. 安装与使用

1. 用 Sileo / Zebra / Filza 安装 deb，或 `dpkg -i`；
2. 安装脚本会重启 `CommCenter`、`misd`、`SpringBoard`；
3. 打开「设置 → TetherMe Reborn」，确认 **Enable** 开启；
4. 回到「设置 → 蜂窝网络 → 个人热点」，此时入口应出现并可打开；
5. 若入口仍不出现，命令行验证：

```bash
toggletether status     # 1023 = 已开，1022 = 已关
toggletether on
```

日志：

```bash
log stream --predicate 'eventMessage CONTAINS "TetherMeReborn"' --level debug
```

设置里打开「Debug Logging」可看到每个被改写的运营商键名。

---

## 8. 已知限制（请务必阅读）

* **未在真机验证。** 本仓库的代码在本地编译通过、结构校验通过，但作者没有 iOS 17 设备可实测。首次安装请先用 `toggletether status` 与日志确认 hook 是否命中。
* 原版二进制经过 CFF 混淆 + 字符串加密，**hook 符号名是根据残留常量与公开 API 推断的**，不是从原二进制里直接抠出来的。若 iOS 17 上某个符号改名，日志会打印 `… 不存在（可能已改名或未加载）`，按日志改 `Tweak.mm` 中的符号名即可。
* **VPN 共享未经真机验证**：改写的是 netrb 的上联字典。如果热点起不来或客户端没有网络，先执行 `toggletether source default` 回退到蜂窝，再把日志发出来。
* **分应用代理 / 仅 IPv6 的 VPN 无法共享**：这类 VPN 不提供默认路由，也常常没有 IPv4 地址，自动检测会跳过（日志里会写「没有找到可用的 VPN 接口」）。此时需要用 `toggletether source utunN` 手动指定，且该接口必须真有 IPv4。
* **Wi-Fi 作为上联仍是实验性功能**：只改写接口名与地址，没有下发 PF NAT / bootpd 网关改写；完整实现可参考 [iOS-WiFi-tether](https://github.com/scog3/iOS-WiFi-tether)。
* 「Keep Broadcasting」目前只保存开关值，尚未实现"无客户端时维持广播"的定时器逻辑。
* roothide 下 deb 安装到 `tweaksupport` 根，因此包内使用 rootful 路径布局（`/Library/MobileSubstrate/...`），由 roothide 的 dpkg 重定向，这是 roothide 包的标准做法。

---

## 9. 合规说明

* 本项目**不包含**原版任何二进制、图片或字符串资源，仅参考其公开行为重写；
* 仅用于你本人持有的设备、你本人有权使用的 SIM 卡；
* 运营商条款可能禁止非套餐内共享，使用风险自负。
