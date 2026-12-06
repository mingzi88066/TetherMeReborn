# TetherMe 2.1.1 运行时解密字符串分析记录（2025-12-06）

## 方法
分析工具：`analysis/dumpdecrypt4.m`（编译产物 `analysis/dumpdecrypt4`），要点：
- dylib 副本 `analysis/TM-jb.dylib`：用 jbroot 的 `usr/bin/install_name_tool -change /usr/lib/libsubstrate.dylib → <jbroot>/usr/lib/libhooker.dylib`，再 ldid 签名，放在 `$APELIN_PROJECT_ROOT/analysis/`。
- 该 dylib 必须放在 jbroot 内可读路径（`/tmp` 视角的路径 dyld mmap 被拒）。
- 编译同 build.sh 方式：`-arch arm64e -isysroot $SDKROOT -fno-modules -nostdlib -e _main -lSystem -lobjc -framework Foundation`，桩目录 `$TMPDIR/tm-stubs`，签名 `ldid -S$PWD/tool.entitlements`。
- 关键：`dlopen(RTLD_LAZY|RTLD_LOCAL)`（RTLD_NOW 会卡死）；fork 子进程做 dlopen+扫描，父进程 waitpid；扫描逐页 `readable()` 探测防段错误。子进程 dlopen 后 sleep(1) 再扫。
- 结果：`/tmp/tm/decrypted4.txt`（约 86KB，13936 行，arm64 切片 3.4MB 全扫，0 跳过）。静态 strings 差集见 /tmp/tm/words4.txt - words_static.txt。

## 解密字符串关键发现
Objective-C/CF 相关（解密后可见）：
- 依赖进程：`CommCenter`, `CommCenterClassic`, `com.apple.Preferences`, `com.apple.springboard`, `BTServer`, `UserEventAgent`
- XPC/NSBundle：`xpc_bundle_create_main`, `xpc_bundle_get_info_dictionary`, `xpc_create_from_plist`, `xpc_dictionary_get_value`, `xpc_release`, `xpc_string_get_string_ptr`
- CoreTelephony 常量：`kCTCarrierEntitlementKeyFaceTime`, `kCTCarrierEntitlementKeyTethering`, `kCTCarrierEntitlementKeyVoWiFi`, `kCTCarrierEntitlementResultAllowed`, `kCTCarrierEntitlementsInfoAvailableNotification`, `kCTDataConnectionServiceTypeInternet`, `kCTDataConnectionServiceTypeWirelessModemAuthentication`, `kCTDataConnectionServiceTypeWirelessModemTraffic`, `kCTSIMSupportSIMStatusNotInserted`, `kCTSIMSupportSIMStatusReady`
- 其它：`kGSPersonalHotspotCapability`, `kGSiPadCapability`, `kLockdownUniqueDeviceIDKey`, `com.apple.framework.netrb`
- selector/方法：`tetheringStatus:`, `interfaceName`, `interfaceAddress`, `interfaceMask`, `extrainst_`
- 路径：`/Library/MobileSubstrate/DynamicLibraries/TetherMe.dylib`（自定位用）
- 辅助函数符号引用：`proc_pidpath`, `dlopen`, `dlsym`, `mmap`, `munmap`, `dispatch_once_f`, `fstat`, `strndup` 等（自实现 loader / 反调试相关）
- 大量 `[A-Z][0-9]?i[0-9A-Z]…` 型乱码 = 仍加密/混淆数据，静态分析时忽略。

注意：加解密是字符串级混淆，dump 只是把静态密文段在内存里变成明文；差集中这些 CT/XPC 常量即原版读取运营商权益和 netrb 状态的依据。

## 静态结构对照（2026-12-06）
- arm64 切片 `__TEXT` fileoff 0 == vmaddr 0，文件偏移即虚拟地址。密文段约 0x2e4400–0x32a000（__DATA），运行时解密到相邻缓冲区（如 0x2e55c4）。
- 全二进制只有一个导入符号 `_dlsym`（stub 0x2d3fcc，__got 指针 0x2e4060）。dlopen/mmap/xpc/CF 等全部经 dlsym 运行时解析。直接调用 dlsym 的包装：0x19e4c4、0x19e4f8（各 ret 前即 bl dlsym）；0x19e4d8、0x19e50c 是读 `0x2eb000+0x1c10/0x1c20` 函数指针再 blr 的间接调用桩——0x2eb_b60 基址附近是一张运行时解析好的 API 指针表（0x2eb0b60+0x1c10 ≈ 0x2ec770/0x2ec780）。
- `__mod_init_func`（__DATA @0x2e4148，2 个指针）：入口实为 **0x1a1ca0** 和 **0x27543c**（此前记录的 0x1aec68/0x27f45c 有误）。
- 0x1a1ca0（行 423043 起）：开头约百余条指令把 0x301e28 起的大指针表逐一拷到栈上（约 0xc00 字节栈帧），典型的控制流混淆前置。0x301000 区域是解密后的 API/跳转表。
- 0x19e52c 起是另一个大函数（同样先拷 0x3019e8 起指针表，栈上组字符串）。整份代码是 OLLVM 风格：状态机分发（`str w8,[sp,#0x11c]; b 0x19d5dc` 模式）、逐字节位运算解密（bic/orr/eor/mvn 序列写 0x2e9xxx/0x2e5xxx 缓冲区）。
- 静态可见明文仅 `interfaceName`（0x2d42f7）与 `tetheringStatus:`（0x2d45b6），其余 CT/XPC 常量只在运行时存在。
- 引用 0x2e45b6 缓冲的代码（如 0x627a8 起）是解密引擎本身（读密文字节+位运算+写明文缓冲），不是业务逻辑。

结论：继续纯静态读业务逻辑收益低（全指针表+状态机+运行时解密）。更有效的路线：
1. 在 dumpdecrypt4 的子进程里 dlopen 后用 dlsym/objc 运行时枚举：类、方法 imp、以及 0x2eb000 表里解析出的函数指针；
2. 或对内存快照（而不是文件）做反汇编——解密缓冲区在内存中已是明文指令/字符串。

## ObjC 类结构（静态可读，otool -o）
唯一的类：`tmCTClientDataDelegate`（name 0x2d4616），实例大小 16，ivar `delegate`（`_delegate`，id，8 字节，property `delegate`）。
4 个实例方法（__objc_methname 静态明文）：
| selector | 地址 | imp | types |
|---|---|---|---|
| `setDelegate:` | 0x2d45a9 | 0x247df0 | v24@0:8@16 |
| `tetheringStatus:` | 0x2d45b6 | 0x2360a8 | v24@0:8@16 |
| `connectionStateChanged:connection:` | 0x2d45c7 | 0x2457fc | v36@0:8@16i24@28 |
| `dataConnectionStatusInfo:` | 0x2d4603 | 0x247c20 | @36@0:8@16i24@28 → 返回对象 |

与原版 deb 过滤目标（CommCenter/CommCenterClassic，CoreTelephony 数据连接回调）吻合：该类扮演 CTDataConnection 状态回调 delegate，从 `dataConnectionStatusInfo:` 里取 interfaceName/Address/Mask，再据 `kCTCarrierEntitlementKeyTethering` 等决定是否放行个人热点。
方法体内调用全部经 `blr x8`（0x301000 解密指针表），静态无法直读 API 名——印证路线 1（运行时枚举指针表）才是正路。

## 运行时枚举的坑（2026-12-06）
- `enumrt`/`enumrt2`（fork 子进程 dlopen 后 objc_copyClassList）与 dumpdecrypt4 的重跑都卡死在 dlopen（第一次 dumpdecrypt4 成功过，之后 5 次全卡 30s 超时；dtest 不链 Foundation 则瞬时报 BUS error）。
- 推断：TM 的 mod_init 与系统服务（大概率 CommCenter/CoreTelephony）有同步交互，首次跑正好赶上状态可用；之后的进程都在 init 内等一个不会来的东西。dlopen 本身不返回，子进程 stdout 无输出。
- 若要再跑：重启设备或先确认 CommCenter 状态，或者给 init 打补丁跳过系统交互。decrypted4.txt 已够做字符串层结论，运行时枚举暂缓。



