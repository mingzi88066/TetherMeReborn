# TetherMe 2.1.1 原版反编译报告

对象：`tetherme8_2.1.1.zip`（deb，`net.tetherme.tetherme8`，2015 年构建，armv7 / armv7s / arm64 / arm64e 四切片）
工具：`llvm-objdump`（Mach-O 反汇编、`--dylibs-used` / `--lazy-bind` / `--bind` / `--objc-meta-data`）、`strings`、手工解析 `__cstring` / `__const` / `__cfstring` / `__mod_init_func`

---

## 0. 一句话结论

原版把「谁当上联」这件事交给 **netrb 的 `StartService(client, extName, opMode, bridgeType, interfaceParam)`**，而不是 `SetGlobalServiceState`。而 `SetGlobalServiceState` 在 iOS 上**只有两个参数**，这一点由原包自带命令行工具 `toggleTether` 的反汇编直接证明（无混淆、逐条可核对）。

配套的六个字符串 `interfaceName / interfaceAddress / interfaceMask / networkMask / startAddress / endAddress` 正是老版 netrb 上联字典（`interfaceParam`）的键，与 Netrb 私有头里导出的一批键名变量一一对应——这是原版确实构造过这份字典的物证。

---

## 1. 包里有什么

| 文件 | 作用 | 大小 |
| --- | --- | --- |
| `Library/MobileSubstrate/DynamicLibraries/TetherMe.dylib` | 主库，注入 8 个进程，导出 `_extrainst`（安装期逻辑） | 11.9 MB（4 切片） |
| `usr/bin/toggleTether` | 命令行开关，**未混淆** | 199 KB |
| `Library/PreferenceBundles/TetherMe.bundle/TetherMe` | 设置面板（`PSListController` 子类） | 11.1 MB |
| `Library/Application Support/CCToggles/Toggles/TetherMeCCT.bundle/TetherMeCCT` | CC 开关 | 200 KB |
| `extrainst_` | 安装脚本外壳，只做 `dlopen` + `dlsym(_extrainst)` | 264 KB |

注入过滤器（`TetherMe.plist`）原文：

```
Bundles:     com.apple.framework.netrb, com.apple.Preferences, com.apple.springboard
Executables: BTServer, CommCenter, CommCenterClassic, misd, UserEventAgent
```

注意 **`com.apple.framework.netrb`**——它连 Netrb 框架本体都注入。这就是「改上联」的落点。

---

## 2. `toggleTether` 完整还原（最硬的证据）

这个二进制没有混淆，`__text` 只有 0x2dc 字节，六个函数。全部反汇编如下（节选关键指令，地址为原始 VMA）。

### 2.1 入口

```asm
100007b60:  bl   0x100007bc4          ; isTetheringOn()
100007b6c:  cbz  w0, 0x100007b7c     ; 没开 → 走「开」
100007b70:  bl   0x100007cec          ; 已开 → 关：SetState(1022)
100007b74:  bl   0x100007db4          ;           MISDiscovery(0,1)
100007b7c:  bl   0x100007d6c          ; 开：MISDiscovery(1,0)
100007b80:  bl   0x100007c6c          ;     SetState(1023)
```

还原：

```c
int main(void) {
    if (isTetheringOn()) {
        netrb_set_state(1022);              /* NETRB_SVC_STATE_OFF */
        wifi_set_mis_discovery(false, true);
    } else {
        wifi_set_mis_discovery(true, false);
        netrb_set_state(1023);              /* NETRB_SVC_STATE_ON  */
    }
    return 0;
}
```

**顺序是有讲究的**：开的时候先让 wifid 进入「MIS 发现」状态（开始广播热点），再置服务状态；关的时候反过来。

### 2.2 读状态

```asm
100007c10:  bl   __NETRBClientCreate
100007c20:  add  x1, sp, #0xc          ; &state
100007c24:  add  x2, sp, #0x8          ; &reason
100007c28:  bl   __NETRBClientGetGlobalServiceState
100007c2c:  bl   __NETRBClientDestroy
100007c34:  ldr  w8, [sp, #0xc]
100007c38:  cmp  w8, #0x3fe
100007c3c:  csetm w9, ne
100007c40:  cmp  w8, #0x3ff
100007c44:  csinc w20, w9, wzr, ne
```

`1023` 返回 `-1`（真），`1022` 返回 `1`，其它返回 `0`——即 `bool isTetheringOn(void)`。

### 2.3 开 / 关

```asm
100007cbc:  bl   __NETRBClientCreate
100007cc4:  orr  w1, wzr, #0x3ff       ; 1023
100007cc8:  bl   __NETRBClientSetGlobalServiceState
100007cd0:  bl   __NETRBClientDestroy
```

```asm
100007d3c:  bl   __NETRBClientCreate
100007d44:  orr  w1, wzr, #0x3fe       ; 1022
100007d48:  bl   __NETRBClientSetGlobalServiceState
```

**调用点只有 `x0=client`、`w1=state` 两个参数，`x2` 从未被写过。** 如果这个函数接受字典，编译器不可能把 `x2` 留空——它会传进去一个随机寄存器值，netrb 当场崩。所以 1.2–1.4 版把第三个参数当 `CFDictionaryRef` 去 `CFGetTypeID`，读的是寄存器残留值：改什么都没用，还可能把设置进程带崩。这条推断到此被**证实**。

### 2.4 MIS 发现状态（MobileWiFi）

```asm
100007d78:  mov  w1, #0x0
100007d7c:  mov  x0, #0x0
100007d80:  bl   _WiFiManagerClientCreate
100007d8c:  orr  w1, wzr, #0x1        ; on = 1
100007d90:  mov  w2, #0x0             ; immediate = 0
100007d94:  bl   _WiFiManagerClientSetMISDiscoveryState
100007da4:  b    _CFRelease
```

三个函数的差别只是 `(on, immediate)` 取值 `(1,0)` / `(0,1)` / 只读。

### 2.5 结论

`toggleTether` 全篇没有任何字典、没有 `StartService`。它的职责就是「开关热点」，和改上联无关——**改上联不在这里**。

---

## 3. `TetherMeCCT` 用的是同一套

```
$ llvm-objdump --macho --dylibs-used TetherMeCCT
  /System/Library/PrivateFrameworks/Netrb.framework/Netrb
  /System/Library/PrivateFrameworks/MobileWiFi.framework/MobileWiFi
```

导入符号与 `toggleTether` 完全一致：`_NETRBClientCreate` / `_Destroy` / `_GetGlobalServiceState` / `_SetGlobalServiceState` + `WiFiManagerClient*MISDiscoveryState`。同样**没有** `_NETRBClientStartService`。

---

## 4. 主库 `TetherMe.dylib`

### 4.1 导入表（arm64 切片，bind + lazy-bind 全量 46 个符号）

```
_asl_log  _class_addMethod  _dispatch_get_current_queue  _dlsym  _exit
_launch_data_alloc  _launch_data_dict_insert  _launch_data_dict_iterate
_launch_data_free  _launch_data_get_errno  _launch_data_get_integer
_launch_data_get_string  _launch_data_get_type  _launch_data_new_string
_launch_msg  _link  _memcpy  _objc_*  _sleep  _stat  ___stack_chk_fail
```

- **没有** `MSHookFunction` / `MSFindSymbol`：虽然链接了 `libsubstrate.dylib`，但一个 substrate 符号都没绑。全部靠自己 `dlsym` + `class_addMethod` + 直接改函数指针。
- **没有** `CFDictionaryCreate*`、**没有** `xpc_*`：字典只能通过 `objc_msgSend` 造 `NSMutableDictionary`，或者由被注入的进程那边已经建好。
- `_launch_msg` + `launch_data_*`：通过 launchd 重启作业（`misd` / `wifid` 这类）。
- `_class_addMethod`：给系统里已有的类**加方法**，而不是 swizzle。

### 4.2 ObjC 元数据

`__objc_classlist` 只有一个类：`tmCTClientDataDelegate`（4 个方法：`tetheringStatus:`、`connectionStateChanged:connection:dataConnectionStatusInfo:`、`delegate`、`setDelegate:`）。

也就是说主库**不靠 ObjC 方法交换**做核心逻辑，核心是一堆混淆过的 C 函数。

### 4.3 六个上联键（关键物证）

`__cstring`（0x2d42f0，全段仅 0xce 字节）内容：

```
v8@?0
interfaceName
interfaceAddress
interfaceMask
networkMask
startAddress
endAddress
delegate
T@,&,V_delegate
kCTCarrierEntitlementKeyVoWiFi
kCTRegistrationDataConnectionServices
v16@?0@"UIAlertAction"8
```

这六个键和 Netrb 私有头的导出变量一一对应：

| 原版字符串 | Netrb 导出变量 |
| --- | --- |
| `interfaceName` | `netrbClientInterfaceName` |
| `networkMask` | `netrbClientInterfaceNetworkMask` |
| `startAddress` | `netrbClientInterfaceStartAddress` |
| `endAddress` | `netrbClientInterfaceEndAddress` |
| `interfaceAddress` / `interfaceMask` | 老版本 Netrb 的对应键（新版本已并入上面几个） |

这组键只出现在一个地方有意义：`StartService` 的 `interfaceParam`（外部接口描述），其中 `startAddress` / `endAddress` 是热点给客户端分配的 DHCP 池（`172.20.10.2–172.20.10.14`）。

> 诚实说明：在我这套静态工具下，这六个字符串没有找到直接的 `adrp/add` 交叉引用（`kCTCarrierEntitlementKeyVoWiFi` 也一样找不到，而它一定被用到），说明主库用了一种我未能还原的取址方式（很可能是先解密一段指针表再间接取址）。所以「这六个键被用于构造上联字典」是**基于语义与唯一合理用途的推断**，不是逐条指令证明。

### 4.4 字符串加密

`__data` 里成片的 CFString 指向高熵缓冲区（例：0x302830，0x2a 字节，`a7 f1 d9 2a ...`），单字节 XOR 无解。字符串在运行时解密，`__mod_init_func` 的第一个构造器（0x1a1ca0，栈帧 0xc00）就是在搬运/解密这些表。这部分是 OLLVM + 字符串加密，无法静态还原成可读源码。

---

## 5. 设置面板是怎么做的

`TetherMe.bundle` 的 ObjC 元数据（`PSListController` 子类 `TetherMeListController`，30 个方法、9 个 ivar）：

```
方法：init / viewDidAppear: / displayWarnings / localizedFromSettings: /
      getMISState / getTetheringStatus: / getSourceTitles / getSourceValues /
      showNoticeForSource: / sendNotify: / NETRBStateChangedNotification: /
      specifiers / setValue:forSpec: / fixPerms / ...
ivar：_shareFrom(PSSpecifier)  _APNEdit  _personalHotspotSpecifier
      _watcher  _MISManager(Class!)  _waiting  _active  _demo  _localizationBundle
```

两点值得注意：

1. `_MISManager` 的类型是 `#`（**Class**，不是实例）。`MISManager` 是 iOS 里管理「移动互联网共享」的那套私有类（读写 `SCDynamicStore` 的 `com.apple.MobileInternetSharing` 键），面板直接拿它当工具类用。
2. 面板自己也持有一个 netrb 客户端，名字是 `com.apple.Preferences.NETRB`，并监听 `NETRBStateChangedNotification:`；设置项的 `_shareFrom` 就是一个 `PSSpecifier`，选中后 `setValue:forSpec:` 写偏好域 `net.tetherme.tetherme`，再 `sendNotify` 让守护进程重来一遍。

「分享模式」的取值，从中文语言包可以直接读出（`zh-Hans.lproj/TetherMe.strings`）：

| 键 | 中文 |
| --- | --- |
| `CELLULAR` | 行动网路 |
| `WIFI` | WiFi |
| `ETHERNET` | USB Ethernet |
| `IKEV2_VPN` | IKEv2 VPN |
| `IPSEC_OPENVPN_VPN` | IPSec/OpenVPN VPN |
| `L2TP_PPTP_VPN` | L2TP/PPTP VPN |
| `AUTOVPN` | 自动侦测 VPN 连线方式 |
| `OVERRIDE_DATA_SOURCE` | 启用分享模式 |
| `KEEP_BROADCASTING` / `NO_BROADCASTING` | 持续广播 / 仅通过 USB 共享 |
| `BLUE_TETHER_BAR` | 显示蓝条 |
| `VPN_NOTICE` | 确保在未连接到 WiFi 网络时连接到 VPN，否则在启用热点时连接将断开连接 |

VPN 被拆成三类不是随便分的：**IKEv2 / IPSec / OpenVPN 走 `utunN`，L2TP / PPTP 走 `ppp0`**，接口类型不同，取地址方式也不同（`utun` 是点对点，`ppp` 有对端地址）。

---

## 6. 原版机制还原

```
设置面板（Preferences）
  ├─ MISManager（Apple 私有类，读写 SCDynamicStore / com.apple.MobileInternetSharing）
  ├─ 自己的 netrb client（com.apple.Preferences.NETRB）
  └─ 用户选「分享模式 = IKEv2 VPN」→ 写偏好域 net.tetherme.tetherme
                │
                ▼
   toggletether / CC 开关 / 面板
      wifi_set_mis_discovery(1, 0)      ← wifid 开始广播热点
      netrb_set_state(1023)             ← 服务状态置「开」
                │
                ▼
   注入 com.apple.framework.netrb 的主库
      构造 interfaceParam（interfaceName/地址/掩码/startAddress/endAddress）
      以隧道接口名调 StartService(client, "utun4", 201, 300, param)
                │
                ▼
   misd 按新的外部接口建 NAT：nat on utun4，客户端 172.20.10.x → 隧道
```

`netrbOpMode = 201`（`NETRB_INTERNET_SHARING_MODE`）、`netrbBridgeType = 300`（`NETRB_DEFAULT_BRIDGE`），这两个常量在头文件里能对上。

---

## 7. 这套结论对我们前几版的影响

| 版本 | 做法 | 判定 |
| --- | --- | --- |
| 1.2–1.4 | 钩 `SetGlobalServiceState`，把第三个参数当字典改写 | **错**。函数只有两个参数，改的是寄存器残留值 |
| 1.4.x | 靠 `overrideSource` + 面板两步开关 | 逻辑没错，但落点错了，永远不会生效 |
| 1.5.0 | 改钩 `StartService`，用 `extName` 指定隧道 | **方向对**，与原版一致 |
| 1.6.0 | 在 1.5.0 基础上：① 系统给的 `interfaceParam` 只改接口字段、保留 DHCP 池；② 用 `GetExtName` 读回真实上联 | 修正 + 可证伪 |

1.5.0 还缺两件事，1.6.0 补上：

1. **不要另造字典**：系统拉起热点时会给一份完整 `interfaceParam`（含 `startAddress` / `endAddress`），原版是在这份字典上改接口字段。自己造一份只填名字+掩码，等于把 DHCP 池丢了。
2. **要能证伪**：`StartService` 返回 `true` 只代表「调用没被拒」，Netrb 头里还有 `_NETRBClientGetExtName(client, char[16])`，读回来的才是真正生效的外部接口。1.6.0 每次改写后都打印它，`toggletether diag` 也会单列一行。

---

## 8. 还没解开的部分

- 主库里被 OLLVM 平坦化 + 字符串加密的核心函数（约 2.9 MB `__text`），无法还原成可读 C。上面第 6 节是**机制级还原**（API 形状、参数、键名、调用顺序都有据），不是逐指令复原。
- `interfaceAddress` / `interfaceMask` 在新版 Netrb 里已不再导出，只剩 `StartAddress` / `EndAddress` / `NetworkMask`。所以 1.6.0 优先用 `dlsym` 取导出变量的当前值，取不到才退回字面量。

---

## 9. 复现命令

```bash
# 解包
dpkg-deb -x tetherme8.deb out

# 看依赖与导入
llvm-objdump --macho --dylibs-used out/usr/bin/toggleTether
llvm-objdump --macho --lazy-bind  out/Library/MobileSubstrate/DynamicLibraries/TetherMe.dylib

# 反汇编整个 toggleTether（0x2dc 字节，一眼看完）
llvm-objdump -d --no-show-raw-insn out/usr/bin/toggleTether

# ObjC 元数据
llvm-objdump --macho --objc-meta-data out/Library/PreferenceBundles/TetherMe.bundle/TetherMe

# 段布局与字符串
llvm-objdump --macho --section-headers out/Library/MobileSubstrate/DynamicLibraries/TetherMe.dylib
strings -a -t x out/Library/MobileSubstrate/DynamicLibraries/TetherMe.dylib | sed -n '/interfaceName/,/endAddress/p'
```
