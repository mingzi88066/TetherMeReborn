# TetherMe Reborn

TetherMe（`net.tetherme.tetherme8` 2.1.1，作者 Sam Bingner）的现代重实现：**iOS 15–17 / roothide（隐根）与 rootless（无根）越狱**，重新打开被运营商屏蔽的「个人热点」，并保留原版的核心行为——用手机自身的 APN 承载共享流量。

> 原版 2015 年最后更新，二进制为 32/64 位通用库，已无法在 iOS 17 上加载（arm64e 指针认证、无根/隐根路径、CommCenter 架构变化）。本仓库不是搬运原二进制，而是按逆向结论重写实现。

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
| Share From | `intName` | `pdp_ip0` / Wi-Fi / USB 以太网 / VPN |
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

## 3. 目录结构

```
.
├── Tweak.mm                     # 主 tweak（C + ObjC runtime）
├── TetherMeReborn.plist         # MobileSubstrate/ElleKit 过滤器
├── control                      # deb 元信息
├── layout/
│   ├── DEBIAN/postinst          # 安装后重启 CommCenter/misd/SpringBoard
│   └── Library/PreferenceLoader/Preferences/TetherMeReborn.plist   # 设置面板
└── tool/
    ├── toggletether.m           # 命令行开关
    └── Makefile
```

---

## 4. 编译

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

## 5. 界面语言

设置面板、`toggletether` 的提示与运行日志均为简体中文；产品名 `TetherMe Reborn` 与命令行参数（`on` / `off` / `status` / `toggle`）保持英文，便于写脚本。

## 6. 安装与使用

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

## 7. 已知限制（请务必阅读）

* **未在真机验证。** 本仓库的代码在本地编译通过、结构校验通过，但作者没有 iOS 17 设备可实测。首次安装请先用 `toggletether status` 与日志确认 hook 是否命中。
* 原版二进制经过 CFF 混淆 + 字符串加密，**hook 符号名是根据残留常量与公开 API 推断的**，不是从原二进制里直接抠出来的。若 iOS 17 上某个符号改名，日志会打印 `… 不存在（可能已改名或未加载）`，按日志改 `Tweak.mm` 中的符号名即可。
* **Share From（改写上联）为实验性功能**：默认关闭。开启后仅改写 netrb 传给 misd 的接口名与地址，未额外下发 PF NAT/DHCP 规则；把 Wi-Fi 作为上联的完整实现（PF NAT + bootpd 网关改写）可参考 [iOS-WiFi-tether](https://github.com/scog3/iOS-WiFi-tether)。
* 「Keep Broadcasting」目前只保存开关值，尚未实现"无客户端时维持广播"的定时器逻辑。
* roothide 下 deb 安装到 `tweaksupport` 根，因此包内使用 rootful 路径布局（`/Library/MobileSubstrate/...`），由 roothide 的 dpkg 重定向，这是 roothide 包的标准做法。

---

## 8. 合规说明

* 本项目**不包含**原版任何二进制、图片或字符串资源，仅参考其公开行为重写；
* 仅用于你本人持有的设备、你本人有权使用的 SIM 卡；
* 运营商条款可能禁止非套餐内共享，使用风险自负。
