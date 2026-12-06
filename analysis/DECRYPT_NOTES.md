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
