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
