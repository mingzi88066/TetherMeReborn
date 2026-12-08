#!/bin/sh
# 构建 TetherMeReborn deb（由 apelin_project_build 运行，不要手动执行）。
#
# 说明：
# - 不使用 -fmodules / -fobjc-arc：SDK 27 的模块映射与本机 clang 16 不兼容，
#   且源码是 MRC 风格（xpc_release 在 ARC 下不可用）。
# - SDK 自带的 .tbd 里带 `arm64e.x1-ios` triple，本机 ld（ld64-951）不认识，
#   整个 tbd 会被丢弃导致“symbol(s) not found”。这里在 $TMPDIR 下生成去掉
#   该 triple 的副本，再用 -F / -L 优先搜索它。
set -eu
: "${APELIN_PACKAGE_DIR:?run this through apelin_project_build}"
: "${APELIN_PROJECT_ROOT:?}" "${APELIN_BOOTSTRAP:?}" "${APELIN_ARCHITECTURE:?}"
: "${APELIN_BUILD_ID:?}" "${TMPDIR:?}"
: "${APELIN_PREFIX?}" # set, and empty on roothide
: "${SDKROOT:?}"
stage="$(mktemp -d "${TMPDIR:?}stage.XXXXXX")"
trap 'rm -rf -- "${stage:?}"' EXIT

cd "$APELIN_PROJECT_ROOT"

ARCHS="arm64e"
[ "$APELIN_BOOTSTRAP" = "rootless" ] && ARCHS="arm64 arm64e"

# 1. 生成兼容的链接桩：SDK 的 .tbd/x1 triple 与本机 ld 不兼容，去掉后再用 -L/-F 优先搜索。
#    注意 -F 指向只有 tbd 的目录，头文件仍由 SDKROOT 提供（-isysroot 在前，不含 -I 冲突）。
LIBS="$stage/syslibs"
mkdir -p "$LIBS/usr/lib"
clean_tbd() { sed 's/arm64e\.x1-ios//g' "$1" > "$2"; }
clean_tbd "$SDKROOT/usr/lib/libSystem.tbd" "$LIBS/usr/lib/libSystem.tbd"
# Foundation 重导出 libobjc，ld 用 -lobjc 找它，必须放在 -L 目录里
[ -f "$SDKROOT/usr/lib/libobjc.A.tbd" ] && clean_tbd "$SDKROOT/usr/lib/libobjc.A.tbd" "$LIBS/usr/lib/libobjc.tbd"
FRAMEWORKS="CoreFoundation Foundation SystemConfiguration"
for fw in $FRAMEWORKS; do
  src="$SDKROOT/System/Library/Frameworks/$fw.framework/$fw.tbd"
  [ -f "$src" ] || continue
  mkdir -p "$LIBS/Frameworks/$fw.framework"
  clean_tbd "$src" "$LIBS/Frameworks/$fw.framework/$fw.tbd"
done
SUPPORT_TBD=""
for c in "$APELIN_PROJECT_ROOT"/../../../../../usr/share/apelin/development/wiki.qaq.apelin.dev.tweak/support/lib/"$APELIN_BOOTSTRAP"/libsubstrate.tbd; do
  [ -f "$c" ] && SUPPORT_TBD="$c"
done

CFLAGS="-O2 -Wno-deprecated-declarations -Wno-availability"
LDFLAGS="-nostdlib -lSystem -lobjc -L$LIBS/usr/lib"
if [ -n "$SUPPORT_TBD" ]; then
  LDFLAGS="$LDFLAGS $SUPPORT_TBD"
  CFLAGS="$CFLAGS -I$(dirname "$SUPPORT_TBD")/../include"
fi
# -F 只给链接器：clang 的 -F 也会参与头文件查找，会把 Foundation 头指到桩目录
LDFLAGS="$LDFLAGS -Wl,-F$LIBS/Frameworks"

# 2. 主 dylib：完整实现（Tweak.mm）
for a in $ARCHS; do
  clang -arch "$a" $CFLAGS -dynamiclib $LDFLAGS \
    -install_name "/Library/MobileSubstrate/DynamicLibraries/TetherMeReborn.dylib" \
    -framework Foundation -framework CoreFoundation -framework SystemConfiguration \
    -o "$stage/TetherMeReborn.$a.dylib" Tweak.mm || exit 1
done

# 3. 命令行工具
for a in $ARCHS; do
  clang -arch "$a" $CFLAGS $LDFLAGS \
    -framework Foundation -framework CoreFoundation -framework SystemConfiguration \
    -o "$stage/toggletether.$a" tool/toggletether.m || exit 1
done

# 4. 合并架构、签名
DYLIB_ARCHS=""
BIN_ARCHS=""
for a in $ARCHS; do
  DYLIB_ARCHS="$DYLIB_ARCHS $stage/TetherMeReborn.$a.dylib"
  BIN_ARCHS="$BIN_ARCHS $stage/toggletether.$a"
done
lipo -create -output "$stage/TetherMeReborn.dylib" $DYLIB_ARCHS
lipo -create -output "$stage/toggletether" $BIN_ARCHS
rm -f "$stage"/TetherMeReborn.arm64.dylib "$stage"/TetherMeReborn.arm64e.dylib \
      "$stage"/toggletether.arm64 "$stage"/toggletether.arm64e

ldid -S "$stage/TetherMeReborn.dylib" "$stage/toggletether"

# 5. 检查：不允许出现 __Z 开头的未解析符号（C++ 修饰会让注入直接失败）
if nm -u "$stage/TetherMeReborn.dylib" | grep '__Z'; then
  echo "ERROR: undefined decorated (__Z) symbols remain in TetherMeReborn" >&2
  exit 1
fi
if nm -u "$stage/toggletether" | grep '__Z'; then
  echo "ERROR: undefined decorated (__Z) symbols remain in toggletether" >&2
  exit 1
fi

# 6. 布局
PKG="$stage/pkg"
mkdir -p "$PKG${APELIN_PREFIX}/Library/MobileSubstrate/DynamicLibraries" \
         "$PKG${APELIN_PREFIX}/Library/PreferenceLoader/Preferences" \
         "$PKG${APELIN_PREFIX}/usr/bin" \
         "$PKG/DEBIAN"
cp "$stage/TetherMeReborn.dylib" "$PKG${APELIN_PREFIX}/Library/MobileSubstrate/DynamicLibraries/TetherMeReborn.dylib"
cp TetherMeReborn.plist "$PKG${APELIN_PREFIX}/Library/MobileSubstrate/DynamicLibraries/TetherMeReborn.plist"
if [ -d layout/Library/PreferenceLoader/Preferences ]; then
  cp -R layout/Library/PreferenceLoader/Preferences/. "$PKG${APELIN_PREFIX}/Library/PreferenceLoader/Preferences/"
fi
cp "$stage/toggletether" "$PKG${APELIN_PREFIX}/usr/bin/toggletether"
chmod 755 "$PKG${APELIN_PREFIX}/usr/bin/toggletether" \
          "$PKG${APELIN_PREFIX}/Library/MobileSubstrate/DynamicLibraries/TetherMeReborn.dylib"

VERSION="$(sed -n 's/^Version: //p' control | head -1)"
sed -e "s/^Architecture:.*/Architecture: $APELIN_ARCHITECTURE/" control > "$PKG/DEBIAN/control"

dpkg-deb -b --root-owner-group "$PKG" "$APELIN_PACKAGE_DIR/com.tmr.tethermereborn_${VERSION}_${APELIN_ARCHITECTURE}.deb"
echo "package written:"
ls -l "$APELIN_PACKAGE_DIR"
