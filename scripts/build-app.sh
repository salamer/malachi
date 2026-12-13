#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 ]]; then
  echo "构建 Malachi.app 需要 Apple Silicon 和 macOS。Linux 可运行 scripts/test.sh 和 scripts/test-controls.sh。" >&2
  exit 1
fi
SDK="$(xcrun --sdk macosx --show-sdk-path)"
SWIFTC="$(xcrun --find swiftc)"
export MACOSX_DEPLOYMENT_TARGET=14.0
mkdir -p "$ROOT/dist"
STAGE="$(mktemp -d "$ROOT/dist/.build.XXXXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
APP="$STAGE/Malachi.app"
BIN="$APP/Contents/MacOS"
RES="$APP/Contents/Resources"
SWIFT_OUT="$STAGE/modules"
if [[ "${1:-}" == "--regenerate" ]]; then
    "$ROOT/scripts/generate-swift.sh"
fi
echo "构建 Rust 内核"
"$ROOT/scripts/build-core.sh" 2>&1 | tee "$STAGE/native.log"
NATIVE="$(sed -n 's/.*native-static-libs: //p' "$STAGE/native.log" | tail -n 1)"
TARGET_BASE="${CARGO_TARGET_DIR:-$ROOT/core/target}"
LIB="$TARGET_BASE/aarch64-apple-darwin/release/libmalachi_ffi.a"
if [[ ! -f "$LIB" ]]; then
  echo "没有找到 $LIB" >&2
  exit 1
fi
# cargo rustc may skip a cached build and omit the native-static-libs note.
read -r -a NATIVE_ARGS <<< "${NATIVE:--liconv -lSystem -lc -lm}"
echo "构建 SwiftProtobuf 和 SwiftUI"
"$ROOT/scripts/build-protobuf.sh" "$SWIFT_OUT" -O -target arm64-apple-macosx14.0 -sdk "$SDK"
mkdir -p "$BIN" "$RES/examples"
cp "$ROOT/app/Info.plist" "$APP/Contents/Info.plist"
for example in config.yaml config.full.yaml config.surge.conf managed.surge.conf; do
    cp "$ROOT/examples/$example" "$RES/examples/"
done
cp "$ROOT/third_party/swift-protobuf/Sources/SwiftProtobuf/PrivacyInfo.xcprivacy" "$RES/"
cp "$ROOT/third_party/swift-protobuf/LICENSE.txt" "$RES/SwiftProtobuf-LICENSE.txt"
# Command Line Tools ship Swift but not SwiftUI's macro plugin. That plugin is in Xcode.
SWIFTUI_PLUGINS="/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/usr/lib/swift/host/plugins"
PLUGIN_ARGS=()
if [[ -e "$SWIFTUI_PLUGINS/libSwiftUIMacros.dylib" ]]; then
  PLUGIN_ARGS=(-plugin-path "$SWIFTUI_PLUGINS")
fi
"$SWIFTC" -parse-as-library -O -target arm64-apple-macosx14.0 -sdk "$SDK" \
  "${PLUGIN_ARGS[@]}" \
  -module-name Malachi -I "$SWIFT_OUT" -I "$ROOT/core/crates/malachi-ffi/include" \
  "$ROOT/app/Sources/Malachi/"*.swift "$ROOT/app/Sources/Malachi/Generated/"*.swift \
  "$SWIFT_OUT/SwiftProtobuf.o" "$LIB" -framework SwiftUI -framework Charts \
  -framework AppKit -framework Foundation -framework Security -framework CoreFoundation \
  -framework SystemConfiguration -framework CoreServices "${NATIVE_ARGS[@]}" -o "$BIN/Malachi"
codesign --force --sign - "$APP"
codesign --verify --strict "$APP"
DEST="$ROOT/dist/Malachi.app"
if [[ -e "$DEST" ]]; then mv "$DEST" "$STAGE/previous.app"; fi
if ! mv "$APP" "$DEST"; then
  if [[ -d "$STAGE/previous.app" ]]; then mv "$STAGE/previous.app" "$DEST"; fi
  exit 1
fi
echo "已生成 $DEST"
