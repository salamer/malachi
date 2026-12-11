#!/bin/zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$ROOT/dist/Malachi.app"
BIN="$APP_DIR/Contents/MacOS"
RES="$APP_DIR/Contents/Resources"
SDK="$(xcrun --sdk macosx --show-sdk-path)"
export MACOSX_DEPLOYMENT_TARGET=14.0

"$ROOT/scripts/generate-swift.sh"

echo "构建 Rust 内核"
NATIVE="$("$ROOT/scripts/build-core.sh" 2>&1 | tee /dev/stderr | sed -n 's/note: native-static-libs: //p' | tail -n 1)"
TARGET_BASE="${CARGO_TARGET_DIR:-$ROOT/core/target}"
LIB="$TARGET_BASE/aarch64-apple-darwin/release/libmalachi_ffi.a"
if [[ ! -f "$LIB" ]]; then
  echo "没有找到 $LIB" >&2
  exit 1
fi

VENDOR="$ROOT/third_party/swift-protobuf"
if [[ -d "$VENDOR/.build/out/Products/Release" ]]; then
  SWIFT_OUT="$VENDOR/.build/out/Products/Release"
else
  SWIFT_OUT="$VENDOR/.build/release"
fi

echo "编译 SwiftUI"
rm -rf "$APP_DIR"
mkdir -p "$BIN" "$RES/examples"
cp "$ROOT/app/Info.plist" "$APP_DIR/Contents/Info.plist"
cp "$ROOT/examples/"* "$RES/examples/"

swiftc \
  -parse-as-library \
  -O \
  -target arm64-apple-macosx14.0 \
  -sdk "$SDK" \
  -module-name Malachi \
  -I "$SWIFT_OUT" \
  -o "$BIN/Malachi" \
  "$ROOT/app/Sources/Malachi/"*.swift \
  "$ROOT/app/Sources/Malachi/Generated/"*.swift \
  "$SWIFT_OUT/SwiftProtobuf.o" \
  -L "$(dirname "$LIB")" \
  -lmalachi_ffi \
  -framework SwiftUI \
  -framework Charts \
  -framework AppKit \
  -framework Foundation \
  -framework Security \
  -framework CoreFoundation \
  -framework SystemConfiguration \
  -framework CoreServices \
  ${=NATIVE}

codesign --force --sign - "$APP_DIR"
echo "已生成 $APP_DIR"
