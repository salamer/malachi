#!/bin/zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CORE="$ROOT/core"
APP_DIR="$ROOT/dist/Malachi.app"
BIN="$APP_DIR/Contents/MacOS"
RES="$APP_DIR/Contents/Resources"
SDK="$(xcrun --sdk macosx --show-sdk-path)"

echo "构建 Rust 内核"
cd "$CORE"
cargo build --release -p malachi-ffi

LIB_DIR="${CARGO_TARGET_DIR:-$CORE/target}/release"
if [[ ! -f "$LIB_DIR/libmalachi_ffi.a" ]]; then
  echo "没有找到 libmalachi_ffi.a" >&2
  exit 1
fi

NATIVE="$(cargo rustc --release -p malachi-ffi -- --print native-static-libs 2>&1 | sed -n 's/note: native-static-libs: //p' | tail -n 1)"

echo "编译 SwiftUI"
rm -rf "$APP_DIR"
mkdir -p "$BIN" "$RES/examples"
cp "$ROOT/app/Info.plist" "$APP_DIR/Contents/Info.plist"
cp "$ROOT/examples/"*.yaml "$RES/examples/"

swiftc \
  -parse-as-library \
  -O \
  -target arm64-apple-macosx14.0 \
  -sdk "$SDK" \
  -module-name Malachi \
  -o "$BIN/Malachi" \
  "$ROOT/app/Sources/Malachi/"*.swift \
  -L "$LIB_DIR" \
  -lmalachi_ffi \
  -framework SwiftUI \
  -framework AppKit \
  -framework Foundation \
  -framework Security \
  -framework CoreFoundation \
  -framework SystemConfiguration \
  -framework CoreServices \
  ${=NATIVE}

codesign --force --sign - "$APP_DIR"
echo "已生成 $APP_DIR"
