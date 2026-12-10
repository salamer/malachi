#!/bin/zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VENDOR="$ROOT/third_party/swift-protobuf"
OUT="$ROOT/app/Sources/Malachi/Generated"
mkdir -p "$OUT"

if [[ ! -x "$VENDOR/.build/out/Products/Release/protoc-gen-swift" && ! -x "$VENDOR/.build/release/protoc-gen-swift" ]]; then
  swift build -c release --package-path "$VENDOR" --product protoc-gen-swift
fi
if [[ -x "$VENDOR/.build/out/Products/Release/protoc-gen-swift" ]]; then
  PLUGIN="$VENDOR/.build/out/Products/Release/protoc-gen-swift"
else
  PLUGIN="$VENDOR/.build/release/protoc-gen-swift"
fi

protoc \
  --proto_path="$ROOT/proto" \
  --plugin=protoc-gen-swift="$PLUGIN" \
  --swift_out="$OUT" \
  "$ROOT/proto/malachi.proto"
