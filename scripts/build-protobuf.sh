#!/usr/bin/env bash
# Build the vendored runtime as one object so the link does not depend on
# SwiftPM's changing build directories, architecture or module layout.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
out="${1:?missing module output directory}"
shift
mkdir -p "$out"
# Match the SDK selected by xcrun. A Swiftly toolchain earlier on PATH can be
# too old for the current macOS SDK and then fail to load Foundation.
if [[ "$(uname -s)" == Darwin ]]; then
  SWIFTC="$(xcrun --find swiftc)"
else
  SWIFTC="$(command -v swiftc)"
fi
"$SWIFTC" -parse-as-library -whole-module-optimization -swift-version 6 \
    -package-name SwiftProtobuf -module-name SwiftProtobuf -enable-upcoming-feature ExistentialAny \
    -emit-module -emit-module-path "$out/SwiftProtobuf.swiftmodule" \
    -emit-object -o "$out/SwiftProtobuf.o" "$@" \
    "$root/third_party/swift-protobuf/Sources/SwiftProtobuf/"*.swift
