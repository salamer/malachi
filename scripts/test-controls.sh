#!/usr/bin/env bash
# Real Swift → protobuf → C → Rust round trip. No network or system proxy.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
app="$root/app/Sources/Malachi"
cargo build --manifest-path core/Cargo.toml --locked -p malachi-ffi
lib="${CARGO_TARGET_DIR:-$root/core/target}/debug/libmalachi_ffi.a"
"$root/scripts/build-protobuf.sh" "$out"
libs=()
if [[ "$(uname -s)" == Darwin ]]; then
    SWIFTC="$(xcrun --find swiftc)"
    libs=(-framework AppKit -framework SwiftUI -framework Security -framework CoreFoundation -framework SystemConfiguration -framework CoreServices -liconv)
else
    SWIFTC="$(command -v swiftc)"
    libs=(-ldl -lpthread -lm)
fi
"$SWIFTC" -parse-as-library -I "$out" -I "$root/core/crates/malachi-ffi/include" \
    "$app/Model.swift" "$app/Bridge.swift" "$app/ProfileStore.swift" "$app/Generated/"*.swift \
    "$root/app/Tests/ControlSmoke.swift" "$out/SwiftProtobuf.o" "$lib" "${libs[@]}" -o "$out/test"
"$out/test"
