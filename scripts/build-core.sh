#!/usr/bin/env bash
set -euo pipefail

project="$(cd "$(dirname "$0")/.." && pwd)"
export MACOSX_DEPLOYMENT_TARGET=14.0

cargo rustc --manifest-path "$project/core/Cargo.toml" --locked \
  --release -p malachi-ffi --target aarch64-apple-darwin --lib -- --print native-static-libs
