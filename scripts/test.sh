#!/usr/bin/env bash
set -euo pipefail

project="$(cd "$(dirname "$0")/.." && pwd)"
manifest="$project/core/Cargo.toml"

cargo fmt --manifest-path "$manifest" --all -- --check
cargo test --manifest-path "$manifest" --workspace --locked
cargo run --manifest-path "$manifest" --locked -p malachi-testkit
for profile in "$project/examples/config.yaml" "$project/examples/config.full.yaml" "$project/examples/config.surge.conf" "$@"; do
  cargo run --manifest-path "$manifest" --locked -p malachi-testkit -- "$profile"
done
