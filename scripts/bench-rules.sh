#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../core"
cargo test --release --locked -p malachi-core --lib benchmark_rule_index -- --ignored --nocapture
