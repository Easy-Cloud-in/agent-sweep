#!/usr/bin/env bash
# Build sweep in release mode and install it into ${PREFIX:-$HOME/.local}/bin.
# Examples:
#   ./scripts/install.sh
#   PREFIX=/usr/local sudo -E ./scripts/install.sh
set -euo pipefail
cd "$(dirname "$0")/.."

prefix="${PREFIX:-$HOME/.local}"
bin_dir="${prefix%/}/bin"

cargo build --release --locked
install -d -m 0755 "$bin_dir"
install -m 0755 target/release/sweep "${bin_dir}/sweep"
"${bin_dir}/sweep" --version
