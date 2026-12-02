#!/bin/sh
set -euo pipefail

cargo +nightly udeps --all-targets
cargo test --release
cargo clippy
cargo build --release
cargo release patch --no-publish --execute
