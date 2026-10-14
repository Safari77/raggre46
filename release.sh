#!/bin/sh
cargo test --release && cargo clippy && cargo build --release && cargo release patch --no-publish --execute
