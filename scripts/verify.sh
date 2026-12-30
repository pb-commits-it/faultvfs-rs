#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"

cargo fmt --all -- --check

if command -v rustup >/dev/null 2>&1 && rustup toolchain list | grep -q '^1\.85\.0'; then
  cargo +1.85.0 check --lib --no-default-features --offline --locked
  cargo +1.85.0 check --all-targets --all-features --offline --locked
else
  if [ "${MSRV_CHECK:-0}" = "1" ]; then
    echo "FAIL: MSRV_CHECK=1 requested but rustup toolchain 1.85.0 is not installed" >&2
    exit 1
  fi
  echo "SKIP: rustup toolchain 1.85.0 not installed (MSRV 1.85.0 check skipped)" >&2
fi

cargo clippy --all-targets --no-default-features --offline --locked -- -D warnings
cargo clippy --all-targets --all-features --offline --locked -- -D warnings
cargo test --all-targets --no-default-features --offline --locked
cargo test --all-targets --all-features --offline --locked
cargo test --doc --no-default-features --offline --locked
cargo test --doc --all-features --offline --locked
cargo test --test trophy_case --release --offline --locked
cargo build --bin faultvfs-replay --no-default-features --offline --locked
cargo bench --no-run --offline --locked
