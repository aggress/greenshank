# AGENTS.md

How to build, test and style this repository. For what Greenshank is, read README.md and
ARCHITECTURE.md.

## Toolchain

- Rust from `rust-toolchain.toml` (MSRV: `rust-version` in the workspace `Cargo.toml`).
- `cargo-nextest` for tests and `cargo-deny` for licences, bans and sources.
- Linux only: the receiver and the sandbox use Linux system calls.

## Commands

```sh
cargo fetch --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace --locked
cargo deny check
cargo build --release --locked
```

Tests that need root or a real systemd sit behind the `gshank/host-tests` feature and skip
themselves when they can't run.

## Rules

- `unsafe` only for a system call the standard library lacks, each block with a
  `// SAFETY:` comment.
- Every bug fix comes with a regression test that fails before the fix.
- No new dependency without an issue that agrees it first.
- New test data uses example names: RFC 5737 and RFC 3849 addresses, `example.com`, users
  such as `alice`. Older tests also use private ranges such as `10.0.0.x` and made-up paths.
- Every commit carries a DCO sign-off (`git commit -s`).
