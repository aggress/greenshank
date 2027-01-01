# AGENTS.md

How to build, test and style this repository. For what Greenshank is, read README.md and
ARCHITECTURE.md; for what contributions are accepted, and the browser tests, CONTRIBUTING.md.

## Toolchain

- Rust from `rust-toolchain.toml` (MSRV: `rust-version` in the workspace `Cargo.toml`).
- `cargo-nextest` for tests and `cargo-deny` for licences, bans and sources.
- Linux only: the receiver and the sandbox use Linux system calls.

## Commands

```sh
cargo fetch --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo nextest run --workspace --locked
cargo deny check
cargo build --release --locked
```

Tests that need bubblewrap, cargo-nextest or a systemd user manager are marked ignored; each
one's `#[ignore = "…"]` says what it needs. Don't turn them on unless the person you work for
asks: with `--features gshank/host-tests` they start user units, probe the network and,
unsandboxed, try to write to `/etc` and `/usr` (never run them as root). Inside a sandbox, set
`GSHANK_SKIP_ESCAPE_TESTS=1`. Two others need a no-network sandbox or a throwaway root VM;
leave them.

## Rules

- `unsafe` only for a system call the standard library lacks, each block with a
  `// SAFETY:` comment.
- Every bug fix comes with a regression test that fails before the fix.
- Errors say what went wrong and what to do, in plain words.
- Don't change `.github/`, the release files, `SECURITY.md` or `docs/security-model.md`, and
  never weaken a check to make it pass.
- No new dependency without an issue that agrees it first.
- New test data uses example names: RFC 5737 and RFC 3849 addresses, `example.com`, users
  such as `alice`. Older tests also use private ranges such as `10.0.0.x` and made-up paths.
- Every commit carries a DCO sign-off (`git commit -s`).
- AI-assisted work says so: an `Assisted-by:` line naming the tool in the pull request
  description (the template has the line).
