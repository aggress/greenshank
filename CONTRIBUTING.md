# Contributing

Thank you for helping. Greenshank deploys software as root on other people's machines,
so it takes changes carefully. Please read this first: it saves your time as well as ours.

## What contributions are accepted

- Bug fixes, each with a test that fails before the fix.
- Docs, examples and tests.
- Support for a platform that CI covers.
- Features agreed in an issue first. Open the issue before you write the code.

## What is declined

- Features that weren't agreed in an issue, and anything listed under Non-goals in the
  README.
- New dependencies, languages or services without a discussion first.
- Telemetry, and ties to a vendor.
- Large refactors.
- Bulk AI output that the author can't explain.
- Outside changes to `.github/`, the release files or the security files
  (`SECURITY.md`, `docs/security-model.md`).

## AI-assisted contributions

AI-assisted work is welcome. Say so in the pull request: add an `Assisted-by:` trailer
naming the tool (the PR template asks for it). You must be able to explain every line of
the change.

## DCO

Every commit must be signed off under the
[Developer Certificate of Origin](https://developercertificate.org/): `git commit -s`.
CI checks it on pull requests. There is no CLA.

## Building and testing locally

You need:

- Linux (tested on Ubuntu 26.04, x86_64);
- the Rust toolchain in `rust-toolchain.toml` (rustup installs it on first use);
- `cargo-nextest` and `cargo-deny`: `cargo install --locked cargo-nextest cargo-deny`;
- for the browser tests only: Node.js (a current LTS), `openssl`, and Playwright's browsers.

Then run the same checks CI runs:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo nextest run --workspace --locked
cargo deny check
```

**Skipped tests.** About 20 tests are marked ignored and show as skipped. Most need the
host to provide what `gshank check` provides: bubblewrap (`bwrap`) and cargo-nextest for the
sandbox escape tests, or a systemd user manager (`systemd-run --user`) for the lease and
unit tests. Turn them on with `--features gshank/host-tests` on a host that has those. One
needs a no-network sandbox and one runs only as root in a throwaway VM. `cargo nextest list --run-ignored only`
lists them; each one's `#[ignore = "…"]` says what it needs.

**Browser tests** (the approval page in Chromium, Firefox and WebKit):

```sh
cd tests/ui && npm ci && npx playwright install && cd ../..
tests/ui/browsers.sh                 # all three engines
BROWSER=firefox tests/ui/run.sh      # one engine
```

`npx playwright install --with-deps` also installs the browsers' system packages with sudo:
run that only with the host owner's go-ahead. They build a test server, put it behind a local TLS front end for `greenshank.example.com`,
and clean up after themselves.

## Code style

- `rustfmt` with the repo's `rustfmt.toml`, and clippy with no warnings.
- `unsafe` only for a system call the standard library lacks (`openat2`, `flock`,
  `fchmod` on an open file and the like), each block with a `// SAFETY:` comment saying
  why it holds.
- Errors say what went wrong and what to do, in plain words.
- One fix, one regression test.
- New test data uses example names: RFC 5737 and RFC 3849 addresses, `example.com`, users
  such as `alice`. Older tests also use private ranges such as `10.0.0.x` and made-up paths.

## Design notes the comments cite

Many code comments cite a design note as `docs/<name>.md` with a section number, such as
`docs/apply-root.md §3`. Those notes are the maintainers' working designs and aren't
published in this repository yet; `docs/security-model.md` and `ARCHITECTURE.md` are. The
code and its tests are the reference: if a comment points at a note you can't read and the
code isn't clear without it, open an issue and we'll explain it in the code.
