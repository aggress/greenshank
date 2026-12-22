# Architecture

Greenshank is a build, test and deploy system for a few machines owned by one person. One
server builds releases. Each target machine runs a small receiver that decides for itself
what a deploy may change. A deploy to a gated machine runs only after the owner approves it
with a passkey.

The rule underneath it all: **the repo asks, the machine decides, the owner approves.** A
repo's `gshank.toml` says what to build and ship. A target's root-owned `envs.toml` says
what may change there. A release that asks for more than `envs.toml` allows is refused
before anything changes, and the refusal names the line that would allow it.

## Workspace

| Crate | What it is |
|---|---|
| `crates/gshank` | The `gshank` command line, run in a repo by people and agents: `check`, `release`, `deploy`, `wait`, `show`, the pre-push hook. Runs checks in a sandbox. |
| `crates/gshank-server` | `gshank-server`: the SQLite state, the CLI socket, release builds, deploys, and the web approval page. |
| `crates/gshank-receive` | Installed on each target: `gshank-receive` (a forced ssh command), `gshank-recv-helper` (does the work as the app's user) and `gshank-apply-root` (the few root changes, run by the owner with sudo). |
| `crates/gshank-core` | Shared types: `gshank.toml`, run records, summaries, exit codes, careful file helpers. |
| `crates/gshank-parse` | Parsers for cargo's JSON diagnostics and nextest's JUnit output. No I/O. |
| `crates/gshank-statement` | The canonical deploy, lock and unlock statements that a passkey signs. One strict parser, shared by the server and every target. No dependencies. |
| `crates/gshank-passkey` | Checks a WebAuthn ES256 assertion over a statement's SHA-256, against pinned keys and an origin. |
| `crates/gshank-table` | The signed peer-table format for an optional WireGuard mesh between targets. |

## Process model

- **`gshank-server`** is one long-running process (tokio). It listens on a Unix socket for
  the CLI and on another for the web page, which sits behind a reverse proxy and a
  sign-in. It never trusts what a caller says about itself: the kernel reports the
  caller's Unix user on the socket (`SO_PEERCRED`), and `server.toml` maps users to roles.
- **Builds** run one at a time in a separate build-host service, as their own user
  (`gshank-build`) in a systemd unit, from a fresh clone of the exact commit.
- **Checks** (`gshank check`) run on the developer's machine, in a sandbox, from a snapshot
  of the working copy.
- **On a target**, the server connects over ssh to a forced command. Nothing on the target
  runs as a daemon.

## The pipeline

1. **Check.** `gshank check` snapshots the working copy, builds and tests it, and can
   record a pass. The pre-push hook refuses a push whose commit has no recorded pass.
2. **Release.** `gshank release <project> --commit <sha> --release vX` asks the server to
   build that exact commit. The result is one `.tar.zst` artifact, named by its hash, with
   a manifest of every file's SHA-256.
3. **Deploy.** `gshank deploy <env> --build <n>` writes a deploy statement: the env, host,
   artifact hash, sequence number and time. For a gated env the owner reads it on the web
   page and signs it with a passkey.
4. **Receive.** The target's receiver checks the statement itself, against its own
   `envs.toml`, its own list of passkeys and its own record of used sequence numbers. It
   then unpacks the artifact safely, runs the release's preflight and install scripts as
   the app's user, switches the `current` link to the new release, restarts the units in
   the order `envs.toml` gives, and runs the health check. If health fails, it switches
   back.
5. **Root changes.** A release whose root files (a systemd unit, a script in
   `/usr/local/bin`, and a short list of others) differ from the installed ones waits on
   the target. The owner runs `sudo gshank-apply-root <env>`, which checks the approval
   again, shows the change from the real bytes, and asks for the deploy's number before
   installing.

## Bundled parts

- The web page is server-rendered HTML, a little JavaScript for the passkey ceremony, and
  CSS, all built into the binary. A theme folder can replace the look at run time.
- SQLite is compiled in (`rusqlite` with `bundled`).
- No telemetry. If `server.toml` names a `metrics` file, the server writes Prometheus
  metrics there for your own monitoring to read.

See [docs/security-model.md](docs/security-model.md) for the trust boundaries.
