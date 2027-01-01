<div align="center">

<img src="docs/media/logo.svg" width="84" alt="Greenshank logo">

# Greenshank

### Build, test and deploy for a few machines of your own, where the target checks your passkey before it changes anything

[![Licence: MIT OR Apache-2.0](https://img.shields.io/badge/licence-MIT%20OR%20Apache--2.0-blue)](#licence)

**[Try it](#try-it-in-a-minute) · [Built for](#built-for-one-owner-and-their-agents) · [At a glance](#at-a-glance) · [Install](#install) · [Configuration](#configuration) · [Architecture](ARCHITECTURE.md) · [Security](docs/security-model.md)**

</div>

Greenshank builds your Rust projects, runs their tests, and installs releases on your own
Linux machines. It is built on plain parts: Cargo and cargo-nextest for builds and tests,
bubblewrap for sandboxed checks, systemd for services, ssh for transport, and WebAuthn
passkeys for approval. What it adds is a deploy path where **the repo asks, the machine
decides, and you approve**. Each target keeps its own root-owned list of what a deploy may
touch, and checks your passkey signature itself, so the server that builds releases can't
deploy to a gated machine on its own.

<p align="center">
  <img src="docs/media/hero-dark.gif" alt="Five captioned steps in the dark theme of the built-in demo: the Builds page, the project filter cutting it to one project, a build still running with its log, the Deploys page with two deploys waiting, and an approval page with its diff and Approve switched off">
  <br>
  <sub>The built-in demo: Builds, the project filter, a running build, Deploys, and a deploy waiting for your passkey.</sub>
</p>

<p align="center">
  <img src="docs/media/hero-light.gif" alt="The same steps in the light theme">
  <br>
  <sub>The same, in the light theme.</sub>
</p>

## Try it in a minute

The server has a demo mode: the real web pages on example data, on your own computer.
It needs no config, no other machine and no passkey.

```sh
cargo run -p gshank-server -- demo        # from a clone of this repository
gshank-server demo                        # or with a built gshank-server
```

The first run builds it, which needs network: rustup fetches the Rust version pinned in
`rust-toolchain.toml`, and Cargo fetches the crates. Then open <http://127.0.0.1:8090/>
(`--port N` picks another port if 8090 is taken). You see three example
projects with builds that passed, failed and are still running, and deploys that are
live, waiting for approval, refused by their machine and rolled back.

The demo is safe to poke at. It listens on 127.0.0.1 only, refuses every change, reaches no
machine and starts no build. Its store lives in a new folder in your temp folder (`$TMPDIR`, or
`/tmp`), which is removed when you stop it with Ctrl-C. Approving needs a passkey, so on its approval pages the Approve button is
switched off, and the page says so.

## Words used here

- **Server**: the machine that runs `gshank-server`: it builds releases, keeps their
  history, and serves the web page where you approve deploys.
- **Build host**: where the server's release builds run, each in its own sandboxed unit. It
  can be the server's own machine.
- **Target**: a machine that receives releases and runs your apps.
- **Receiver**: `gshank-receive` on a target. The server reaches it over ssh with one key,
  and it does only what the target's own `envs.toml` allows.
- **Env**: one app on one target, an `[env.<name>]` table in that target's `envs.toml`.
  `gshank deploy <env>` names it.
- **Gated env**: an env where every deploy, lock and unlock needs your passkey touch, and
  the target checks that touch itself. An env with `gated = false` takes deploys from the
  server alone.
- **Passkey**: a WebAuthn key on your phone or computer, unlocked by your fingerprint, face
  or PIN.

More in [ARCHITECTURE.md](ARCHITECTURE.md) and on the [docs site](https://aggress.github.io/greenshank/).

## Built for one owner and their agents

- **Agents do everything except approve.** Coding agents run `gshank check`, `gshank
  release` and `gshank deploy` from the command line. A deploy to a gated env waits for
  your passkey touch on the web page, and the target checks that signature against the
  `passkeys` in its own `envs.toml`.
- **The machine decides what may change.** A target's root-owned `envs.toml` names the app
  folder, its user, its units in order, the root files it may take (`root_paths`, with
  owner and mode) and the paths a deploy must never touch (`secret_paths`). A release that
  asks for more is refused before anything changes, and the refusal names the line that
  would allow it.
- **Root changes are shown on the machine itself.** When a release changes a systemd unit
  or another root file, the deploy waits on the target until you run
  `sudo gshank-apply-root <env>`. It shows the diff from the real bytes and asks for the
  deploy's number before it installs anything.
- **Checks run sandboxed.** `gshank check` snapshots the working copy and builds and tests
  it in bubblewrap, with no network except while fetching crates. A pre-push hook refuses a
  push whose commit has no recorded pass.

## At a glance

| Area | What you get |
|---|---|
| Checks | `gshank check --wait`: a sandboxed build and test of the working copy, with a pre-push hook |
| Releases | `gshank release <project> --commit <sha> --release vX`: one hashed `.tar.zst` from a fresh clone, with every file's SHA-256 |
| Deploys | `gshank deploy <env> --build <n> --why <one sentence>`: an atomic switch of a `current` link, units restarted in order, a health check, and automatic rollback |
| Approval | A web page for phone and desktop: what will change, red flags first, one passkey touch |
| Root changes | `gshank-apply-root`: an exact list of root file kinds, shown and confirmed on the target |
| Identity | Callers are known by their Unix user on a local socket: no tokens to leak |

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/deploys-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/media/deploys-light.png">
    <img alt="The Deploys page: two deploys waiting for you, then the history, with healthy, refused and rolled-back deploys on two machines" src="docs/media/deploys-light.png">
  </picture>
  <br>
  <sub>Deploys: what waits for you first, then what happened on each machine.</sub>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/approval-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/media/approval-light.png">
    <img alt="An approval page: the release, its flags (a note, changed shipped files, a gate that is met), the release note, what changed, and the decision column with the approval window and Approve" src="docs/media/approval-light.png">
  </picture>
  <br>
  <sub>An approval page: the red flags first, then what changes, then one passkey touch (off in the demo).</sub>
</p>

## Integrations

- **systemd** (Ubuntu 26.04's) runs every service. Units are installed only from paths a
  target's `envs.toml` allows.
- **nginx and a sign-in proxy** sit in front of the web page, which listens on a Unix
  socket.
- **Prometheus**: the server and each receiver write metrics files that a node exporter's
  textfile collector can read.

## Install

Tested on Ubuntu 26.04 LTS, x86_64. The server and each target need systemd, OpenSSH and
bubblewrap.

No binary release is published yet, so you build from source.

1. **Build the programs.** You need rustup (it installs the Rust version pinned in
   `rust-toolchain.toml` on first use; `rust-version` in `Cargo.toml` is the oldest Rust
   the code builds with), a C compiler for the bundled SQLite, and about 4 GB of disk. A
   cold build takes a few minutes.

   ```sh
   git clone https://github.com/aggress/greenshank
   cd greenshank
   cargo build --release --locked
   ```

2. **Put the programs in place.** Every program is `root:root 0755`. The example units in
   [examples/deploy/](examples/deploy/) expect these paths:

   | Program | Machine | Path |
   |---|---|---|
   | `gshank` | wherever you and your agents work | `/usr/local/bin/gshank` |
   | `gshank-server` | the server and the build host | `/services/greenshank/bin/gshank-server` |
   | `gshank-receive` | each target | `/services/greenshank-receive/bin/gshank-receive` |
   | `gshank-recv-helper` | each target | `/services/greenshank-receive/bin/gshank-recv-helper` |
   | `gshank-apply-root` | each target | `/services/greenshank-receive/bin/gshank-apply-root`, linked from `/usr/local/sbin/gshank-apply-root` |

   Each program answers `--help` with its usage. `gshank-recv-helper`, the receiver's root
   helper, prints its usage and exits 1: it reads its root-owned settings before anything
   else and refuses every argument it doesn't know, `--help` included.

3. **Set up the server and each target.** Set up and start the server first: a gated
   target's `envs.toml` needs your passkey's public key, which the server's web page shows
   on its Passkeys page once you register a passkey there. A step-by-step guide isn't
   written yet. Until it is, [examples/deploy/](examples/deploy/) holds the files a working setup uses: the
   server's `server.toml` and units in `server/`, a build host's in `build-host/`, and a
   target's units and an example `envs.toml` with one gated env, explained line by line,
   in `target/`. Each file's comments say what it is for. To see the web UI first, try the
   demo above.

## Uninstall

- **Server:** stop and disable `gshank-server.service` and the build-host units, then
  remove the binaries, the units, and the server's folder (its database, artifacts and
  keys).
- **Target:** remove the receiver's line from the receiving account's `authorized_keys`,
  the `gshank-apply@.service` unit, the three binaries and `envs.toml`. Your apps' folders
  stay where they are.

## Configuration

Three files. **`gshank.toml`** lives in each repo and names its build steps (policy never
comes from a repo). **`server.toml`** is the server's: where things live and which Unix
users may do what. **`envs.toml`** lives on each target, root-owned, and says what a deploy
may touch there. A minimal `gshank.toml`:

```toml
[project]
name = "myproject"

[build]
steps = [
  { cargo = "build", args = ["--release"] },
  { test = "nextest" },
]
```

## About the name

The greenshank is a wading bird of marsh and shore, known for its ringing *tew-tew-tew*
call and its long green legs.

## Why it was built (the human written section)

As I was building out a software factory, I quickly worked out that manually deploying builds wasn't the way I wanted to go. But I also didn't want to use an existing CI/CD system. I wanted something that was tailored to my needs and ran locally. It's proven really effective and with the passkey authentication, I can trust agents to do certain things, and I'm the human in the loop for others.

## How it was built

Greenshank's code is written mostly by AI coding agents, directed, tested and reviewed by
a person. Every release passes `cargo fmt`, `clippy -D warnings`, the full test suite and
`cargo deny`. Code that runs as root, or that handles keys or permissions, also gets an
independent adversarial review and a run on a throwaway VM before it ships. See the
[security model](docs/security-model.md).

## Status and non-goals

Greenshank is 0.x. Until 1.0, a minor version (0.3 to 0.4) may change a config file's
keys or the statement format, and its CHANGELOG entry says how to move. A patch version
never does.

Non-goals:

- **A hosted CI service, or many users and teams.** Use GitHub Actions, GitLab CI or
  Woodpecker.
- **Languages other than Rust** for checks and builds. A release can still copy prebuilt
  files.
- **Container orchestration.** Use Kubernetes or Nomad.
- **Windows or macOS targets.** Targets are Linux with systemd.

## Signing and privacy

Every gated deploy, lock and unlock is a statement signed by your passkey, and the target
checks it. Release artifacts are named by their hash, and the target checks every file
against the manifest. Commits and binaries are not signature-signed yet.

Greenshank sends no telemetry.

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md): the crates, processes and pipeline
- [docs/security-model.md](docs/security-model.md): trust boundaries and what an attacker
  can do
- [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md),
  [CHANGELOG.md](CHANGELOG.md)

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option. Unless you explicitly state otherwise, any
contribution intentionally submitted for inclusion in the work by you, as defined in the
Apache-2.0 license, shall be dual licensed as above, without any additional terms or
conditions.
