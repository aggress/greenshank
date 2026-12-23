# Changelog

All notable changes to Greenshank are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (while it is 0.x, a minor version may break
things; see Status in the README).

## [Unreleased]

### Added

- `gshank-server demo [--port N]`: the web UI on example data at `http://127.0.0.1:N`, for a
  one-minute try. It reaches no machine, refuses every change and removes its temp folder on exit.
- `--help` on `gshank-server`, `gshank-receive` and `gshank-apply-root`.
- `examples/deploy/target/envs.toml`: an example target with one gated env, line by line.

### Changed

- Dependencies: jiff 1.1, ureq 3.6 (TLS stays on ring), object 0.41, zstd 0.14.5, clap 4.6.10.
- The web UI's built-in look (no theme kit set) is now Ledger: dense, square and data-first,
  with headings in a monospace face. Headings follow a theme kit's display face too. The
  README's GIFs and screenshots are remade in it.
- A check's sandbox uses the account's own home as its empty `$HOME`, not a fixed one.
- `gshank deploy-events` sends each message by running `$GSHANK_NOTIFY <project> <line>`, with
  no default program, and stops before sending when it isn't set, so no event is lost.

### Removed

- The old spelling of `lock = "lease"` and `[lease]` in `~/.config/gshank/config.toml`, read
  with a warning since 0.3.32.

### Fixed

- Without a theme kit, the Builds and Deploys project filter showed its Show button even with
  script on; `hidden` now wins over a button's display.

## [0.3.33] - 2026-12-22

### Added

- A project filter at the top of the Builds and Deploys pages (`?project=<name>`).
- `[web] every_session_projects` in server.toml: the projects whose approval pages warn that
  the release replaces a tool every agent session runs. It was a fixed list.

### Changed

- Licensed under MIT OR Apache-2.0, at your option (it was Apache-2.0 only).
- Module envs name their program in `envs.toml` (`program`, `unit`, `release_dir`,
  `pass_metric`, `env_only`) instead of assuming one monitoring program.
- The journal-reader env is any one env with `journal_reader` set, named in `envs.toml`
  rather than in the code.

## [0.3.32] - 2026-12-22

Earlier versions were private and are not listed.
