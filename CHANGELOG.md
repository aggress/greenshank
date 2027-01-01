# Changelog

All notable changes to Greenshank are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (while it is 0.x, a minor version may break
things; see Status in the README).

## [Unreleased]

### Changed

- `[web] theme_names = { css, before_paint, js }` names a followed shared kit's files
  (`house_kit`); the defaults are `kit.css`, `kit-theme.js` and `kit.js`. A kit whose files have
  other names needs the setting, added in the same step as this version (an older server
  refuses the key). Without it, such a kit's releases are refused and `theme_dir`'s kit or the
  plain look is served.

## [0.3.39] - 2027-01-01

### Added

- Root's seal on each job step on the build host (`gshank-server seal start|stop`, run by the job
  units as root): root's own copy of each job is what runs, what each step leaves is copied out,
  the build's folders are root's and checked between steps, and root writes each step's verdict.
  The server no longer needs the job users' groups. Needs the new job units installed in the
  same sitting: the old units can't open a job.
- Root's build line: a root unit (`gshank-sign@`, its key by `LoadCredential=`) replays each
  successful build from root's copies and signs a line naming the commit, its place on main, the
  artifact, every job, the checks and the test list, and for each env the last-deployed commit
  with its diff, notes and subjects. With `[build_host] line_key` set, the server asks for it,
  checks it and stores it (schema 29); `gshank build N` says "build line: verified", "present,
  not verified" or "none". Nothing acts on the line yet.
- A release build runs the project's own `cargo deny check` (its deny.toml, offline) and, for
  `test = "nextest"` with args, `cargo nextest` through `[build] cargo_nextest`.

### Changed

- A release build no longer waits for the build host to re-clean old build folders whose clean
  was already tried; prune tries them again when they are old.
- The web page: a command of 40 characters or fewer keeps its Copy button beside it on a phone;
  the project filter and the lock period use the shared kit's drop-down.

## [0.3.38] - 2026-12-31

### Added

- A root step's outcome carries its last `SUMMARY` line and its exit status, cleaned (no
  invisible characters, terminal escapes followed as a terminal does) and at most 300 bytes;
  `gshank root-step N` and the step's page show it. A script's SUMMARY must hold no secrets:
  it is readable by anyone who may see the step and by local accounts on its host.
- The receiver's status says whether its host takes root steps and from which projects; the
  server refuses a step the host won't take when it is asked for, not after approval.
- `[build_reads]` in server.toml: one named, unscoped agent account (never the shared one) may
  save a listed project's released builds, each read audited, none sent unaudited. Empty by
  default.
- The reply to a new root step says, on its own line, what will run as root.

### Changed

- The CLI ends quietly with 141 when its output is closed (`gshank … | head`).
- The audit failure line in the journal names who asked for what.

## [0.3.37] - 2026-12-31

### Added

- A root step's output is kept. `gshank-apply-root` copies the script's stdout and stderr, in
  order, to the terminal and to `/var/log/<dir>/step-<n>.log` (`[root] log_dir`, default
  `gshank-root-steps`), readable by `[root] log_group` when set. A folder already there is used
  only when it is exactly as apply-root makes it. Anything a step leaves running must send its
  own output elsewhere: a plain `nohup` dies once apply-root ends.
- An approved root step's card on the overview holds its short code, with its own Copy button;
  its "I've run it" is folded away where the host reports how its steps end.
- Approval pages open with the project's name and what it does; a root step's decision comes
  first. A waiting mesh table leads /mesh with its own code and button.
- Each release build runs the project's own check steps, and records each result and what
  defines passing. `gshank build` and `gshank deployment` take `--limit N` and `--json`.
- A step killed by a SIGKILL Greenshank didn't send (cargo's, nextest's or the shell's 137) is
  reported as most likely out of memory, naming its lease.

### Changed

- Approve waits at most 40 s for the machine to confirm it is still where the page left it,
  then says nothing was sent. The page says when a sign-in has expired or Greenshank didn't
  answer, instead of failing silently.
- A build refuses an export that isn't exactly its commit.
- apply-root reads the whole export, bounded; a root step's script ends its own way on Ctrl-C
  or a closed terminal, and the step is recorded as failed.
- The receiver's seed-applied closes the gap for releases sealed before root's record.
- The locks page shows both freeze files; a refused root-step request names the waiting step's
  project.
- `project-archive.sh restore` puts autostart back in the same run; `restore --finish` is kept
  and answers unchanged. The host's root-step wrapper takes the same argument tokens a root
  step does.

## [0.3.36] - 2026-12-28

### Added

- A root step reports how it ended. `gshank-apply-root` records whether each step ran, failed or
  was declined; the receiver's status passes it on, and the server closes the step by itself,
  so no one marks it run by hand.
- The account that asked for a root step can withdraw it while it waits for approval
  (`gshank root-step <n> --withdraw`).
- `gshank root-step --why <text>`: a one-line reason, at most 120 characters, shown with the
  project and script on the approval page, in the approval list, in `gshank root-step` and in
  refusals (to accounts that may see that project).
- The approval page flags a release whose commit isn't on main, and names its branches.
- A release whose commit has no Cargo.toml (a CSS and JS kit, say) builds: it runs its own `run`
  steps offline and ships `include` and `deploy/`. The build host must be at 0.3.36.

### Changed

- A root step whose deployment ended without deploying closes by itself, instead of waiting a
  day for approval it can never get.
- The receiver's root helper accepts a deploy's own verbs (stop, start, switch, snapshot,
  restore, the hooks and root installs) only from inside that deploy, and `apply` only for the
  release root sealed last, once. Upgrade every receiver.
- The server's database schema is 25 (two columns for root steps). An older server refuses it.

## [0.3.35] - 2026-12-26

### Changed

- A release build's compile step runs at most 8 jobs (`CARGO_BUILD_JOBS`), and its tests at most
  8 whatever the project asks for. With no limit, cargo ran one job per core, and one project's
  compile used 18.5 GiB and stalled the build host. The build host accepts a request above the
  cap from an older server, and runs it at 8.

### Added

- `gshank root-step --host H` and `--open`: one host's steps, or only those still open
  (waiting for the approver, being sent, or waiting on the host). Needs the server at 0.3.35;
  an older one ignores them and lists every step.

## [0.3.34] - 2026-12-24

### Added

- `gshank root-step --after-deployment N`: the step can't be approved until deployment N has
  deployed on its host. While a deployment of that project to that host is unfinished, a step
  that doesn't name the newest is refused, and approval waits while any of them is applying.
  The step's page says what it waits for in place of the approve button.

- `gshank-server demo [--port N]`: the web UI on example data at `http://127.0.0.1:N`, for a
  one-minute try. It reaches no machine, refuses every change and removes its temp folder on exit.
- `--help` on `gshank-server`, `gshank-receive` and `gshank-apply-root`.
- `examples/deploy/target/envs.toml`: an example target with one gated env, line by line.

### Changed

- Dependencies: jiff 1.1, ureq 3.6 (TLS stays on ring), object 0.41, zstd 0.14.5, clap 4.6.10.
- The web UI's built-in look (no theme kit set) is now Ledger: dense, square and data-first,
  with headings in a monospace face. Headings follow a theme kit's display face too. The
  README's GIFs and screenshots are remade in it.
- A root step that has run says so at the top of its page, with when and who marked it, and
  the owner's note when closed from the CLI.
- A check's sandbox uses the account's own home as its empty `$HOME`, not a fixed one.
- `gshank deploy-events` sends each message by running `$GSHANK_NOTIFY <project> <line>`, with
  no default program, and stops before sending when it isn't set, so no event is lost.

### Removed

- The old spelling of `lock = "lease"` and `[lease]` in `~/.config/gshank/config.toml`, read
  with a warning since 0.3.32.

### Fixed

- A deploy stops a service's sockets and path units with it, and restarts the service after
  the switch instead of starting it: a socket-activated service started again on the old
  release mid-deploy kept running it, and the deploy still passed. A listed service with
  `RefuseManualStop=yes` or `RefuseManualStart=yes` is now refused at check.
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
