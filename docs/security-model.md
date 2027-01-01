# Security model

Greenshank is built so that **the machine that builds releases cannot deploy to a gated
machine on its own**. The target checks the owner's passkey signature itself. This page
says where the trust boundaries are, what the defaults are, where secrets live, and what an
attacker in each position can and cannot do.

## Trust boundaries

| Part | Trusted for | Not trusted for |
|---|---|---|
| The owner's passkey | approving a deploy, lock or unlock | nothing else: it never leaves the owner's device |
| A target's `envs.toml` (root-owned) | what a deploy may change on that machine: the app folder, user, units in order, root paths, secret paths, passkeys, origin | — |
| `gshank-apply-root` (run by the owner with sudo) | installing the few root files a release ships, after checking the approval again | — |
| `gshank-receive` and its helper (an unprivileged account) | unpacking a release and switching to it, inside `envs.toml`'s limits | approving anything |
| `gshank-server` | building, keeping records, drawing the approval page | deciding what a gated target accepts |
| A project's repo and `gshank.toml` | asking for a build and a set of files | policy: policy never comes from a repo |
| Agents and other CLI users | starting checks, builds and ungated deploys their role allows | approving a gated deploy |
| Build logs, commit messages, release notes | nothing: shown fenced and marked untrusted | — |

## Defaults

- A gated env refuses any deploy without a valid passkey assertion over the exact
  statement: env, host, app, artifact hash, sequence number and time window.
- Each sequence number is recorded as used before anything else happens, so an approval
  can't be replayed. A root change waiting on a target expires 24 hours after approval.
- Root files go only to paths `envs.toml` lists, with the owner and mode it names. A unit
  installed this way may not run as root or gain privileges. Paths in `secret_paths` are
  never written, read or shown.
- The CLI socket identifies callers by their Unix user (`SO_PEERCRED`). There are no tokens
  to steal.
- `gshank check` runs a project's code in a bubblewrap sandbox with no network (except
  while fetching dependencies), its own worktree and cache, and nothing else of the user's
  home.
- The approval page checks the request's origin and needs a passkey touch for every change.
  A stolen sign-in cookie alone can't approve anything.

## Where secrets live

- **Passkeys** stay on the owner's device. Targets hold only the public keys, in their
  root-owned `envs.toml`.
- **The server's ssh key** for reaching targets is a file named in `server.toml`, readable
  only by the server's account. On each target it can run only the forced command
  `gshank-receive`.
- **App secrets** are never read by Greenshank. A target's `secret_paths` keeps every deploy
  away from them.

## What an attacker can and cannot do

**An attacker who controls the build server** can:

- refuse or delay builds and deploys;
- show a misleading approval page, for example a tampered artifact under a real release's
  name. The owner's passkey would then sign the tampered artifact's hash. The defence is
  the target's own screen in `gshank-apply-root` and the short codes that let the owner
  compare both screens, plus rebuilding a release elsewhere and comparing hashes;
- deploy freely to ungated envs.

They cannot:

- deploy to a gated env without a fresh passkey touch;
- replay an old approval, or move one approval to another env, host or artifact;
- install root files: only the owner, with sudo on the target, starts that.

**An attacker who controls a release's contents** (a malicious dependency or commit) can
run code as the app's own user on the target, as any deploy of that code would. They cannot
write outside the paths `envs.toml` allows, touch `secret_paths`, or change root files
without the owner seeing the diff on the target and typing its number.

**An attacker with a CLI account** can do only what its role in `server.toml` allows: an
agent role can check, build and deploy to ungated envs of its own projects. It can't
approve.

**An attacker who compromises the receiver's account on a target** can refuse or delay, and
can bring back an approved but not yet applied root change within its 24 hours, which the
owner would still see and confirm. They can't install root files, make a unit run as root,
or skip the check after install. For a gated env they can't switch it back to an older
release, start one again, restore a snapshot, or stop and start the app at will: the root
helper accepts a deploy's verbs (root files included) from that account only from inside the
env's own deploy unit, for that deploy's releases, and starts only the release root sealed
last, once, and only when it changes no root files (security audit 27 Dec, F1;
`crates/gshank-receive/src/gate.rs`). Each receiver upgrade runs the operator's `seed-applied <env>`
in its hold, so a release sealed before root kept that record can't be started either. They can still interrupt a deploy they started and leave
the app stopped. An ungated env's seal checks no passkey, so there they can seal and run an
older artifact under a new number. A module env's verbs were already limited by its own
checks and records (docs/module-envs.md).

## Install paths

The server's defaults live under `/services/greenshank/`, and each target's receiver under
`/services/greenshank-receive/`. The receiver's path is compiled in on purpose:
`gshank-apply-root` runs as root and trusts only that root-owned folder, never a path it
is given.

## Unsafe code

`unsafe` is used only for Linux system calls the standard library lacks: `openat2` with
`RESOLVE_NO_SYMLINKS`, `flock`, `fchmod` on an open file and the like, so that paths are
opened without following links an attacker could swap in. Each block is small and stays
next to the call it wraps.
