# Try the demo

`gshank-server demo` serves the real web pages on example data, on your own computer. It
needs no config, no other machine and no passkey, and it takes about a minute.

```sh
cargo run -p gshank-server -- demo        # from a clone of the repository
gshank-server demo --port 8091            # or a built gshank-server, on another port
```

It prints its address, by default <http://127.0.0.1:8090/>. Stop it with Ctrl-C.

## What you see

- **Builds**: three example projects (web, api and docs), with builds that passed, one that
  failed its tests, and one still running. Use the project filter at the top to show one
  project.
- **A build**: its log, its files and their SHA-256 hashes.
- **Deploys**: two deploys waiting for your approval, then the history on two example
  machines, hub1 and edge1: healthy, refused by the machine, and rolled back after a failed
  health check.
- **An approval page**: the red flags first (across the two waiting deploys: a release note,
  changed install scripts, a gate that is met, a root file change and a database migration),
  then what changed, then the exact statement your passkey would sign.
- **Locks**: one env locked for maintenance.

A bar under the top bar on every page says it is the demo.

## What it can't do

The demo is read-only and stays on your computer:

- It listens on 127.0.0.1 only, and answers only requests addressed to `127.0.0.1` or
  `localhost` at its port.
- It refuses every change: approve, reject, cancel, locks and passkeys all answer "This is a
  demo: nothing can be changed here."
- The machines are canned answers inside the demo itself. Nothing is sent anywhere, no ssh
  runs, and no build starts.
- Its store lives in a new temp folder (under `$TMPDIR`), removed when it stops.

Approving needs a passkey, so the Approve button is switched off on its approval pages, and
the page says so. To approve for real, set up a server and a target with the guides in
[Getting started](getting-started.md).

## The README's pictures

The screenshots and clips in the README come from the demo. `tests/ui/demo-media.sh` builds
the server, starts the demo, drives it in headless Chromium with Playwright, checks that each
page loads with the demo bar and no errors, and writes the pictures to `docs/media/`.
