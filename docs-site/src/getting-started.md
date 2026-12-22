# Getting started

You need Ubuntu 26.04 (x86_64) with systemd, OpenSSH and bubblewrap, and Rust from the
repository's `rust-toolchain.toml`.

1. Build the programs:

   ```sh
   git clone https://github.com/aggress/greenshank
   cd greenshank
   cargo build --release --locked
   ```

2. Put the programs in place (each `root:root 0755`): `gshank` in `/usr/local/bin`,
   `gshank-server` in `/services/greenshank/bin` on the server, and `gshank-receive`,
   `gshank-recv-helper` and `gshank-apply-root` in `/services/greenshank-receive/bin` on each
   target. Each answers `--help`.

   Then set up the server and start it, and then a target: a gated target's `envs.toml`
   needs your passkey's public key, which the server's Passkeys page shows once you
   register one. A step-by-step guide isn't written yet; the
   repository's [examples/deploy/](https://github.com/aggress/greenshank/tree/main/examples/deploy)
   folder holds the config files and systemd units a working setup uses, each commented,
   and `target/envs.toml` is an example target with one gated env (every deploy needs your
   passkey), explained line by line.

3. In a project's repo, add a `gshank.toml`:

   ```toml
   [project]
   name = "myproject"

   [build]
   steps = [
     { cargo = "build", args = ["--release"] },
     { test = "nextest" },
   ]
   ```

4. Check, release and deploy:

   ```sh
   gshank check --wait
   gshank release myproject --commit "$(git rev-parse HEAD)" --release v0.1.0
   gshank deploy myenv --build <n>
   ```
