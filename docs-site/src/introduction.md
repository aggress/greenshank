# Introduction

Greenshank builds your Rust projects, runs their tests, and installs releases on your own
Linux machines. Coding agents and people use the same command line. A deploy to a gated
machine waits until you approve it with a passkey, and the target checks that signature
itself.

The rule underneath it all: **the repo asks, the machine decides, you approve.**

- A repo's `gshank.toml` says what to build and which files to ship.
- A target's root-owned `envs.toml` says what a deploy may change there.
- Your passkey signs each gated deploy, and the target checks it.

Start with [Getting started](getting-started.md), or read the
[architecture](architecture.md) and the [security model](security-model.md).
