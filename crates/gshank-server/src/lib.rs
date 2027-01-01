//! Greenshank's server (design §4): runs on the build host as its own user, keeps state in SQLite,
//! and listens on a local Unix socket for the CLI. Linux tells it who each caller is
//! (`SO_PEERCRED`), so there are no tokens; every request is written to an append-only
//! audit log. The web UI will be a second socket that only nginx can reach.

pub mod advisorydb;
pub mod api;
pub mod backup;
pub mod build;
pub mod buildhost;
pub mod ciaudit;
pub mod config;
pub mod db;
pub mod demo;
pub mod deploy;
pub mod download;
pub mod fetchpolicy;
pub mod line;
pub mod lockfix;
pub mod mesh;
pub mod mesh_api;
pub mod metrics;
pub mod package;
pub mod peer;
// Skipped by rustfmt: the public tree has no ops/ file for it to find.
#[cfg(gshank_reader)]
#[rustfmt::skip]
#[path = "../ops/reader.rs"]
pub mod reader;
pub mod seal;
pub mod signed;
pub mod web;
pub mod webauthn_reg;
pub mod worker;
