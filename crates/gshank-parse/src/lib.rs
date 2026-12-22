//! Parsers for what Greenshank's steps print. Pure functions over text: no I/O,
//! no processes, so every case is covered by fixtures.

pub mod cargo;
pub mod glibc;
pub mod junit;

pub use cargo::{CargoLine, is_lockfile_stale, parse_cargo_line};
pub use junit::{JunitResult, parse_junit};
