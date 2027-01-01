//! Shared types for Greenshank: the `gshank.toml` schema, run records, the
//! `gshank.check/1` summary, exit codes and small helpers (paths, ids, atomic writes).
//! Nothing here runs commands; the `gshank` binary does that.

pub mod config;
pub mod exit;
pub mod fsutil;
pub mod lease;
pub mod record;
pub mod remote;
pub mod rootfile;
pub mod sources;
pub mod summary;
pub mod tags;
pub mod text;
pub mod time;

pub use config::{Config, Deploy, FetchEntry, FetchRecord, FileHash, Release, RootSpec, RunWord, Step, StepKind, cache_hash, check_fingerprint, run_step_words, steps_hash};
pub use exit::ExitCode;
pub use record::{RunRecord, RunState, Snapshot, StepRecord};
pub use summary::{Diagnostic, FailedStep, FailedTest, FailureClass, LogTail, Summary, Tests, Verdict};
pub use text::{SUMMARY_LINE_MAX, SUMMARY_MAX, is_invisible, summarize};
