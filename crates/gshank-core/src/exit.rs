//! Exit codes. Agents branch on these, so they never change meaning.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitCode {
    /// Everything passed.
    Ok,
    /// A step failed: build, tests, a timeout, or the run was lost.
    Failed,
    /// Refused before running: broken `gshank.toml`, submodules, not a git repo.
    Refused,
    /// A deploy is waiting for the approver's passkey (v1).
    PendingApproval,
    /// A deploy was rolled back (v0.5).
    Reverted,
    /// `wait` timed out while the run is still going.
    StillRunning,
    /// Bad command-line usage.
    Usage,
    /// Greenshank itself went wrong.
    Internal,
}

impl ExitCode {
    pub fn code(self) -> u8 {
        match self {
            ExitCode::Ok => 0,
            ExitCode::Failed => 1,
            ExitCode::Refused => 2,
            ExitCode::PendingApproval => 3,
            ExitCode::Reverted => 4,
            ExitCode::StillRunning => 5,
            ExitCode::Usage => 64,
            ExitCode::Internal => 70,
        }
    }
}

impl From<ExitCode> for std::process::ExitCode {
    fn from(c: ExitCode) -> Self {
        std::process::ExitCode::from(c.code())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable() {
        let all = [
            (ExitCode::Ok, 0),
            (ExitCode::Failed, 1),
            (ExitCode::Refused, 2),
            (ExitCode::PendingApproval, 3),
            (ExitCode::Reverted, 4),
            (ExitCode::StillRunning, 5),
            (ExitCode::Usage, 64),
            (ExitCode::Internal, 70),
        ];
        for (c, n) in all {
            assert_eq!(c.code(), n);
        }
    }

    #[test]
    fn the_wire_names_are_snake_case_and_round_trip() {
        assert_eq!(serde_json::to_string(&ExitCode::PendingApproval).unwrap(), "\"pending_approval\"");
        let back: ExitCode = serde_json::from_str("\"still_running\"").unwrap();
        assert_eq!(back, ExitCode::StillRunning);
    }

    #[test]
    fn the_process_exit_code_gets_the_same_number() {
        let all = [ExitCode::Ok, ExitCode::Failed, ExitCode::Refused, ExitCode::PendingApproval, ExitCode::Reverted, ExitCode::StillRunning, ExitCode::Usage, ExitCode::Internal];
        for c in all {
            assert_eq!(std::process::ExitCode::from(c), std::process::ExitCode::from(c.code()));
        }
    }
}
