//! A memory-lease program's own exit codes ("75 coordinator down, 76 refused, 79 waited too
//! long, 64 usage, 78 config"), shared by the CLI's check lease and the server's build lease.

pub const EXIT_DOWN: i32 = 75;
pub const EXIT_REFUSED: i32 = 76;
pub const EXIT_WAITED_TOO_LONG: i32 = 79;
pub const EXIT_USAGE: i32 = 64;
pub const EXIT_CONFIG: i32 = 78;

/// Why the lease program's `admit` gave no lease, in words, for one of its own exits; `None`
/// for any other code, which is not the program saying no.
pub fn admit_refusal(code: i32) -> Option<&'static str> {
    Some(match code {
        EXIT_DOWN => "the lease program isn't answering (exit 75: its coordinator is down); ask the machine's admin",
        EXIT_REFUSED => "the lease program refused the lease (exit 76): the build unit may not be one of its callers yet, or 20G is over its limit; ask the machine's admin",
        EXIT_WAITED_TOO_LONG => "the memory pool had no room for 20G within 30 minutes (exit 79, waited too long)",
        EXIT_USAGE => "the lease program says the unit's command line is wrong (exit 64, usage); check the unit's ExecStartPre",
        EXIT_CONFIG => "the lease program says its config is wrong (exit 78); ask the machine's admin",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_lease_programs_own_exits_are_refusals() {
        for c in [75, 76, 79, 64, 78] {
            assert!(admit_refusal(c).is_some_and(|w| w.contains(&format!("exit {c}"))), "{c}");
        }
        for c in [0, 1, 2, 77, 124, 143, 255] {
            assert_eq!(admit_refusal(c), None, "{c}");
        }
    }
}
