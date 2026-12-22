//! The rules of a mesh peer table and its statements, shared by the hosts, the coordinator
//! and the approver's page so all three read the same bytes the same way. Pure: no I/O.

pub mod show;
pub mod statement;
pub mod table;

/// Why an input was refused. The text says what failed and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

pub fn refuse<T>(why: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(why.into()))
}

/// Printable ASCII and newlines as they are; anything else as `\u{..}`, so nothing printed
/// can move the cursor, clear the screen or reorder text, whatever bytes it came from.
pub fn printable(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\n' | ' '..='~' => c.to_string(),
            _ => c.escape_unicode().to_string(),
        })
        .collect()
}

/// [`printable`] on one line: a newline shows as `\n`, so a reason that quotes untrusted bytes
/// can't forge a log line.
pub fn printable_line(s: &str) -> String {
    printable(s).replace('\n', "\\n")
}
