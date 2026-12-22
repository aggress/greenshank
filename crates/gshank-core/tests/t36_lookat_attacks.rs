//! Attack tests for `gshank_core::rootfile::look_at` (task t36): each one tries to hide
//! a risky unit-file line the way systemd would still read it, so a line look_at misses
//! is a line the approver is not warned about on the approval page.

use gshank_core::rootfile::look_at;

/// The (line, key) pairs flagged in `t`, in order.
fn found(t: &str) -> Vec<(usize, String)> {
    look_at(t).into_iter().map(|l| (l.line, l.key)).collect()
}

// ---- continuations, comments, whitespace --------------------------------------

#[test]
fn a_key_split_across_a_continuation_is_not_a_setting() {
    // If the join produced "User" where systemd sees "Us er", the page would warn about
    // a setting that does not exist; if it dropped the line, a real one could hide here.
    assert!(found("[Service]\nUs\\\ner=root\n").is_empty());
}

#[test]
fn a_continuation_cannot_fold_a_risky_line_away() {
    // If a trailing backslash could move a flagged setting out of view, a full-privilege
    // command would pass the page silent; the join keeps the setting and its first line.
    assert_eq!(found("[Service]\nExecStart=+bin/a \\\nmore\n"), [(2, "ExecStart".to_string())]);
}

#[test]
fn a_risky_value_on_its_own_line_after_a_comment_backslash() {
    // If a comment ending in a backslash joined to the next line, that line's setting
    // would be swallowed into the comment and never shown.
    assert_eq!(found("[Service]\n; note \\\nUser=root\n"), [(3, "User".to_string())]);
}

#[test]
fn hash_and_semicolon_mid_line_are_not_comments() {
    // If a # or ; mid-line ended the setting, "NoNewPrivileges=no ; note" could be read
    // as "no" with a comment and slip past; systemd keeps the whole value, which flags.
    assert_eq!(found("[Service]\nNoNewPrivileges=no ; note\n"), [(2, "NoNewPrivileges".to_string())]);
}

#[test]
fn leading_whitespace_and_around_equals_do_not_hide_a_setting() {
    // If spacing changed which key is read, the page would name a different setting than
    // the one systemd applies; assert the risky one is still found at its own line.
    assert_eq!(found("[Service]\n\tUser = root\n"), [(2, "User".to_string())]);
}

#[test]
fn a_key_in_another_case_is_not_the_risky_setting() {
    // systemd setting names are case-sensitive, so "user=root" is not User=: assert it
    // is not flagged, so a future over-eager match (that would hide or mis-name a line)
    // shows up here.
    for k in ["user=root", "execstart=+/bin/sh", "environment=PATH=/x"] {
        assert!(found(&format!("[Service]\n{k}\n")).is_empty(), "{k}");
    }
}

// ---- sections -------------------------------------------------------------------

#[test]
fn a_section_in_another_case_is_ignored_by_systemd_too() {
    // systemd matches section names case-sensitively: `systemd-analyze verify` (the build host, 13 Oct)
    // says "Unknown section 'service'. Ignoring." So Unit=/WantedBy= under [timer] or
    // [INSTALL] start nothing, and there is nothing to flag.
    assert!(found("[timer]\nUnit=mi.service\n").is_empty());
    assert!(found("[INSTALL]\nWantedBy=multi-user.target\n").is_empty());
}

#[test]
fn a_section_padded_with_spaces_is_the_same_section() {
    // If "[ Timer ]" were not read as [Timer], a scheduled start would not be warned
    // about; systemd strips the padding.
    assert_eq!(found("[ Timer ]\nUnit=mi.service\n"), [(2, "Unit".to_string())]);
}

#[test]
fn a_risky_setting_after_a_bogus_section_is_still_flagged() {
    // If the section state went stale after an unknown section, User= would not be
    // shown and a service could run as root without the page saying so.
    assert_eq!(found("[Nonsense]\nUser=root\n"), [(2, "User".to_string())]);
}

#[test]
fn section_case_does_not_affect_section_independent_keys() {
    // User= is flagged in any section; assert [SERVICE] (systemd: still [Service]) does
    // not accidentally mute it either.
    assert_eq!(found("[SERVICE]\nUser=root\n"), [(2, "User".to_string())]);
}

// ---- Exec* prefixes --------------------------------------------------------------

#[test]
fn exec_prefixes_in_combination() {
    // A + or ! anywhere in a command's prefix runs it with more privilege; if one
    // spelling were missed, the approval page would not say the command is privileged.
    for (v, flagged) in [
        ("ExecStart=-/bin/x", false),
        ("ExecStart=@/bin/x", false),
        ("ExecStart=:/bin/x", false),
        ("ExecStart=:/bin/x ; +/bin/y", true),
        ("ExecStartPre=-!!/bin/x", true),
        ("ExecStart=+!@-/bin/x", true),
        ("ExecStopPost=|!/bin/x", true),
    ] {
        assert_eq!(!found(&format!("[Service]\n{v}\n")).is_empty(), flagged, "{v}");
    }
}

#[test]
fn a_prefix_split_across_a_continuation_still_flags() {
    // If the joining space between the + and its command cleared the prefix, a
    // full-privilege command could go unreported; the first word is still the prefix.
    assert!(!found("[Service]\nExecStart=+ \\\n/bin/sh\n").is_empty());
}

// ---- environment ------------------------------------------------------------------

#[test]
fn quoted_environment_that_sets_ld_or_path_is_flagged() {
    // If quoting could hide LD_ or PATH, the process would load an attacker's library
    // or run his commands; systemd unquotes before reading the assignment.
    for v in ["Environment=\"PATH\"=/x", "Environment='LD_PRELOAD'=/x.so", "Environment=\"LD\"_\"PRELOAD\"=/x.so"] {
        assert_eq!(found(&format!("[Service]\n{v}\n")).len(), 1, "{v}");
    }
    assert!(found("[Service]\nEnvironment=MY_LD_X=1 MYPATH=/x\n").is_empty(), "neither sets LD_ nor PATH=");
}

#[test]
fn a_reset_then_a_real_value_flags_the_real_one() {
    // If the first (empty) line shadowed the second, the PATH change would not be shown;
    // systemd applies the last one, and both lines deserve a look.
    assert_eq!(found("[Service]\nEnvironment=\nEnvironment=PATH=/x\n"), [(2, "Environment".to_string()), (3, "Environment".to_string())]);
}

#[test]
fn an_optional_environment_file_is_flagged_like_any_other() {
    // EnvironmentFile=-/etc/x is still read as root when present; if the leading - were
    // not looked through, the page would not say a root-read file is being added.
    assert_eq!(found("[Service]\nEnvironmentFile=-/etc/x\n"), [(2, "EnvironmentFile".to_string())]);
}
