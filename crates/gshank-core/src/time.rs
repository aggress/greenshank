//! Time helpers without a date crate: UTC timestamps and sortable run ids.

use std::time::{SystemTime, UNIX_EPOCH};

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// (year, month, day, hour, minute, second) in UTC for a Unix time in seconds.
pub fn civil(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Howard Hinnant's days_from_civil, inverted.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d, (rem / 3600) as u32, ((rem % 3600) / 60) as u32, (rem % 60) as u32)
}

/// RFC 3339 UTC, e.g. `2026-10-09T22:15:30Z`.
pub fn rfc3339(ms: u64) -> String {
    let (y, mo, d, h, mi, s) = civil(ms / 1000);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// A run id that sorts by time: `c-20261009-221530-7f3a`.
/// The last part is random (mixed with the clock), and `Store::new_run_dir` retries on a
/// collision, so two checks started in the same second never share an id.
pub fn new_run_id() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let (y, mo, d, h, mi, s) = civil(now.as_secs());
    let mut rnd = [0u8; 2];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut rnd);
    }
    let salt = (u32::from(rnd[0]) << 8 | u32::from(rnd[1])) ^ (now.subsec_nanos() >> 10 & 0xffff);
    format!("c-{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}-{salt:04x}")
}

/// Run ids are used in paths and unit names, so accept only the shape we make.
pub fn is_valid_run_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 22
        && id.starts_with("c-")
        && b[2..10].iter().all(u8::is_ascii_digit)
        && b[10] == b'-'
        && b[11..17].iter().all(u8::is_ascii_digit)
        && b[17] == b'-'
        && b[18..22].iter().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// A short human duration: `850 ms`, `42 s`, `9 m 42 s`, `1 h 03 m`.
pub fn human_duration(ms: u64) -> String {
    if ms < 1000 {
        return format!("{ms} ms");
    }
    let s = ms / 1000;
    if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        format!("{} m {:02} s", s / 60, s % 60)
    } else {
        format!("{} h {:02} m", s / 3600, (s % 3600) / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_known_dates() {
        assert_eq!(civil(0), (1970, 1, 1, 0, 0, 0));
        // 2026-10-09T22:15:30Z
        assert_eq!(civil(1_791_584_130), (2026, 10, 9, 22, 15, 30));
        // leap day 2024-02-29T00:00:00Z
        assert_eq!(civil(1_709_164_800), (2024, 2, 29, 0, 0, 0));
    }

    #[test]
    fn run_ids_are_valid_and_sortable() {
        let a = new_run_id();
        assert!(is_valid_run_id(&a), "{a}");
        assert!(!is_valid_run_id("c-2026-x"));
        assert!(!is_valid_run_id("../c-20261009-221530-7f3a"));
        assert!(!is_valid_run_id("c-20261009-221530-7F3A"));
        assert!(is_valid_run_id("c-20261009-221530-7f3a"));
    }

    #[test]
    fn durations_read_well() {
        assert_eq!(human_duration(850), "850 ms");
        assert_eq!(human_duration(42_000), "42 s");
        assert_eq!(human_duration(582_000), "9 m 42 s");
        assert_eq!(human_duration(3_780_000), "1 h 03 m");
    }

    #[test]
    fn rfc3339_is_zero_padded_utc_and_drops_sub_seconds() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_791_584_130_000), "2026-10-09T22:15:30Z");
        assert_eq!(rfc3339(1_791_584_130_999), "2026-10-09T22:15:30Z");
        assert_eq!(rfc3339(1_735_689_599_000), "2024-12-31T23:59:59Z");
    }

    #[test]
    fn duration_boundaries_pick_their_unit() {
        assert_eq!(human_duration(999), "999 ms");
        assert_eq!(human_duration(1_000), "1 s");
        assert_eq!(human_duration(59_999), "59 s");
        assert_eq!(human_duration(60_000), "1 m 00 s");
        assert_eq!(human_duration(3_599_999), "59 m 59 s");
        assert_eq!(human_duration(3_600_000), "1 h 00 m");
    }

    #[test]
    fn a_run_id_with_a_dash_in_the_wrong_place_is_refused() {
        assert!(!is_valid_run_id("c-20261009-21530-7f3a"));
        assert!(!is_valid_run_id("c-20261009-2215307f3a"));
    }
}
