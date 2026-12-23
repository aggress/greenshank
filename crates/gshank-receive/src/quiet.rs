//! Quiet hours: windows during which deploys are refused.
//!
//! Each window is `"HH:MM <Zone> - HH:MM <Zone>"`. The start is in its own zone,
//! the end in its own zone. The end is the first occurrence of the end time, in
//! the end's zone, strictly after the start (so a window whose end falls earlier
//! in the day crosses midnight, and a UK-time end moves with the clocks
//! changing). Windows longer than 23 hours are refused at parse, because those
//! are almost always cross-zone mistakes. A *combination* of windows that covers
//! the whole day is refused at parse too (checked on a summer and a winter day,
//! because the clocks changing can open or close the gap), and `quiet_until`
//! carries a 48-hour cap so a combination that does cover the day refuses
//! instead of walking forever.

use jiff::civil::{Date, DateTime};
use jiff::tz::TimeZone;
use jiff::{Timestamp, ZonedDateTime};

use crate::{Refused, refuse};

/// A parsed quiet-hours window.
#[derive(Debug, Clone)]
pub struct QuietWindow {
    start_hour: i8,
    start_min: i8,
    start_tz: TimeZone,
    end_hour: i8,
    end_min: i8,
    end_tz: TimeZone,
}

/// Parse every window of a `quiet_hours` list and check the combination: a set of
/// windows that covers the whole day would keep the machine quiet forever, so it is
/// a mistake. Coverage is checked on a summer day and a winter day, because the
/// clocks changing can open or close the gap between windows.
pub fn parse_all(texts: &[String]) -> Result<Vec<QuietWindow>, Refused> {
    let mut windows = Vec::new();
    for t in texts {
        windows.push(QuietWindow::parse(t)?);
    }
    if windows.len() > 1 && covers_whole_day(&windows) {
        return refuse("quiet hours cover the whole day: the windows leave no time in which a deploy is allowed");
    }
    Ok(windows)
}

impl QuietWindow {
    /// Parse `"HH:MM Zone - HH:MM Zone"` into a window. Refuses unknown zones, an end that
    /// equals the start, and any window that runs longer than 23 hours (checked on a summer
    /// and a winter date, so a cross-zone slip like "07:00 UTC - 07:30 Europe/London", which
    /// is 23.5 hours in summer, is caught here rather than silently mis-quieting the machine).
    pub fn parse(s: &str) -> Result<QuietWindow, Refused> {
        let parts: Vec<&str> = s.split(" - ").collect();
        if parts.len() != 2 {
            return refuse(format!("quiet hours {s:?}: expected \"HH:MM <Zone> - HH:MM <Zone>\""));
        }
        let (sh, sm, stz) = parse_part(parts[0].trim(), s)?;
        let (eh, em, etz) = parse_part(parts[1].trim(), s)?;
        if (sh, sm) == (eh, em) && stz == etz {
            return refuse(format!("quiet hours {s:?}: start and end are the same time"));
        }
        let w = QuietWindow { start_hour: sh, start_min: sm, start_tz: stz, end_hour: eh, end_min: em, end_tz: etz };
        for probe in [Date::new(2026, 7, 15), Date::new(2026, 1, 15)] {
            let Some(probe) = probe.ok() else {
                return refuse("internal error: bad probe date");
            };
            let Some((st, en)) = w.instance(probe) else {
                return refuse(format!("quiet hours {s:?}: the window never starts on {probe:?}"));
            };
            if en.as_second() - st.as_second() > 23 * 3600 {
                return refuse(format!("quiet hours {s:?}: the window runs longer than 23 hours on {probe} (a cross-zone mistake?)"));
            }
        }
        Ok(w)
    }

    /// Compute `(start_ts, end_ts)` for the window instance that starts on `date`.
    /// The end is the first occurrence of the end time, in the end's zone, strictly after
    /// the start: try the start's own date, then the next day. No local-time comparison
    /// between different zones decides this.
    fn instance(&self, date: Date) -> Option<(Timestamp, Timestamp)> {
        let start_ts = zoned_on(date, self.start_hour, self.start_min, &self.start_tz)?;
        let tomorrow = date.tomorrow().ok()?;
        for d in [date, tomorrow] {
            if let Some(end_ts) = zoned_on(d, self.end_hour, self.end_min, &self.end_tz)
                && end_ts > start_ts
            {
                return Some((start_ts, end_ts));
            }
        }
        None
    }
}

/// Whether the windows' instances leave no gap in a whole day, on either the summer
/// probe day or the winter one. Coverage is bucketed in six-minute steps: quiet times
/// are set in whole hours and half hours, and a gap coarser than that is not a
/// mistake worth refusing.
fn covers_whole_day(windows: &[QuietWindow]) -> bool {
    const STEP: i64 = 360;
    const BUCKETS: usize = (86_400 / STEP) as usize;
    for probe in [Date::new(2026, 7, 15), Date::new(2026, 1, 15)] {
        let Some(probe) = probe.ok() else { continue };
        let day_start = zoned_on(probe, 0, 0, &TimeZone::UTC).expect("UTC 00:00 exists").as_second();
        let mut covered = vec![false; BUCKETS];
        let yesterday = probe.yesterday().expect("yesterday exists");
        let tomorrow = probe.tomorrow().expect("tomorrow exists");
        for w in windows {
            for d in [yesterday, probe, tomorrow] {
                if let Some((a, b)) = w.instance(d) {
                    let (a, b) = (a.as_second(), b.as_second());
                    if b <= day_start || a >= day_start + 86_400 {
                        continue;
                    }
                    let lo = (a.saturating_sub(day_start) / STEP) as usize;
                    let hi = (((b - day_start - 1) / STEP) as usize).min(BUCKETS - 1);
                    if lo <= hi {
                        covered[lo..=hi].fill(true);
                    }
                }
            }
        }
        if covered.iter().all(|&c| c) {
            return true;
        }
    }
    false
}

/// The first occurrence of `HH:MM` on `date` in `tz`.
///
/// jiff's `to_zoned_datetime` resolves an ambiguous fall-back time with the **earlier** offset, so
/// this is the first occurrence. A time the clocks skip (spring-forward) is mapped to the
/// next real time.
fn zoned_on(date: Date, hour: i8, min: i8, tz: &TimeZone) -> Option<Timestamp> {
    let dt = DateTime::new(date.year(), date.month(), date.day(), hour, min, 0, 0).ok()?;
    Some(dt.to_zoned_datetime(tz.clone()).ok()?.timestamp())
}

fn parse_part(part: &str, full: &str) -> Result<(i8, i8, TimeZone), Refused> {
    let sp = part.find(' ').ok_or_else(|| Refused(format!("quiet hours {full:?}: missing space in {part:?}")))?;
    let time_str = &part[..sp];
    let zone_str = &part[sp + 1..];

    let b = time_str.as_bytes();
    if b.len() != 5 || b[2] != b':' || ![0, 1, 3, 4].iter().all(|&i| b[i].is_ascii_digit()) {
        return refuse(format!("quiet hours {full:?}: {time_str:?} is not HH:MM"));
    }
    let hour: i8 = time_str[..2].parse().map_err(|_| Refused(format!("quiet hours {full:?}: {time_str:?} has a non-numeric hour")))?;
    let min: i8 = time_str[3..].parse().map_err(|_| Refused(format!("quiet hours {full:?}: {time_str:?} has a non-numeric minute")))?;
    if hour > 23 {
        return refuse(format!("quiet hours {full:?}: hour {hour} out of range 00-23"));
    }
    if min > 59 {
        return refuse(format!("quiet hours {full:?}: minute {min} out of range 00-59"));
    }
    let tz = TimeZone::get(zone_str).map_err(|e| Refused(format!("quiet hours {full:?}: unknown timezone {zone_str:?}: {e}")))?;
    Ok((hour, min, tz))
}

/// If `now_unix` is inside any window, return the unix time the machine is quiet until.
/// Windows may overlap: the end is walked forward until no window contains it, so a deploy
/// refused at 03:00 inside "01:00-06:00" and "05:00-09:00" is quiet until 09:00, not 06:00.
/// The walk stops at `now + 48 h`: if it gets that far, the windows cover the whole day
/// and the answer is a refusal, not another step.
pub fn quiet_until(windows: &[QuietWindow], now_unix: i64) -> Result<Option<i64>, Refused> {
    let now = Timestamp::new(now_unix, 0).map_err(|_| Refused("quiet hours: the clock is out of range".into()))?;
    let horizon = Timestamp::new(now_unix + 48 * 3600, 0).map_err(|_| Refused("quiet hours: the clock is beyond the range this function can check".into()))?;
    let mut end = now;
    let mut covered = false;
    loop {
        let mut next: Option<Timestamp> = None;
        for w in windows {
            let today = ZonedDateTime::new(end, w.start_tz.clone()).date();
            let yesterday = today.yesterday().map_err(|_| Refused("quiet hours: the date cannot move backwards (internal error)".into()))?;
            for date in [today, yesterday] {
                if let Some((start, e)) = w.instance(date)
                    && end >= start
                    && end < e
                {
                    covered = true;
                    next = Some(next.map_or(e, |m| m.max(e)));
                }
            }
        }
        match next {
            Some(n) if n > end => {
                if n >= horizon {
                    return Err(Refused("quiet hours cover the whole day: the windows leave no time in which a deploy is allowed".into()));
                }
                end = n;
            }
            _ => return Ok(covered.then_some(end.as_second())),
        }
    }
}

/// The next time a quiet window starts after `now_unix`.
pub fn next_quiet_start(windows: &[QuietWindow], now_unix: i64) -> Option<i64> {
    let now = Timestamp::new(now_unix, 0).ok()?;
    let mut earliest: Option<Timestamp> = None;
    for w in windows {
        let today = ZonedDateTime::new(now, w.start_tz.clone()).date();
        for date in [today, today.tomorrow().ok()?] {
            if let Some((start, _)) = w.instance(date)
                && start > now
            {
                earliest = Some(earliest.map_or(start, |e| e.min(start)));
            }
        }
    }
    earliest.map(|t| t.as_second())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(y: i16, mo: i8, d: i8, h: i8, mi: i8, tz: TimeZone) -> i64 {
        DateTime::new(y, mo, d, h, mi, 0, 0).unwrap().to_zoned_datetime(tz).unwrap().timestamp().as_second()
    }

    /// A plain window: 01:30 UTC to 07:30 UTC.
    fn plain_window() -> QuietWindow {
        QuietWindow::parse("01:30 UTC - 07:30 UTC").unwrap()
    }

    /// The design example: 01:30 UTC to 07:30 Europe/London.
    fn uk_window() -> QuietWindow {
        QuietWindow::parse("01:30 UTC - 07:30 Europe/London").unwrap()
    }

    /// A window that crosses midnight: 22:00 UTC to 06:00 UTC.
    fn midnight_window() -> QuietWindow {
        QuietWindow::parse("22:00 UTC - 06:00 UTC").unwrap()
    }

    #[test]
    fn inside_a_plain_window() {
        let w = plain_window();
        let now = ts(2026, 10, 20, 4, 0, TimeZone::UTC);
        let end = quiet_until(&[w], now).unwrap().unwrap();
        assert_eq!(end, ts(2026, 10, 20, 7, 30, TimeZone::UTC));
    }

    #[test]
    fn outside_a_plain_window() {
        let w = plain_window();
        let now = ts(2026, 10, 20, 10, 0, TimeZone::UTC);
        assert!(quiet_until(&[w], now).unwrap().is_none());
    }

    #[test]
    fn next_start_after_plain_window() {
        let w = plain_window();
        let now = ts(2026, 10, 20, 10, 0, TimeZone::UTC);
        let next = next_quiet_start(&[w], now).unwrap();
        assert_eq!(next, ts(2026, 10, 21, 1, 30, TimeZone::UTC));
    }

    #[test]
    fn crossing_midnight_inside() {
        let w = midnight_window();
        let now = ts(2026, 10, 20, 23, 0, TimeZone::UTC);
        let end = quiet_until(&[w], now).unwrap().unwrap();
        assert_eq!(end, ts(2026, 10, 21, 6, 0, TimeZone::UTC));
    }

    #[test]
    fn crossing_midnight_after_midnight() {
        let w = midnight_window();
        // 2026-10-21 02:00 UTC — inside the window that started 20 Oct at 22:00
        let now = ts(2026, 10, 21, 2, 0, TimeZone::UTC);
        let end = quiet_until(&[w], now).unwrap().unwrap();
        assert_eq!(end, ts(2026, 10, 21, 6, 0, TimeZone::UTC));
    }

    #[test]
    fn crossing_midnight_outside() {
        let w = midnight_window();
        let now = ts(2026, 10, 21, 12, 0, TimeZone::UTC);
        assert!(quiet_until(&[w], now).unwrap().is_none());
    }

    /// 2026-10-24: London is still on BST (UTC+1).
    /// Window "01:30 UTC - 07:30 Europe/London" ends at 06:30 UTC.
    #[test]
    fn uk_clock_change_day_before() {
        let w = uk_window();
        let london = TimeZone::get("Europe/London").unwrap();
        let now = ts(2026, 10, 24, 3, 0, TimeZone::UTC);
        let end = quiet_until(&[w], now).unwrap().unwrap();
        // 07:30 BST on 24 Oct = 06:30 UTC
        assert_eq!(end, ts(2026, 10, 24, 6, 30, TimeZone::UTC));
        // Sanity: the end in UTC is 06:30
        let end_dt = ZonedDateTime::new(Timestamp::new(end, 0).unwrap(), TimeZone::UTC).datetime();
        assert_eq!(end_dt.hour(), 6);
        assert_eq!(end_dt.minute(), 30);
        let _ = london;
    }

    /// 2026-10-26: London is on GMT (UTC+0).
    /// Window "01:30 UTC - 07:30 Europe/London" ends at 07:30 UTC.
    #[test]
    fn uk_clock_change_day_after() {
        let w = uk_window();
        let now = ts(2026, 10, 26, 3, 0, TimeZone::UTC);
        let end = quiet_until(&[w], now).unwrap().unwrap();
        // 07:30 GMT on 26 Oct = 07:30 UTC
        assert_eq!(end, ts(2026, 10, 26, 7, 30, TimeZone::UTC));
        let end_dt = ZonedDateTime::new(Timestamp::new(end, 0).unwrap(), TimeZone::UTC).datetime();
        assert_eq!(end_dt.hour(), 7);
        assert_eq!(end_dt.minute(), 30);
    }

    #[test]
    fn unknown_zone_is_refused() {
        let r = QuietWindow::parse("01:30 Mars/Phobos - 07:30 UTC");
        assert!(r.is_err());
        assert!(r.unwrap_err().0.contains("unknown timezone"));
    }

    #[test]
    fn bad_shapes_are_refused() {
        assert!(QuietWindow::parse("not a time").is_err());
        assert!(QuietWindow::parse("25:00 UTC - 07:30 UTC").is_err());
        assert!(QuietWindow::parse("01:99 UTC - 07:30 UTC").is_err());
        assert!(QuietWindow::parse("01:30 UTC").is_err());
    }

    /// The UK falls back on 25 October: 01:30 London happens twice that day.
    /// jiff's `to_zoned_datetime` picks the earlier offset, so the first occurrence is 01:30 BST.
    #[test]
    fn ambiguous_times_use_the_earlier_offset() {
        let london = TimeZone::get("Europe/London").unwrap();
        let d = Date::new(2026, 10, 25).unwrap();
        let t = zoned_on(d, 1, 30, &london).unwrap();
        // 01:30 BST is 00:30 UTC; the later occurrence (01:30 GMT) would be 01:30 UTC.
        assert_eq!(t.as_second(), ts(2026, 10, 25, 0, 30, TimeZone::UTC));
    }

    #[test]
    fn equal_start_and_end_are_refused() {
        assert!(QuietWindow::parse("07:00 UTC - 07:00 UTC").is_err());
    }

    /// "07:00 UTC - 07:30 Europe/London" is 23.5 hours in summer (07:30 London is 06:30 UTC
    /// the next day), so it is a mistake and must be refused at parse.
    #[test]
    fn windows_longer_than_23_hours_are_refused() {
        assert!(QuietWindow::parse("07:00 UTC - 07:30 Europe/London").is_err());
        // 24 hours in winter, though only 23 in summer: the winter date is probed too.
        assert!(QuietWindow::parse("07:00 Europe/London - 07:00 UTC").is_err());
    }

    #[test]
    fn the_design_example_window_is_fine() {
        // 5 hours in summer, 6 in winter.
        assert!(QuietWindow::parse("01:30 UTC - 07:30 Europe/London").is_ok());
    }

    /// A window that crosses midnight, with the start and end in different zones.
    #[test]
    fn midnight_crossing_across_zones() {
        let w = QuietWindow::parse("22:00 Europe/London - 06:00 UTC").unwrap();
        // Winter: 2026-01-15 22:30 GMT is inside; the window ends 2026-01-16 06:00 UTC.
        let now = ts(2026, 1, 15, 22, 30, TimeZone::UTC);
        let windows = vec![w.clone()];
        assert_eq!(quiet_until(&windows, now).unwrap(), Some(ts(2026, 1, 16, 6, 0, TimeZone::UTC)));
        // Summer: 22:00 London is 21:00 UTC, so 2026-07-15 22:30 UTC = 23:30 BST is inside.
        let now = ts(2026, 7, 15, 22, 30, TimeZone::UTC);
        assert_eq!(quiet_until(&[w], now).unwrap(), Some(ts(2026, 7, 16, 6, 0, TimeZone::UTC)));
    }

    /// Overlapping windows: quiet until the last end, even when the overlap only appears
    /// after the first window has ended.
    #[test]
    fn overlapping_windows_loop_to_the_last_end() {
        let w1 = QuietWindow::parse("01:00 UTC - 06:00 UTC").unwrap();
        let w2 = QuietWindow::parse("05:00 UTC - 09:00 UTC").unwrap();
        let now = ts(2026, 10, 20, 3, 0, TimeZone::UTC);
        assert_eq!(quiet_until(&[w1.clone(), w2.clone()], now).unwrap(), Some(ts(2026, 10, 20, 9, 0, TimeZone::UTC)));
        // 05:30 is inside both; still ends 09:00.
        let now = ts(2026, 10, 20, 5, 30, TimeZone::UTC);
        assert_eq!(quiet_until(&[w1, w2], now).unwrap(), Some(ts(2026, 10, 20, 9, 0, TimeZone::UTC)));
    }

    /// 23:00 is inside the midnight window (ends 06:00), and 06:00 is inside the plain
    /// window (01:30-07:30), so the machine is quiet until 07:30, not 06:00.
    #[test]
    fn multiple_windows_touching_are_one_long_quiet_period() {
        let w1 = plain_window();
        let w2 = midnight_window();
        let now = ts(2026, 10, 20, 23, 0, TimeZone::UTC);
        let end = quiet_until(&[w1, w2], now).unwrap().unwrap();
        assert_eq!(end, ts(2026, 10, 21, 7, 30, TimeZone::UTC));
    }

    /// "00:00-12:00", "11:00-23:00" and "22:00-01:00" UTC leave no gap in the day: the
    /// old walk chased the windows around the clock forever. (Each window parses fine on
    /// its own; the combination is the mistake, so build them one by one.)
    fn full_day_windows() -> Vec<QuietWindow> {
        ["00:00 UTC - 12:00 UTC", "11:00 UTC - 23:00 UTC", "22:00 UTC - 01:00 UTC"].map(|s| QuietWindow::parse(s).unwrap()).into()
    }

    /// The combination that covers the day refuses at parse — checked on a summer
    /// day and a winter day, because the clocks changing can open or close the gap.
    #[test]
    fn a_full_day_combination_is_refused_at_parse() {
        let r = parse_all(&["00:00 UTC - 12:00 UTC".into(), "11:00 UTC - 23:00 UTC".into(), "22:00 UTC - 01:00 UTC".into()]);
        let err = r.unwrap_err().0;
        assert!(err.contains("cover the whole day"), "{err}");
        // The same windows in a zone whose offset shifts: they cover the UTC day in
        // both summer and winter, and a one-segment slip like this must be refused
        // wherever it lands.
        let r = parse_all(&[
            "00:00 Europe/London - 11:00 Europe/London".into(),
            "11:00 Europe/London - 23:00 Europe/London".into(),
            "22:00 Europe/London - 00:00 Europe/London".into(),
        ]);
        assert!(r.is_err(), "{:?}", r.err().map(|e| e.0));
    }

    /// A one-hour gap: allowed at parse.
    #[test]
    fn a_gapped_combination_is_fine_at_parse() {
        let w = parse_all(&["00:00 UTC - 12:00 UTC".into(), "11:00 UTC - 23:00 UTC".into()]).unwrap();
        assert_eq!(w.len(), 2);
    }

    /// The walk carries a 48-hour cap: a day-covering combination refuses instead of
    /// looping forever, from inside the quiet period and not.
    #[test]
    fn a_full_day_combination_refuses_instead_of_looping() {
        let w = full_day_windows();
        let now = ts(2026, 10, 20, 6, 0, TimeZone::UTC);
        let err = quiet_until(&w, now).unwrap_err().0;
        assert!(err.contains("cover the whole day"), "{err}");
        let err = quiet_until(&w, ts(2026, 10, 20, 13, 0, TimeZone::UTC)).unwrap_err().0;
        assert!(err.contains("cover the whole day"), "{err}");
    }

    // --- Claude's tests: the days the UK clocks change (2026: 29 March, 25 October). ---

    fn london() -> TimeZone {
        TimeZone::get("Europe/London").unwrap()
    }

    #[test]
    fn a_london_end_follows_the_clocks() {
        let w = [uk_window()];
        // Summer: 07:30 BST is 06:30 UTC.
        assert_eq!(quiet_until(&w, ts(2026, 7, 15, 3, 0, TimeZone::UTC)).unwrap(), Some(ts(2026, 7, 15, 6, 30, TimeZone::UTC)));
        // The spring-forward day: the clocks went forward at 01:00 UTC, before the window.
        assert_eq!(quiet_until(&w, ts(2026, 3, 29, 3, 0, TimeZone::UTC)).unwrap(), Some(ts(2026, 3, 29, 6, 30, TimeZone::UTC)));
        // The fall-back day: at 01:00 UTC the clocks went back, so 07:30 is GMT again.
        assert_eq!(quiet_until(&w, ts(2026, 10, 25, 3, 0, TimeZone::UTC)).unwrap(), Some(ts(2026, 10, 25, 7, 30, TimeZone::UTC)));
        // 07:00 UTC is outside in summer, inside on the fall-back day.
        assert_eq!(quiet_until(&w, ts(2026, 7, 15, 7, 0, TimeZone::UTC)).unwrap(), None);
        assert!(quiet_until(&w, ts(2026, 10, 25, 7, 0, TimeZone::UTC)).unwrap().is_some());
    }

    #[test]
    fn a_window_starting_in_the_skipped_hour_still_starts() {
        // 01:30 London doesn't exist on 29 March 2026; the window starts at the next real time.
        let w = [QuietWindow::parse("01:30 Europe/London - 04:00 Europe/London").unwrap()];
        assert!(quiet_until(&w, ts(2026, 3, 29, 1, 45, TimeZone::UTC)).unwrap().is_some(), "02:45 BST is inside");
        assert_eq!(quiet_until(&w, ts(2026, 3, 29, 3, 30, TimeZone::UTC)).unwrap(), None, "04:30 BST is after the end");
    }

    #[test]
    fn a_window_in_the_repeated_hour_uses_the_first_one() {
        // 01:30 London happens twice on 25 October 2026 (00:30 and 01:30 UTC).
        let w = [QuietWindow::parse("01:15 Europe/London - 01:45 Europe/London").unwrap()];
        assert!(quiet_until(&w, ts(2026, 10, 25, 0, 30, TimeZone::UTC)).unwrap().is_some());
        assert_eq!(next_quiet_start(&w, ts(2026, 10, 24, 12, 0, TimeZone::UTC)), Some(ts(2026, 10, 25, 0, 15, TimeZone::UTC)));
    }

    #[test]
    fn the_next_start_is_seen_across_zones_and_midnight() {
        let w = [QuietWindow::parse("23:30 Europe/London - 00:30 UTC").unwrap()];
        // 22:00 UTC in summer is 23:00 BST: the window starts at 22:30 UTC.
        assert_eq!(next_quiet_start(&w, ts(2026, 7, 15, 22, 0, TimeZone::UTC)), Some(ts(2026, 7, 15, 22, 30, TimeZone::UTC)));
        let _ = london();
    }

    #[test]
    fn bad_windows_are_refused() {
        for bad in [
            "",
            "01:30 UTC",
            "1:30 UTC - 07:30 UTC",
            "01:30 UTC-07:30 UTC",
            "24:00 UTC - 01:00 UTC",
            "01:60 UTC - 02:00 UTC",
            "01:30 Mars/Base - 02:00 UTC",
            "01:30 UTC - 01:30 UTC",
            "07:00 UTC - 06:59 UTC",
            "+1:30 UTC - 02:00 UTC",
        ] {
            assert!(QuietWindow::parse(bad).is_err(), "{bad:?}");
        }
    }
}
