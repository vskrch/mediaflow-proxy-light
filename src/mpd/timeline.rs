//! Duration parsing and segment generation for DASH manifests.
//!
//! Ports the timing utilities from `mpd_utils.py`:
//! - [`parse_duration`] — ISO 8601 duration → seconds
//! - [`preprocess_timeline`] — expand `<S>` entries with repeat counts
//! - [`generate_live_segments`] — segment list for dynamic MPD streams
//! - [`generate_vod_segments`] — segment list for static (VOD) MPD streams

use std::time::{SystemTime, UNIX_EPOCH};

/// Hard cap on expanded timeline/VOD segments to keep tiny hostile manifests
/// from allocating unbounded memory.
pub const MAX_SEGMENTS: usize = 20_000;

// ---------------------------------------------------------------------------
// ISO 8601 duration parsing
// ---------------------------------------------------------------------------

/// Parse an ISO 8601 duration string (e.g. `PT30S`, `PT1H30M`, `P1DT2H3M4S`) into seconds.
pub fn parse_duration(s: &str) -> f64 {
    let mut years = 0.0f64;
    let mut months = 0.0f64;
    let mut days = 0.0f64;
    let mut hours = 0.0f64;
    let mut minutes = 0.0f64;
    let mut secs = 0.0f64;

    if s.is_empty() {
        return 0.0;
    }

    let s = s.trim();
    if !s.starts_with('P') {
        return 0.0;
    }
    let s = &s[1..]; // strip leading 'P'

    let (date_part, time_part) = if let Some(t_pos) = s.find('T') {
        (&s[..t_pos], Some(&s[t_pos + 1..]))
    } else {
        (s, None)
    };

    // Parse date designators: Y M D
    let mut rest = date_part;
    while !rest.is_empty() {
        if let Some((val, rem, unit)) = next_value(rest) {
            match unit {
                'Y' => years = val,
                'M' => months = val,
                'D' => days = val,
                _ => {}
            }
            rest = rem;
        } else {
            break;
        }
    }

    // Parse time designators: H M S
    if let Some(t) = time_part {
        let mut rest = t;
        while !rest.is_empty() {
            if let Some((val, rem, unit)) = next_value(rest) {
                match unit {
                    'H' => hours = val,
                    'M' => minutes = val,
                    'S' => secs = val,
                    _ => {}
                }
                rest = rem;
            } else {
                break;
            }
        }
    }

    years * 365.0 * 86400.0
        + months * 30.0 * 86400.0
        + days * 86400.0
        + hours * 3600.0
        + minutes * 60.0
        + secs
}

/// Parse the leading numeric value and its designator letter from a string slice.
/// Returns `(value, remaining, designator)` or `None` if parsing fails.
fn next_value(s: &str) -> Option<(f64, &str, char)> {
    // Find the designator character (non-digit, non-dot)
    let end = s
        .char_indices()
        .find(|(_, c)| !c.is_ascii_digit() && *c != '.')
        .map(|(i, _)| i)?;
    let num_str = &s[..end];
    let designator = s[end..].chars().next()?;
    let val: f64 = num_str.parse().ok()?;
    Some((val, &s[end + designator.len_utf8()..], designator))
}

// ---------------------------------------------------------------------------
// Preprocessed timeline entry
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct TimelineEntry {
    pub number: u64,
    /// Start time in MPD timescale units.
    pub time: u64,
    /// Duration in MPD timescale units.
    pub duration: u64,
    /// Absolute start time as Unix timestamp (seconds), for live streams.
    pub start_unix: Option<f64>,
    /// Absolute end time as Unix timestamp (seconds), for live streams.
    pub end_unix: Option<f64>,
}

// ---------------------------------------------------------------------------
// Preprocess SegmentTimeline S-elements
// ---------------------------------------------------------------------------

/// Expand `<S>` elements (which may have `@r` repeat counts) into individual
/// [`TimelineEntry`] items.
///
/// Negative `@r` repeats until the next `<S @t>`, `end_time_ts` (period end) or
/// `live_edge_ts` (the live edge, in media timescale units). Missing bounds
/// fall back to the safe internal cap.
pub fn preprocess_timeline(
    s_elements: &[crate::mpd::parser::SElement],
    start_number: u64,
    period_start_unix: f64,
    presentation_time_offset: u64,
    timescale: u64,
) -> Vec<TimelineEntry> {
    preprocess_timeline_bounded(
        s_elements,
        start_number,
        period_start_unix,
        presentation_time_offset,
        timescale,
        None,
        None,
    )
}

/// Bounded variant of [`preprocess_timeline`] used by the MPD processor.
///
/// With `live_edge_ts` set, only segments that have ended by the live edge are
/// emitted and the newest [`MAX_SEGMENTS`] are kept; otherwise the first
/// [`MAX_SEGMENTS`] are. Counts are computed arithmetically, so a huge `@r`
/// costs nothing.
pub fn preprocess_timeline_bounded(
    s_elements: &[crate::mpd::parser::SElement],
    start_number: u64,
    period_start_unix: f64,
    presentation_time_offset: u64,
    timescale: u64,
    end_time_ts: Option<u64>,
    live_edge_ts: Option<u64>,
) -> Vec<TimelineEntry> {
    let ts = timescale.max(1) as f64;
    // What each <S> lists: (first start time, duration, first number, count).
    let mut spans = Vec::new();
    let mut listed = 0u64;
    let mut current_time: u64 = 0;
    let mut segment_number = start_number;

    for (idx, s) in s_elements.iter().enumerate() {
        if live_edge_ts.is_none() && listed >= MAX_SEGMENTS as u64 {
            break;
        }
        let duration: u64 = s.d.trim().parse().unwrap_or(0);
        let start_time: u64 =
            s.t.as_deref()
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(current_time);
        let repeat: i64 =
            s.r.as_deref()
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);

        // Number of segments this <S> describes.
        let count = if duration == 0 {
            1
        } else if repeat >= 0 {
            (repeat as u64).saturating_add(1)
        } else {
            let next_t = s_elements
                .get(idx + 1)
                .and_then(|next| next.t.as_deref())
                .and_then(|v| v.trim().parse::<u64>().ok());
            match next_t
                .filter(|&stop| stop > start_time)
                .or(end_time_ts.filter(|&stop| stop > start_time))
                .or(live_edge_ts)
            {
                Some(stop) => stop.saturating_sub(start_time).div_ceil(duration),
                None => MAX_SEGMENTS as u64,
            }
        };

        // Of those, the ones that may be listed.
        let mut available = match live_edge_ts {
            Some(edge) if duration > 0 => count.min(edge.saturating_sub(start_time) / duration),
            _ => count,
        };
        if live_edge_ts.is_none() {
            available = available.min(MAX_SEGMENTS as u64 - listed);
        }
        if available > 0 {
            spans.push((start_time, duration, segment_number, available));
            listed = listed.saturating_add(available);
        }

        current_time = start_time.saturating_add(count.saturating_mul(duration));
        segment_number = segment_number.saturating_add(count);
    }

    // Entries are built only now, so the work is bounded however many <S>
    // there are; a live list drops its oldest.
    let mut skip = listed.saturating_sub(MAX_SEGMENTS as u64);
    let mut entries = Vec::new();
    for (start_time, duration, number, available) in spans {
        let first = skip.min(available);
        skip -= first;
        for i in first..available {
            let t = start_time.saturating_add(i.saturating_mul(duration));
            let offset_sec = t.saturating_sub(presentation_time_offset) as f64 / ts;
            let start_unix = period_start_unix + offset_sec;
            entries.push(TimelineEntry {
                number: number.saturating_add(i),
                time: t,
                duration,
                start_unix: Some(start_unix),
                end_unix: Some(start_unix + duration as f64 / ts),
            });
        }
    }
    entries
}

// ---------------------------------------------------------------------------
// Live segment generation
// ---------------------------------------------------------------------------

/// Generate live segment entries based on the current wall-clock time and the
/// MPD's `timeShiftBufferDepth`. Only segments that have fully ended (and are
/// therefore available) are emitted.
pub fn generate_live_segments(
    availability_start_unix: f64,
    time_shift_buffer_depth_sec: f64,
    segment_duration_sec: f64,
    start_number: u64,
    duration_mpd_timescale: Option<u64>,
    presentation_time_offset: u64,
) -> Vec<TimelineEntry> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    generate_live_segments_at(
        availability_start_unix,
        time_shift_buffer_depth_sec,
        segment_duration_sec,
        start_number,
        duration_mpd_timescale,
        presentation_time_offset,
        now_unix,
    )
}

/// Deterministic core of [`generate_live_segments`], taking `now_unix`.
pub fn generate_live_segments_at(
    availability_start_unix: f64,
    time_shift_buffer_depth_sec: f64,
    segment_duration_sec: f64,
    start_number: u64,
    duration_mpd_timescale: Option<u64>,
    presentation_time_offset: u64,
    now_unix: f64,
) -> Vec<TimelineEntry> {
    if segment_duration_sec <= 0.0
        || !segment_duration_sec.is_finite()
        || time_shift_buffer_depth_sec <= 0.0
        || !time_shift_buffer_depth_sec.is_finite()
    {
        return Vec::new();
    }

    let elapsed_sec = now_unix - availability_start_unix;
    if !elapsed_sec.is_finite() || elapsed_sec < 0.0 {
        return Vec::new();
    }

    let requested_count = (time_shift_buffer_depth_sec / segment_duration_sec).ceil();
    let segment_count = if requested_count.is_finite() && requested_count > 0.0 {
        (requested_count as u64).clamp(1, MAX_SEGMENTS as u64)
    } else {
        return Vec::new();
    };

    let elapsed_segments_f = (elapsed_sec / segment_duration_sec).floor();
    // The segment currently being produced is not available yet.
    if !elapsed_segments_f.is_finite() || elapsed_segments_f < 1.0 {
        return Vec::new();
    }
    let last = start_number.saturating_add(elapsed_segments_f as u64 - 1);
    let earliest = last
        .saturating_sub(segment_count.saturating_sub(1))
        .max(start_number);
    if earliest > last {
        return Vec::new();
    }

    let dur_ts = duration_mpd_timescale.unwrap_or(0);
    let mut entries = Vec::new();
    let mut number = earliest;
    loop {
        if entries.len() >= segment_count as usize {
            break;
        }
        let index = number.saturating_sub(start_number);
        let start_unix = availability_start_unix + index as f64 * segment_duration_sec;
        let time = presentation_time_offset.saturating_add(index.saturating_mul(dur_ts));
        entries.push(TimelineEntry {
            number,
            time,
            duration: dur_ts,
            start_unix: Some(start_unix),
            end_unix: Some(start_unix + segment_duration_sec),
        });
        if number == last {
            break;
        }
        number = number.saturating_add(1);
    }
    entries
}

// ---------------------------------------------------------------------------
// VOD segment generation
// ---------------------------------------------------------------------------

/// Generate segment entries for a static (VOD) MPD using a fixed `@duration`.
pub fn generate_vod_segments(
    total_duration_sec: f64,
    segment_duration_ts: u64,
    timescale: u64,
    start_number: u64,
) -> Vec<TimelineEntry> {
    if timescale == 0 || segment_duration_ts == 0 {
        return Vec::new();
    }
    if !total_duration_sec.is_finite() || total_duration_sec <= 0.0 {
        return Vec::new();
    }
    let segment_duration_sec = segment_duration_ts as f64 / timescale as f64;
    let raw = total_duration_sec * timescale as f64 / segment_duration_ts as f64;
    let segment_count: u64 = if !raw.is_finite() {
        MAX_SEGMENTS as u64
    } else if raw <= 0.0 {
        0
    } else {
        ((raw - 1e-9).ceil() as u64).min(MAX_SEGMENTS as u64)
    };

    let mut entries = Vec::new();
    for i in 0u64..segment_count {
        let time = i.saturating_mul(segment_duration_ts);
        entries.push(TimelineEntry {
            number: start_number.saturating_add(i),
            time,
            duration: segment_duration_ts,
            start_unix: None,
            end_unix: Some(segment_duration_sec),
        });
    }
    entries
}

// ---------------------------------------------------------------------------
// Parse ISO 8601 datetime string to Unix timestamp
// ---------------------------------------------------------------------------

/// Parse an ISO 8601 datetime string (e.g. "2024-01-01T00:00:00Z") to a Unix
/// timestamp in seconds. Returns `None` if parsing fails.
pub fn parse_datetime_to_unix(s: &str) -> Option<f64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut normalized = trimmed.to_string();
    if normalized.ends_with('Z') || normalized.ends_with('z') {
        normalized.pop();
        normalized.push_str("+00:00");
    } else {
        // If there is no timezone offset after the time separator, assume UTC.
        let time_part = normalized
            .find('T')
            .or_else(|| normalized.find('t'))
            .map(|idx| &normalized[idx + 1..])
            .unwrap_or(normalized.as_str());
        if !time_part.contains('+') && !time_part.contains('-') {
            normalized.push_str("+00:00");
        }
    }
    time::OffsetDateTime::parse(&normalized, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(|dt| dt.unix_timestamp() as f64)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_duration() {
        assert!((parse_duration("PT30S") - 30.0).abs() < 1e-9);
        assert!((parse_duration("PT1H30M") - 5400.0).abs() < 1e-9);
        assert!((parse_duration("P1DT2H3M4S") - 93784.0).abs() < 1e-9);
        assert!((parse_duration("PT0S") - 0.0).abs() < 1e-9);
        assert!((parse_duration("PT2M") - 120.0).abs() < 1e-9);
    }

    #[test]
    fn test_live_cap_keeps_the_newest_across_entries() {
        let s = |t: u64, r: &str| crate::mpd::parser::SElement {
            t: Some(t.to_string()),
            d: "1".into(),
            r: Some(r.into()),
        };
        let elements = [s(0, "29999"), s(100_000, "9")];
        let out = preprocess_timeline_bounded(&elements, 1, 0.0, 0, 1, None, Some(u64::MAX));
        assert_eq!(out.len(), MAX_SEGMENTS);
        assert_eq!((out[0].time, out[0].number), (10_010, 10_011));
        assert_eq!(out[MAX_SEGMENTS - 11].time, 29_999);
        let last = &out[MAX_SEGMENTS - 1];
        assert_eq!((last.time, last.number), (100_009, 30_010));
    }

    #[test]
    fn test_parse_datetime_to_unix() {
        // Known timestamp: 2021-01-01T00:00:00Z = 1609459200
        let ts = parse_datetime_to_unix("2021-01-01T00:00:00Z");
        assert!(ts.is_some());
        assert!((ts.unwrap() - 1609459200.0).abs() < 1.0);
    }
}
