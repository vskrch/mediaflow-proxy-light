//! Parse an [`MpdDocument`] into typed [`ParsedMpd`] / [`MpdProfile`] structures
//! and render HLS master + media playlists from them.
//!
//! Ports `parse_mpd_dict`, `build_hls`, and `build_hls_playlist` from
//! `mpd_processor.py` / `mpd_utils.py`.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use tracing::warn;

use crate::auth::encryption::{EncryptionHandler, ProxyData};
use crate::hls::skip_filter::{SkipRange, SkipSegmentFilter};
use crate::mpd::parser::{
    AdaptationSet, BaseUrl, ContentProtection, MpdDocument, Period, Representation, SegmentBase,
    SegmentList, SegmentTemplate,
};
use crate::mpd::segment::{
    expand_template, resolve_url, resolve_url_capped, UrlBudget, MAX_ATTRIBUTE_BYTES,
};
use crate::mpd::timeline::{
    generate_live_segments, generate_vod_segments, parse_datetime_to_unix, parse_duration,
    preprocess_timeline_bounded, TimelineEntry,
};

// ---------------------------------------------------------------------------
// Parsed MPD types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ParsedMpd {
    pub is_live: bool,
    pub profiles: Vec<MpdProfile>,
    pub minimum_update_period_sec: Option<f64>,
    pub time_shift_buffer_depth_sec: f64,
    pub availability_start_unix: Option<f64>,
    pub period_start_sec: f64,
    pub media_presentation_duration_sec: Option<f64>,
    pub drm_info: DrmInfo,
    /// URL text generated so far; over its limit the result is incomplete.
    pub urls: UrlBudget,
}

#[derive(Debug, Clone, Default)]
pub struct DrmInfo {
    pub is_drm_protected: bool,
    pub drm_system: Option<String>,
    pub key_id: Option<String>,
    pub la_url: Option<String>,
    pub pssh: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MpdProfile {
    /// Globally unique profile identifier used in playlist URLs: `{adapt_id}_{rep_id}_{bandwidth}`.
    pub id: String,
    /// Raw representation ID from the MPD XML (used for `$RepresentationID$` template expansion).
    pub rep_id: String,
    pub mime_type: String,
    pub codecs: String,
    pub bandwidth: u64,
    pub lang: Option<String>,
    /// For video profiles.
    pub width: u32,
    pub height: u32,
    pub frame_rate: f64,
    pub sar: String,
    /// For audio profiles.
    pub audio_sampling_rate: Option<String>,
    pub channels: String,

    pub init_url: Option<String>,
    pub init_range: Option<String>,
    pub segments: Vec<MpdSegment>,

    pub segment_template_start_number: u64,
    pub segment_template_start_number_explicit: bool,
    pub segment_template_timescale: u64,
    pub nominal_duration_mpd_timescale: Option<u64>,

    /// Presentation period this profile belongs to (multi-period matching).
    pub period_index: usize,
    pub period_start_sec: f64,
    pub period_duration_sec: Option<f64>,
}

impl MpdProfile {
    pub fn is_video(&self) -> bool {
        self.mime_type.contains("video")
    }
    pub fn is_audio(&self) -> bool {
        self.mime_type.contains("audio")
    }
}

#[derive(Debug, Clone)]
pub struct MpdSegment {
    /// Absolute URL for this segment.
    pub media: String,
    pub number: u64,
    /// Duration in seconds (used for `#EXTINF`).
    pub extinf: f64,
    /// Start time in MPD timescale units (for live sequence calculation).
    pub time: Option<u64>,
    /// Duration in MPD timescale units.
    pub duration_mpd_timescale: Option<u64>,
    /// Absolute start time (Unix seconds).
    pub start_unix: Option<f64>,
    /// ISO 8601 datetime string for EXT-X-PROGRAM-DATE-TIME.
    pub program_date_time: Option<String>,
    /// Byte range for SegmentBase/SegmentList.
    pub media_range: Option<String>,
    pub init_range: Option<String>,
    pub index_range: Option<String>,
}

// ---------------------------------------------------------------------------
// MPD → ParsedMpd
// ---------------------------------------------------------------------------

/// Upper bound on segments generated for one request across all profiles.
const MAX_TOTAL_SEGMENTS: usize = 40_000;

/// Parse an [`MpdDocument`] into a [`ParsedMpd`], optionally restricting
/// segment parsing to a single `parse_segment_profile_id`.
pub fn parse_mpd_document(
    doc: &MpdDocument,
    mpd_url: &str,
    parse_segment_profile_id: Option<&str>,
) -> ParsedMpd {
    parse_mpd_document_filtered(doc, mpd_url, &|_, id| {
        parse_segment_profile_id.is_none() || parse_segment_profile_id == Some(id)
    })
}

/// Like [`parse_mpd_document`], generating segments only for the profiles
/// (`period_index`, `profile_id`) that `wants_segments` accepts.
pub fn parse_mpd_document_filtered(
    doc: &MpdDocument,
    mpd_url: &str,
    wants_segments: &dyn Fn(usize, &str) -> bool,
) -> ParsedMpd {
    let is_live = doc
        .stream_type
        .as_deref()
        .map(|t| t.eq_ignore_ascii_case("dynamic"))
        .unwrap_or(false);

    let media_presentation_duration_sec = doc
        .media_presentation_duration
        .as_deref()
        .map(parse_duration);

    let minimum_update_period_sec = doc.minimum_update_period.as_deref().map(parse_duration);

    let time_shift_buffer_depth_sec = doc
        .time_shift_buffer_depth
        .as_deref()
        .map(parse_duration)
        .unwrap_or(120.0); // default 2 minutes

    let availability_start_unix = doc
        .availability_start_time
        .as_deref()
        .and_then(parse_datetime_to_unix);

    // Collect all content protection elements for DRM info
    let mut all_cp: Vec<ContentProtection> = Vec::new();
    for period in &doc.periods {
        for ad in &period.adaptation_sets {
            for cp in &ad.content_protection {
                all_cp.push(cp.clone());
            }
            for rep in &ad.representations {
                for cp in &rep.content_protection {
                    all_cp.push(cp.clone());
                }
            }
        }
    }
    let drm_info = extract_drm_info(&all_cp, mpd_url);

    let mut urls = UrlBudget::default();
    let mpd_base = apply_base_url(mpd_url, &doc.base_url, &mut urls);
    let period_layout = compute_period_layout(&doc.periods, media_presentation_duration_sec);

    let mut profiles = Vec::new();
    let mut total_segments = 0usize;
    for (period_index, period) in doc.periods.iter().enumerate() {
        let (period_start_sec, period_duration_sec) = period_layout
            .get(period_index)
            .copied()
            .unwrap_or((0.0, None));
        let period_avail_start = availability_start_unix.unwrap_or(0.0) + period_start_sec;
        let period_base = apply_base_url(&mpd_base, &period.base_url, &mut urls);

        for adaptation in &period.adaptation_sets {
            let adapt_base = apply_base_url(&period_base, &adaptation.base_url, &mut urls);
            for representation in &adaptation.representations {
                if let Some(profile) = parse_representation(
                    doc,
                    representation,
                    adaptation,
                    period,
                    &adapt_base,
                    mpd_url,
                    is_live,
                    period_index,
                    period_start_sec,
                    period_duration_sec,
                    period_avail_start,
                    time_shift_buffer_depth_sec,
                    media_presentation_duration_sec,
                    &|index, id| total_segments < MAX_TOTAL_SEGMENTS && wants_segments(index, id),
                    &mut urls,
                ) {
                    total_segments = total_segments.saturating_add(profile.segments.len());
                    profiles.push(profile);
                }
            }
        }
    }

    ParsedMpd {
        is_live,
        profiles,
        minimum_update_period_sec,
        time_shift_buffer_depth_sec,
        availability_start_unix,
        period_start_sec: 0.0,
        media_presentation_duration_sec,
        drm_info,
        urls,
    }
}

fn base_url_text(list: &[BaseUrl]) -> Option<&str> {
    list.first().and_then(|b| b.value.as_deref()).map(str::trim)
}

fn apply_base_url(parent: &str, list: &[BaseUrl], urls: &mut UrlBudget) -> String {
    match base_url_text(list) {
        Some(value) if !value.is_empty() => {
            resolve_url_capped(parent, value).unwrap_or_else(|| {
                urls.fail();
                parent.to_string()
            })
        }
        _ => parent.to_string(),
    }
}

/// URL text one segment puts into a playlist: its own and the init segment's.
pub(crate) fn link_bytes(profile: &MpdProfile, segment: &MpdSegment) -> usize {
    let len = |s: &Option<String>| s.as_ref().map_or(0, String::len);
    segment.media.len()
        + len(&segment.media_range)
        + len(&segment.init_range)
        + len(&profile.init_url)
        + len(&profile.init_range)
        + profile.mime_type.len()
}

/// Collect segments until one cannot be built or the URL budget runs out.
fn within_budget(
    profile: &MpdProfile,
    segments: impl Iterator<Item = Option<MpdSegment>>,
    urls: &mut UrlBudget,
) -> Vec<MpdSegment> {
    let mut out = Vec::new();
    for segment in segments {
        let Some(segment) = segment else {
            urls.fail();
            break;
        };
        if !urls.charge(link_bytes(profile, &segment)) {
            break;
        }
        out.push(segment);
    }
    out
}

fn compute_period_layout(
    periods: &[Period],
    media_presentation_duration_sec: Option<f64>,
) -> Vec<(f64, Option<f64>)> {
    let count = periods.len();
    if count == 0 {
        return Vec::new();
    }
    let explicit_starts: Vec<Option<f64>> = periods
        .iter()
        .map(|p| p.start.as_deref().map(parse_duration))
        .collect();
    let explicit_durs: Vec<Option<f64>> = periods
        .iter()
        .map(|p| p.duration.as_deref().map(parse_duration))
        .collect();

    let mut starts: Vec<Option<f64>> = explicit_starts;
    if starts[0].is_none() {
        starts[0] = Some(0.0);
    }
    for i in 1..count {
        if starts[i].is_none() {
            let prev_start = starts[i - 1].unwrap_or(0.0);
            starts[i] = explicit_durs[i - 1].map(|dur| prev_start + dur);
        }
    }

    let mut out = Vec::with_capacity(count);
    let mut previous_start = 0.0;
    for i in 0..count {
        let start = starts[i].unwrap_or(previous_start);
        previous_start = start;
        let duration = explicit_durs[i]
            .or_else(|| {
                starts
                    .get(i + 1)
                    .copied()
                    .flatten()
                    .map(|next_start| (next_start - start).max(0.0))
            })
            .or_else(|| {
                if i == count - 1 {
                    media_presentation_duration_sec.map(|m| (m - start).max(0.0))
                } else {
                    None
                }
            });
        out.push((start, duration));
    }
    out
}

fn merged_segment_template(
    rep: &Representation,
    adaptation: &AdaptationSet,
    period: &Period,
) -> Option<SegmentTemplate> {
    let _exists = rep
        .segment_template
        .as_ref()
        .or(adaptation.segment_template.as_ref())
        .or(period.segment_template.as_ref())?;
    let media = rep
        .segment_template
        .as_ref()
        .and_then(|t| t.media.clone())
        .or_else(|| {
            adaptation
                .segment_template
                .as_ref()
                .and_then(|t| t.media.clone())
        })
        .or_else(|| {
            period
                .segment_template
                .as_ref()
                .and_then(|t| t.media.clone())
        });
    let initialization = rep
        .segment_template
        .as_ref()
        .and_then(|t| t.initialization.clone())
        .or_else(|| {
            adaptation
                .segment_template
                .as_ref()
                .and_then(|t| t.initialization.clone())
        })
        .or_else(|| {
            period
                .segment_template
                .as_ref()
                .and_then(|t| t.initialization.clone())
        });
    let timescale = rep
        .segment_template
        .as_ref()
        .and_then(|t| t.timescale.clone())
        .or_else(|| {
            adaptation
                .segment_template
                .as_ref()
                .and_then(|t| t.timescale.clone())
        })
        .or_else(|| {
            period
                .segment_template
                .as_ref()
                .and_then(|t| t.timescale.clone())
        });
    let duration = rep
        .segment_template
        .as_ref()
        .and_then(|t| t.duration.clone())
        .or_else(|| {
            adaptation
                .segment_template
                .as_ref()
                .and_then(|t| t.duration.clone())
        })
        .or_else(|| {
            period
                .segment_template
                .as_ref()
                .and_then(|t| t.duration.clone())
        });
    let start_number = rep
        .segment_template
        .as_ref()
        .and_then(|t| t.start_number.clone())
        .or_else(|| {
            adaptation
                .segment_template
                .as_ref()
                .and_then(|t| t.start_number.clone())
        })
        .or_else(|| {
            period
                .segment_template
                .as_ref()
                .and_then(|t| t.start_number.clone())
        });
    let presentation_time_offset = rep
        .segment_template
        .as_ref()
        .and_then(|t| t.presentation_time_offset.clone())
        .or_else(|| {
            adaptation
                .segment_template
                .as_ref()
                .and_then(|t| t.presentation_time_offset.clone())
        })
        .or_else(|| {
            period
                .segment_template
                .as_ref()
                .and_then(|t| t.presentation_time_offset.clone())
        });
    let segment_timeline = rep
        .segment_template
        .as_ref()
        .and_then(|t| t.segment_timeline.clone())
        .or_else(|| {
            adaptation
                .segment_template
                .as_ref()
                .and_then(|t| t.segment_timeline.clone())
        })
        .or_else(|| {
            period
                .segment_template
                .as_ref()
                .and_then(|t| t.segment_timeline.clone())
        });
    Some(SegmentTemplate {
        media,
        initialization,
        timescale,
        duration,
        start_number,
        presentation_time_offset,
        segment_timeline,
    })
}

fn select_segment_list<'a>(
    rep: &'a Representation,
    adaptation: &'a AdaptationSet,
    period: &'a Period,
) -> Option<&'a SegmentList> {
    rep.segment_list
        .as_ref()
        .or(adaptation.segment_list.as_ref())
        .or(period.segment_list.as_ref())
}

fn select_segment_base<'a>(
    rep: &'a Representation,
    adaptation: &'a AdaptationSet,
    period: &'a Period,
) -> Option<&'a SegmentBase> {
    rep.segment_base
        .as_ref()
        .or(adaptation.segment_base.as_ref())
        .or(period.segment_base.as_ref())
}

fn range_start(range: &str) -> Option<u64> {
    range
        .split('-')
        .next()
        .and_then(|v| v.trim().parse::<u64>().ok())
}

fn default_init_range(base: &SegmentBase) -> Option<String> {
    let index_start = base.index_range.as_deref().and_then(range_start)?;
    if index_start > 0 {
        Some(format!("0-{}", index_start.saturating_sub(1)))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Representation → MpdProfile
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn parse_representation(
    _doc: &MpdDocument,
    rep: &Representation,
    adaptation: &AdaptationSet,
    period: &Period,
    base_before_rep: &str,
    manifest_url: &str,
    is_live: bool,
    period_index: usize,
    period_start_sec: f64,
    period_duration_sec: Option<f64>,
    period_avail_start_unix: f64,
    time_shift_buffer_depth_sec: f64,
    media_presentation_duration_sec: Option<f64>,
    wants_segments: &dyn Fn(usize, &str) -> bool,
    urls: &mut UrlBudget,
) -> Option<MpdProfile> {
    // MIME type - prefer representation, fall back to adaptation set
    let mime_type = rep
        .mime_type
        .as_deref()
        .or(adaptation.mime_type.as_deref())
        .unwrap_or_else(|| {
            // Guess from codecs
            rep.codecs
                .as_deref()
                .or(adaptation.codecs.as_deref())
                .map(|c| {
                    if c.contains("avc") || c.contains("hvc") || c.contains("vp") {
                        "video/mp4"
                    } else {
                        "audio/mp4"
                    }
                })
                .unwrap_or("video/mp4")
        })
        .to_string();

    // Only handle video/audio
    if !mime_type.contains("video") && !mime_type.contains("audio") {
        return None;
    }

    // Every representation gets its own copy of these, inherited ones included.
    let copied = [
        &adaptation.id,
        &rep.id,
        rep.mime_type
            .as_ref()
            .map_or(&adaptation.mime_type, |_| &rep.mime_type),
        rep.codecs
            .as_ref()
            .map_or(&adaptation.codecs, |_| &rep.codecs),
        rep.lang.as_ref().map_or(&adaptation.lang, |_| &rep.lang),
        &rep.sar,
        rep.audio_sampling_rate
            .as_ref()
            .map_or(&adaptation.audio_sampling_rate, |_| {
                &rep.audio_sampling_rate
            }),
        rep.audio_channel_config
            .first()
            .or_else(|| adaptation.audio_channel_config.first())
            .map_or(&None, |config| &config.value),
    ];
    let copied: usize = copied.into_iter().flatten().map(String::len).sum();
    if copied > MAX_ATTRIBUTE_BYTES {
        urls.fail();
    }
    if !urls.charge(copied) {
        return None;
    }

    // raw rep.id from XML — used for $RepresentationID$ template expansion
    let rep_id = rep.id.as_deref().unwrap_or("0").to_string();
    // globally unique profile ID = "{adapt_id}_{rep_id}_{bandwidth}"
    let adapt_id = adaptation.id.as_deref().unwrap_or("0");
    let bandwidth_for_id: u64 = rep
        .bandwidth
        .as_deref()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let id = format!("{adapt_id}_{rep_id}_{bandwidth_for_id}");

    let codecs = rep
        .codecs
        .as_deref()
        .or(adaptation.codecs.as_deref())
        .unwrap_or("")
        .to_string();

    // prefer rep bandwidth; fall back to adaptation bandwidth
    let bandwidth: u64 = rep
        .bandwidth
        .as_deref()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            adaptation
                .bandwidth
                .as_deref()
                .and_then(|v| v.parse().ok())
                .unwrap_or(bandwidth_for_id)
        });

    let lang = rep.lang.clone().or_else(|| adaptation.lang.clone());

    // Video-specific
    let width: u32 = rep
        .width
        .as_deref()
        .or(adaptation.width.as_deref())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let height: u32 = rep
        .height
        .as_deref()
        .or(adaptation.height.as_deref())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let frame_rate_str = rep
        .frame_rate
        .as_deref()
        .or(adaptation.max_frame_rate.as_deref())
        .or(adaptation.frame_rate.as_deref())
        .unwrap_or("30000/1001");

    let frame_rate = parse_frame_rate(frame_rate_str);

    let sar = rep.sar.as_deref().unwrap_or("1:1").to_string();

    // Audio-specific
    let audio_sampling_rate = rep
        .audio_sampling_rate
        .clone()
        .or_else(|| adaptation.audio_sampling_rate.clone());

    let channels = rep
        .audio_channel_config
        .first()
        .or_else(|| adaptation.audio_channel_config.first())
        .and_then(|a| a.value.as_deref())
        .unwrap_or("2")
        .to_string();

    let effective_base = apply_base_url(base_before_rep, &rep.base_url, urls);

    // The template, segments and init URL only when asked for: a master needs
    // none of them, and a manifest can make every one of them large.
    let wanted = !urls.exceeded() && wants_segments(period_index, &id);
    let seg_tmpl = wanted
        .then(|| merged_segment_template(rep, adaptation, period))
        .flatten();
    let (start_number, start_number_explicit, timescale) = if let Some(ref t) = seg_tmpl {
        let sn: u64 = t
            .start_number
            .as_deref()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1);
        let explicit = t.start_number.is_some();
        let ts: u64 = t
            .timescale
            .as_deref()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1);
        (sn, explicit, ts)
    } else {
        (1, false, 1)
    };

    let (init_url, init_range) = if wanted {
        compute_init_url(
            rep,
            adaptation,
            period,
            seg_tmpl.as_ref(),
            &effective_base,
            manifest_url,
            &rep_id,
            bandwidth,
            urls,
        )
    } else {
        (None, None)
    };

    let mut profile = MpdProfile {
        id: id.clone(),
        rep_id: rep_id.clone(),
        mime_type,
        codecs,
        bandwidth,
        lang,
        width,
        height,
        frame_rate,
        sar,
        audio_sampling_rate,
        channels,
        init_url,
        init_range,
        segments: Vec::new(),
        segment_template_start_number: start_number,
        segment_template_start_number_explicit: start_number_explicit,
        segment_template_timescale: timescale,
        nominal_duration_mpd_timescale: None,
        period_index,
        period_start_sec,
        period_duration_sec,
    };

    if wanted {
        profile.segments = generate_segments(
            &profile,
            rep,
            adaptation,
            period,
            seg_tmpl.as_ref(),
            &effective_base,
            is_live,
            period_avail_start_unix,
            period_start_sec,
            period_duration_sec,
            time_shift_buffer_depth_sec,
            media_presentation_duration_sec,
            start_number,
            timescale,
            urls,
        );

        // Derive nominal duration for live sequence calculation
        if profile.nominal_duration_mpd_timescale.is_none() {
            profile.nominal_duration_mpd_timescale = resolve_nominal_duration(&profile.segments);
        }
    }

    Some(profile)
}

// ---------------------------------------------------------------------------
// Segment generation
// ---------------------------------------------------------------------------

fn now_unix() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[allow(clippy::too_many_arguments)]
fn generate_segments(
    profile: &MpdProfile,
    rep: &Representation,
    adaptation: &AdaptationSet,
    period: &Period,
    seg_tmpl: Option<&SegmentTemplate>,
    effective_base: &str,
    is_live: bool,
    period_avail_start_unix: f64,
    period_start_sec: f64,
    period_duration_sec: Option<f64>,
    time_shift_buffer_depth_sec: f64,
    media_presentation_duration_sec: Option<f64>,
    start_number: u64,
    timescale: u64,
    urls: &mut UrlBudget,
) -> Vec<MpdSegment> {
    let seg_list = select_segment_list(rep, adaptation, period);
    let seg_base = select_segment_base(rep, adaptation, period);

    if let Some(tmpl) = seg_tmpl {
        generate_from_template(
            profile,
            tmpl,
            effective_base,
            is_live,
            period_avail_start_unix,
            period_start_sec,
            period_duration_sec,
            time_shift_buffer_depth_sec,
            media_presentation_duration_sec,
            start_number,
            timescale,
            urls,
        )
    } else if let Some(list) = seg_list {
        generate_from_list(profile, list, effective_base, timescale, urls)
    } else if let Some(base) = seg_base {
        let segments = generate_from_base(
            base,
            effective_base,
            period_duration_sec.or(media_presentation_duration_sec),
        );
        within_budget(profile, segments.into_iter().map(Some), urls)
    } else {
        Vec::new()
    }
}

#[allow(clippy::too_many_arguments)]
fn generate_from_template(
    profile: &MpdProfile,
    tmpl: &SegmentTemplate,
    effective_base: &str,
    is_live: bool,
    period_avail_start_unix: f64,
    period_start_sec: f64,
    period_duration_sec: Option<f64>,
    time_shift_buffer_depth_sec: f64,
    media_presentation_duration_sec: Option<f64>,
    start_number: u64,
    timescale: u64,
    urls: &mut UrlBudget,
) -> Vec<MpdSegment> {
    let _media_tmpl = match tmpl.media.as_deref() {
        Some(m) => m,
        None => return Vec::new(),
    };
    let presentation_time_offset: u64 = tmpl
        .presentation_time_offset
        .as_deref()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    // SegmentTimeline mode
    if let Some(timeline) = &tmpl.segment_timeline {
        let end_time_ts = period_duration_sec.map(|dur| {
            let ticks = dur * timescale as f64;
            if ticks.is_finite() && ticks > 0.0 {
                presentation_time_offset.saturating_add(ticks.floor() as u64)
            } else {
                presentation_time_offset
            }
        });
        let live_edge_ts = if is_live {
            let now = now_unix();
            if now >= period_avail_start_unix {
                let ticks = ((now - period_avail_start_unix) * timescale as f64).floor();
                let ticks = if ticks.is_finite() && ticks > 0.0 {
                    ticks as u64
                } else {
                    0
                };
                Some(presentation_time_offset.saturating_add(ticks))
            } else {
                Some(presentation_time_offset)
            }
        } else {
            None
        };
        let mut entries = preprocess_timeline_bounded(
            &timeline.segments,
            start_number,
            period_avail_start_unix,
            presentation_time_offset,
            timescale,
            end_time_ts,
            live_edge_ts,
        );
        if let Some(dur) = period_duration_sec {
            let ts = timescale.max(1) as f64;
            entries.retain(|entry| {
                let rel = entry.time as f64 - presentation_time_offset as f64;
                rel >= -1e-6 && rel / ts < dur - 1e-9
            });
        }
        let segments = entries
            .iter()
            .map(|e| timeline_entry_to_segment(e, tmpl, profile, effective_base, timescale));
        return within_budget(profile, segments, urls);
    }

    // Fixed @duration mode
    if let Some(duration_str) = &tmpl.duration {
        let duration_ts: u64 = duration_str.parse().unwrap_or(0);
        if duration_ts == 0 {
            return Vec::new();
        }
        let segment_duration_sec = duration_ts as f64 / timescale.max(1) as f64;

        let entries = if is_live {
            let mut entries = generate_live_segments(
                period_avail_start_unix,
                time_shift_buffer_depth_sec,
                segment_duration_sec,
                start_number,
                Some(duration_ts),
                presentation_time_offset,
            );
            if let Some(dur) = period_duration_sec {
                let ts = timescale.max(1) as f64;
                entries.retain(|e| {
                    let rel = e.time as f64 - presentation_time_offset as f64;
                    rel >= -1e-6 && rel / ts < dur - 1e-9
                });
            }
            entries
        } else {
            let total_dur = period_duration_sec
                .or_else(|| {
                    media_presentation_duration_sec.map(|m| (m - period_start_sec).max(0.0))
                })
                .unwrap_or(0.0);
            let mut entries =
                generate_vod_segments(total_dur, duration_ts, timescale, start_number);
            for entry in &mut entries {
                entry.time = entry.time.saturating_add(presentation_time_offset);
            }
            entries
        };

        let segments = entries
            .iter()
            .map(|e| timeline_entry_to_segment(e, tmpl, profile, effective_base, timescale));
        return within_budget(profile, segments, urls);
    }

    Vec::new()
}

fn timeline_entry_to_segment(
    entry: &TimelineEntry,
    tmpl: &SegmentTemplate,
    profile: &MpdProfile,
    effective_base: &str,
    timescale: u64,
) -> Option<MpdSegment> {
    let media_tmpl = tmpl.media.as_deref().unwrap_or("");
    let expanded = expand_template(
        media_tmpl,
        &profile.rep_id, // use raw rep.id for $RepresentationID$ expansion
        profile.bandwidth,
        entry.number,
        Some(entry.time),
    )?;
    let media_url = resolve_url_capped(effective_base, &expanded)?;

    let extinf = if let (Some(start), Some(end)) = (entry.start_unix, entry.end_unix) {
        end - start
    } else {
        entry.duration as f64 / timescale.max(1) as f64
    };

    let program_date_time = entry.start_unix.and_then(unix_to_iso8601);

    Some(MpdSegment {
        media: media_url,
        number: entry.number,
        extinf,
        time: Some(entry.time),
        duration_mpd_timescale: if entry.duration > 0 {
            Some(entry.duration)
        } else {
            None
        },
        start_unix: entry.start_unix,
        program_date_time,
        media_range: None,
        init_range: None,
        index_range: None,
    })
}

fn generate_from_list(
    profile: &MpdProfile,
    list: &SegmentList,
    effective_base: &str,
    timescale: u64,
    urls: &mut UrlBudget,
) -> Vec<MpdSegment> {
    let list_timescale: u64 = list
        .timescale
        .as_deref()
        .and_then(|v| v.parse().ok())
        .unwrap_or(timescale.max(1));
    let duration: u64 = list
        .duration
        .as_deref()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let segment_duration_sec = if list_timescale > 0 && duration > 0 {
        duration as f64 / list_timescale as f64
    } else {
        1.0
    };

    let segments = list.segment_urls.iter().enumerate().map(|(i, seg_url)| {
        let media_url = if let Some(media) = seg_url.media.as_deref() {
            resolve_url_capped(effective_base, media)?
        } else {
            effective_base.to_string()
        };

        Some(MpdSegment {
            media: media_url,
            number: (i + 1) as u64,
            extinf: segment_duration_sec,
            time: None,
            duration_mpd_timescale: if duration > 0 { Some(duration) } else { None },
            start_unix: None,
            program_date_time: None,
            media_range: seg_url.media_range.clone(),
            init_range: None,
            index_range: None,
        })
    });
    within_budget(profile, segments, urls)
}

fn generate_from_base(
    base: &SegmentBase,
    effective_base: &str,
    total_duration_sec: Option<f64>,
) -> Vec<MpdSegment> {
    let media_url = effective_base.to_string();

    let extinf = total_duration_sec.unwrap_or(1.0).max(1.0);
    let init_range = base
        .initialization
        .as_ref()
        .and_then(|i| i.range.clone())
        .or_else(|| default_init_range(base));

    // Derive media byte range: media data starts immediately after the init
    // segment (or at the index when the init range is derived).
    let media_range = init_range
        .as_ref()
        .and_then(|r| {
            r.split('-')
                .nth(1)
                .and_then(|end| end.trim().parse::<u64>().ok())
                .map(|end_byte| format!("{}-", end_byte.saturating_add(1)))
        })
        .or_else(|| {
            base.index_range
                .as_deref()
                .and_then(range_start)
                .map(|start| format!("{start}-"))
        })
        .or_else(|| Some("0-".to_string()));

    vec![MpdSegment {
        media: media_url,
        number: 1,
        extinf,
        time: None,
        duration_mpd_timescale: None,
        start_unix: None,
        program_date_time: None,
        media_range,
        init_range,
        index_range: base.index_range.clone(),
    }]
}

// ---------------------------------------------------------------------------
// Init URL computation
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn compute_init_url(
    rep: &Representation,
    adaptation: &AdaptationSet,
    period: &Period,
    tmpl: Option<&SegmentTemplate>,
    effective_base: &str,
    manifest_url: &str,
    profile_id: &str,
    bandwidth: u64,
    urls: &mut UrlBudget,
) -> (Option<String>, Option<String>) {
    let mut capped = |url: Option<String>| {
        if url.is_none() {
            urls.fail();
        }
        url
    };

    // SegmentTemplate @initialization
    if let Some(t) = tmpl {
        if let Some(init) = t.initialization.as_deref() {
            let url = expand_template(init, profile_id, bandwidth, 1, Some(0))
                .and_then(|expanded| resolve_url_capped(effective_base, &expanded));
            return (capped(url), None);
        }
    }

    // SegmentList Initialization @sourceURL (may also carry @range)
    if let Some(list) = select_segment_list(rep, adaptation, period) {
        if let Some(init) = &list.initialization {
            let url = if let Some(source_url) = init.source_url.as_deref() {
                capped(resolve_url_capped(effective_base, source_url))
            } else if init.range.is_some() || effective_base != manifest_url {
                Some(effective_base.to_string())
            } else {
                None
            };
            if let Some(url) = url {
                return (Some(url), init.range.clone());
            }
        }
    }

    // SegmentBase
    if let Some(sb) = select_segment_base(rep, adaptation, period) {
        let init_range = sb
            .initialization
            .as_ref()
            .and_then(|i| i.range.clone())
            .or_else(|| default_init_range(sb));
        // Without any init range the "init" would be the whole media file.
        return (
            init_range.as_ref().map(|_| effective_base.to_string()),
            init_range,
        );
    }

    // Fallback: a Representation that is one self-contained file. A BaseURL
    // that is only a directory for templates or lists is not an init segment.
    if tmpl.is_none()
        && select_segment_list(rep, adaptation, period).is_none()
        && !rep.base_url.is_empty()
    {
        return (Some(effective_base.to_string()), None);
    }

    (None, None)
}

// ---------------------------------------------------------------------------
// DRM info extraction
// ---------------------------------------------------------------------------

fn extract_drm_info(cps: &[ContentProtection], mpd_url: &str) -> DrmInfo {
    let mut info = DrmInfo::default();
    for cp in cps {
        info.is_drm_protected = true;
        let scheme = cp.scheme_id_uri.as_deref().unwrap_or("").to_lowercase();

        if scheme.contains("clearkey") {
            info.drm_system
                .get_or_insert_with(|| "clearkey".to_string());
            if let Some(laurl) = cp.clearkey_laurl.as_ref().and_then(|l| l.value.as_deref()) {
                if info.la_url.is_none() {
                    info.la_url = Some(laurl.to_string());
                }
            }
        } else if scheme.contains("widevine")
            || scheme.contains("edef8ba9-79d6-4ace-a3c8-27dcd51d21ed")
        {
            info.drm_system
                .get_or_insert_with(|| "widevine".to_string());
            if let Some(pssh) = cp.cenc_pssh.as_ref().and_then(|p| p.value.as_deref()) {
                info.pssh.get_or_insert_with(|| pssh.to_string());
            }
        } else if scheme.contains("playready")
            || scheme.contains("9a04f079-9840-4286-ab92-e65be0885f95")
        {
            info.drm_system
                .get_or_insert_with(|| "playready".to_string());
            if let Some(la) = cp.ms_laurl.as_ref().and_then(|m| m.license_url.as_deref()) {
                if info.la_url.is_none() {
                    info.la_url = Some(la.to_string());
                }
            }
        }

        if let Some(kid) = cp.cenc_default_kid.as_deref() {
            let kid_clean = kid.replace('-', "");
            info.key_id.get_or_insert(kid_clean);
        }
    }

    // Resolve relative LA URL
    if let Some(la) = info.la_url.as_deref() {
        if !la.starts_with("http://") && !la.starts_with("https://") {
            let resolved = resolve_url(mpd_url, la);
            info.la_url = Some(resolved);
        }
    }

    info
}

// ---------------------------------------------------------------------------
// Live sequence / depth helpers (ported from mpd_processor.py)
// ---------------------------------------------------------------------------

fn resolve_nominal_duration(segments: &[MpdSegment]) -> Option<u64> {
    let durations: Vec<u64> = segments
        .iter()
        .filter_map(|s| s.duration_mpd_timescale)
        .filter(|&d| d > 0)
        .collect();
    if durations.is_empty() {
        return None;
    }
    let mut sorted = durations.clone();
    sorted.sort_unstable();
    Some(sorted[sorted.len() / 2]) // median_low
}

/// What the last refresh of a live playlist listed: (segment key, media
/// sequence, discontinuity sequence).
type LiveWindow = Vec<(String, u64, u64)>;

type LiveWindows = HashMap<String, (Instant, LiveWindow)>;
static LIVE_WINDOWS: LazyLock<Mutex<LiveWindows>> = LazyLock::new(Mutex::default);
const MAX_LIVE_WINDOWS: usize = 1024;
/// A stream nobody has refreshed for this long is forgotten.
const LIVE_WINDOW_MAX_AGE: Duration = Duration::from_secs(600);

/// An identity for a segment that survives manifest refreshes.
fn live_segment_key(segment: &MpdSegment) -> String {
    match segment.start_unix {
        Some(start) => format!("{}", (start * 1000.0).round() as i64),
        None => format!("{}|{:?}", segment.media, segment.media_range),
    }
}

/// Return the MEDIA-SEQUENCE and DISCONTINUITY-SEQUENCE of the segment at
/// `first_listed`.
///
/// Manifest numbering restarts when `@startNumber` is absent or a period drops
/// out, so numbers are carried over from the previous refresh by matching
/// segments. `initial` is used for a stream not seen before. `boundaries[i]`
/// says whether a discontinuity precedes segment `i`.
fn live_sequences(
    stream: String,
    keys: &[String],
    boundaries: &[bool],
    first_listed: usize,
    initial: u64,
    now: Instant,
) -> (u64, u64) {
    let previous = LIVE_WINDOWS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&stream)
        .filter(|(seen, _)| now.saturating_duration_since(*seen) < LIVE_WINDOW_MAX_AGE)
        .map(|(_, window)| window.clone())
        .unwrap_or_default();
    let known: HashMap<&str, (u64, u64)> = previous
        .iter()
        .map(|(key, seq, disc)| (key.as_str(), (*seq, *disc)))
        .collect();

    let mut count = 0u64;
    let discontinuities: Vec<u64> = boundaries
        .iter()
        .map(|&b| {
            count += u64::from(b);
            count
        })
        .collect();

    let matched = keys
        .iter()
        .enumerate()
        .find_map(|(i, key)| known.get(key.as_str()).map(|&found| (i, found)));
    let (seq0, disc0) = match (matched, previous.last()) {
        (Some((i, (seq, disc))), _) => (
            seq.saturating_sub(i as u64),
            disc.saturating_sub(discontinuities.get(i).copied().unwrap_or(0)),
        ),
        (None, Some((_, seq, disc))) => (initial.max(seq.saturating_add(1)), disc + 1),
        (None, None) => (initial, 0),
    };

    let window: LiveWindow = keys
        .iter()
        .zip(&discontinuities)
        .enumerate()
        .skip(first_listed)
        .map(|(i, (key, disc))| {
            (
                key.clone(),
                seq0.saturating_add(i as u64),
                disc0.saturating_add(*disc),
            )
        })
        .collect();
    let result = window
        .first()
        .map(|(_, seq, disc)| (*seq, *disc))
        .unwrap_or((seq0, disc0));
    // Evict and insert atomically. A newer refresh may already have finished.
    let mut windows = LIVE_WINDOWS.lock().unwrap_or_else(|e| e.into_inner());
    if windows.get(&stream).is_some_and(|(seen, _)| *seen > now) {
        return result;
    }
    if windows.len() >= MAX_LIVE_WINDOWS && !windows.contains_key(&stream) {
        if let Some(oldest) = windows
            .iter()
            .min_by_key(|(_, (seen, _))| *seen)
            .map(|(key, _)| key.clone())
        {
            windows.remove(&oldest);
        }
    }
    windows.insert(stream, (now, window));
    result
}

/// Parse the `skip` option: comma-separated `start-end` seconds ranges.
pub fn parse_skip_ranges(value: &str) -> Vec<SkipRange> {
    let mut ranges = Vec::new();
    for part in value.split(',') {
        if ranges.len() >= 64 {
            break;
        }
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((start_str, end_str)) = part.split_once('-') else {
            continue;
        };
        let Ok(start) = start_str.trim().parse::<f64>() else {
            continue;
        };
        let Ok(end) = end_str.trim().parse::<f64>() else {
            continue;
        };
        if !start.is_finite() || !end.is_finite() || start < 0.0 || end < start {
            continue;
        }
        ranges.push(SkipRange::new(start, end));
    }
    ranges
}

/// Compute the live playlist depth (how many segments to include).
/// The configured `live_playlist_depth` is honoured directly.
pub fn compute_live_playlist_depth(
    _is_ts_mode: bool,
    _effective_start_offset: Option<f64>,
    configured_depth: usize,
    _extinf_values: &[f64],
) -> usize {
    configured_depth.max(1)
}

// ---------------------------------------------------------------------------
// Multi-period profile matching
// ---------------------------------------------------------------------------

/// Find the profile indices to join for `profile_id` across every period.
///
/// The requested profile is resolved in its own period; for every other period
/// the best match by media type, language, height and bandwidth is selected.
pub fn select_profile_indices(parsed: &ParsedMpd, profile_id: &str) -> Vec<usize> {
    let Some(base_idx) = parsed.profiles.iter().position(|p| p.id == profile_id) else {
        return Vec::new();
    };
    let base = &parsed.profiles[base_idx];
    let base_is_audio = base.is_audio();
    let base_is_video = base.is_video();

    let mut periods: Vec<usize> = parsed.profiles.iter().map(|p| p.period_index).collect();
    periods.sort_unstable();
    periods.dedup();

    let mut selected = Vec::new();
    for period in periods {
        let candidates: Vec<usize> = parsed
            .profiles
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                p.period_index == period
                    && ((base_is_audio && p.is_audio())
                        || (base_is_video && !base_is_audio && p.is_video()))
            })
            .map(|(idx, _)| idx)
            .collect();
        if candidates.is_empty() {
            continue;
        }
        let filtered: Vec<usize> = if base.lang.is_some() {
            let exact: Vec<usize> = candidates
                .iter()
                .copied()
                .filter(|&idx| parsed.profiles[idx].lang == base.lang)
                .collect();
            if exact.is_empty() {
                candidates
            } else {
                exact
            }
        } else {
            candidates
        };
        if let Some(best) = filtered.into_iter().min_by_key(|&idx| {
            let p = &parsed.profiles[idx];
            (
                p.height.abs_diff(base.height),
                p.bandwidth.abs_diff(base.bandwidth),
                p.rep_id != base.rep_id,
                p.id.as_str(),
            )
        }) {
            selected.push(best);
        }
    }
    selected
}

// ---------------------------------------------------------------------------
// HLS master manifest generation (build_hls)
// ---------------------------------------------------------------------------

/// Parameters passed through into proxied HLS URLs.
#[derive(Debug, Clone, Default)]
pub struct MpdProxyParams {
    pub api_password: String,
    /// The requested `profile_id` of a media playlist (live sequence state).
    pub profile_id: Option<String>,
    /// `h_*` headers to forward.
    pub pass_headers: HashMap<String, String>,
    /// DRM key_id (hex).
    pub key_id: Option<String>,
    /// DRM key (hex).
    pub key: Option<String>,
    /// Resolution filter (e.g. "1080p").
    pub resolution: Option<String>,
    /// Skip segment time ranges.
    pub skip: Option<String>,
    /// Start offset (seconds) from the manifest URL.
    pub start_offset: Option<f64>,
    /// Whether remux to TS was requested (unsupported; ignored, fMP4 output).
    pub remux_to_ts: bool,
    /// Response header overrides (`r_*`).
    pub response_headers: HashMap<String, String>,
    /// Response headers to remove (`x_headers`).
    pub x_headers: Vec<String>,
    /// Absolute expiry copied from the incoming request's ProxyData.
    pub exp: Option<u64>,
    /// IP binding copied from the incoming request's ProxyData.
    pub ip: Option<String>,
}

/// Build the HLS master manifest from a [`ParsedMpd`].
/// Returns the manifest as a UTF-8 string.
pub fn build_hls_master(
    parsed: &ParsedMpd,
    proxy_base: &str,
    mpd_url: &str,
    params: &MpdProxyParams,
) -> String {
    let version = 6;
    let mut hls = vec!["#EXTM3U".to_string(), format!("#EXT-X-VERSION:{version}")];
    let encryption_handler = if params.api_password.is_empty() {
        None
    } else {
        Some(
            EncryptionHandler::new(params.api_password.as_bytes())
                .expect("failed to create MPD encryption handler"),
        )
    };

    let first_video_period = parsed
        .profiles
        .iter()
        .filter(|p| p.is_video())
        .map(|p| p.period_index)
        .min();
    let first_audio_period = parsed
        .profiles
        .iter()
        .filter(|p| p.is_audio())
        .map(|p| p.period_index)
        .min();
    let audio_profiles: Vec<&MpdProfile> = parsed
        .profiles
        .iter()
        .filter(|p| p.is_audio() && Some(p.period_index) == first_audio_period)
        .collect();
    let mut video_profiles: Vec<&MpdProfile> = parsed
        .profiles
        .iter()
        .filter(|p| p.is_video() && Some(p.period_index) == first_video_period)
        .collect();

    // Resolution filter
    if let Some(res) = &params.resolution {
        video_profiles = filter_by_resolution(video_profiles, res);
    }

    // Sort highest bandwidth first so dedup keeps best codec per quality tier.
    video_profiles.sort_by_key(|p| std::cmp::Reverse(p.bandwidth));
    let mut seen_rep_ids = std::collections::HashSet::new();
    video_profiles.retain(|p| seen_rep_ids.insert(p.rep_id.clone()));

    if params.resolution.is_some() {
        video_profiles.truncate(1);
    } else {
        const MAX_VIDEO_VARIANTS: usize = 5;
        let mut seen_heights: std::collections::HashSet<u32> = std::collections::HashSet::new();
        video_profiles.retain(|p| seen_heights.insert(p.height));
        video_profiles.truncate(MAX_VIDEO_VARIANTS);
    }

    // Audio-only MPDs: emit standalone audio variants so the master is playable.
    if video_profiles.is_empty() && !audio_profiles.is_empty() {
        let mut sorted_audio = audio_profiles.clone();
        sorted_audio.sort_by_key(|p| std::cmp::Reverse(p.bandwidth));
        const MAX_AUDIO_VARIANTS: usize = 5;
        for profile in sorted_audio.into_iter().take(MAX_AUDIO_VARIANTS) {
            let playlist_url = build_playlist_url(
                proxy_base,
                mpd_url,
                &profile.id,
                params,
                encryption_handler.as_ref(),
            );
            let resolution = if profile.width > 0 && profile.height > 0 {
                format!(",RESOLUTION={}x{}", profile.width, profile.height)
            } else {
                String::new()
            };
            let codecs_attr = if profile.codecs.is_empty() {
                String::new()
            } else {
                format!(",CODECS=\"{}\"", profile.codecs)
            };
            hls.push(format!(
                "#EXT-X-STREAM-INF:BANDWIDTH={}{resolution}{codecs_attr}",
                profile.bandwidth
            ));
            hls.push(playlist_url);
        }
        return hls.join("\n");
    }

    // Determine the default audio profile (English preferred, else highest bandwidth).
    let default_audio_id: Option<String> = {
        let preferred = audio_profiles
            .iter()
            .filter(|p| {
                p.lang
                    .as_deref()
                    .map(|l| l.starts_with("en"))
                    .unwrap_or(false)
            })
            .max_by_key(|p| p.bandwidth)
            .or_else(|| audio_profiles.iter().max_by_key(|p| p.bandwidth));
        preferred.map(|p| p.id.clone())
    };

    let first_audio_codec: Option<&str> = {
        audio_profiles
            .iter()
            .find(|p| Some(&p.id) == default_audio_id.as_ref())
            .or_else(|| audio_profiles.first())
            .map(|p| p.codecs.as_str())
            .filter(|s| !s.is_empty())
    };

    // Audio tracks: one entry per unique language, capped at MAX_AUDIO_TRACKS.
    {
        const MAX_AUDIO_TRACKS: usize = 4;
        let mut seen_langs: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut sorted_audio = audio_profiles.clone();
        sorted_audio.sort_by(|a, b| {
            let a_def = Some(&a.id) == default_audio_id.as_ref();
            let b_def = Some(&b.id) == default_audio_id.as_ref();
            b_def.cmp(&a_def).then(b.bandwidth.cmp(&a.bandwidth))
        });
        let mut count = 0;
        for profile in sorted_audio {
            if count >= MAX_AUDIO_TRACKS {
                break;
            }
            let lang = profile.lang.as_deref().unwrap_or("und");
            if !seen_langs.insert(lang.to_string()) {
                continue;
            }
            let is_default = Some(&profile.id) == default_audio_id.as_ref();
            let default_attr = if is_default { "YES" } else { "NO" };
            let autoselect_attr = if is_default { "YES" } else { "NO" };
            let name = format!("Audio {lang} ({})", profile.bandwidth);
            let playlist_url = build_playlist_url(
                proxy_base,
                mpd_url,
                &profile.id,
                params,
                encryption_handler.as_ref(),
            );
            hls.push(format!(
                "#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"audio\",NAME=\"{name}\",DEFAULT={default_attr},AUTOSELECT={autoselect_attr},LANGUAGE=\"{lang}\",URI=\"{playlist_url}\""
            ));
            count += 1;
        }
    }

    // Video tracks
    for profile in &video_profiles {
        let audio_attr = if !audio_profiles.is_empty() {
            ",AUDIO=\"audio\"".to_string()
        } else {
            String::new()
        };

        let codecs = if let Some(ac) = first_audio_codec {
            if !audio_attr.is_empty() {
                format!("{},{ac}", profile.codecs)
            } else {
                profile.codecs.clone()
            }
        } else {
            profile.codecs.clone()
        };

        let playlist_url = build_playlist_url(
            proxy_base,
            mpd_url,
            &profile.id,
            params,
            encryption_handler.as_ref(),
        );

        hls.push(format!(
            "#EXT-X-STREAM-INF:BANDWIDTH={},RESOLUTION={}x{},CODECS=\"{codecs}\",FRAME-RATE={:.3}{audio_attr}",
            profile.bandwidth, profile.width, profile.height, profile.frame_rate
        ));
        hls.push(playlist_url);
    }

    hls.join("\n")
}

/// Build the HLS media playlist for one or more profiles (multi-period support).
pub fn build_hls_media_playlist(
    parsed: &ParsedMpd,
    profiles: &[&MpdProfile],
    proxy_base: &str,
    // Identity of the live stream across refreshes: what was asked for, not
    // where redirects led this time.
    stream_key: &str,
    params: &MpdProxyParams,
    skip_ranges: &[SkipRange],
    start_offset: Option<f64>,
    configured_depth: usize,
) -> String {
    let version = 6;
    let is_live = parsed.is_live;
    let encryption_handler = if params.api_password.is_empty() {
        None
    } else {
        Some(
            EncryptionHandler::new(params.api_password.as_bytes())
                .expect("failed to create MPD encryption handler"),
        )
    };

    let mut hls = vec!["#EXTM3U".to_string(), format!("#EXT-X-VERSION:{version}")];

    // Merge segments from all period-profiles into a single ordered list with
    // monotonically increasing sequence numbers across period boundaries.
    let mut merged: Vec<(&MpdSegment, &MpdProfile, u64)> = Vec::new();
    let mut next_base: u64 = 0;
    for profile in profiles {
        if profile.segments.is_empty() {
            warn!("No segments for profile {}", profile.id);
            continue;
        }
        let max_number = profile
            .segments
            .iter()
            .map(|s| s.number)
            .max()
            .unwrap_or(0)
            .max(1);
        for seg in &profile.segments {
            merged.push((seg, profile, next_base.saturating_add(seg.number)));
        }
        next_base = next_base.saturating_add(max_number);
    }

    if merged.is_empty() {
        return hls.join("\n");
    }

    let effective_start_offset = start_offset.or_else(|| if is_live { Some(-30.0) } else { None });
    if let Some(offset) = effective_start_offset {
        hls.push(format!("#EXT-X-START:TIME-OFFSET={offset:.1},PRECISE=YES"));
    }

    // Trim to live playlist depth (applied once to the combined segment list)
    let trimmed: &[(&MpdSegment, &MpdProfile, u64)] = if is_live {
        let extinf_vals: Vec<f64> = merged
            .iter()
            .filter_map(|(s, _, _)| if s.extinf > 0.0 { Some(s.extinf) } else { None })
            .collect();
        let depth = compute_live_playlist_depth(
            false,
            effective_start_offset,
            configured_depth,
            &extinf_vals,
        );
        let start = merged.len().saturating_sub(depth);
        &merged[start..]
    } else {
        &merged
    };

    if trimmed.is_empty() {
        return hls.join("\n");
    }

    let (first_seg, first_profile, first_sequence) = trimmed[0];

    // TARGETDURATION and MEDIA-SEQUENCE
    let extinf_vals: Vec<f64> = trimmed
        .iter()
        .filter_map(|(s, _, _)| if s.extinf > 0.0 { Some(s.extinf) } else { None })
        .collect();
    let target_duration = extinf_vals.iter().cloned().fold(0.0f64, f64::max).ceil() as u64;

    let (sequence, discontinuity_sequence) = if is_live {
        let keys: Vec<String> = merged.iter().map(|(s, _, _)| live_segment_key(s)).collect();
        let boundaries: Vec<bool> = std::iter::once(false)
            .chain(merged.windows(2).map(|pair| {
                pair[0].1.period_index != pair[1].1.period_index
                    || pair[0].1.init_url != pair[1].1.init_url
            }))
            .collect();
        // Explicit startNumber is authoritative; otherwise anchor to time.
        let initial = match (first_seg.start_unix, first_seg.extinf > 0.0) {
            (Some(start), true) if !first_profile.segment_template_start_number_explicit => {
                (start / first_seg.extinf).floor().max(1.0) as u64
            }
            _ => first_sequence.max(1),
        };
        let stream = format!(
            "{stream_key}|{}",
            params.profile_id.as_deref().unwrap_or(&first_profile.id)
        );
        live_sequences(
            stream,
            &keys,
            &boundaries,
            merged.len() - trimmed.len(),
            initial,
            Instant::now(),
        )
    } else {
        (first_sequence.max(1), 0)
    };

    hls.push(format!("#EXT-X-TARGETDURATION:{target_duration}"));
    hls.push(format!("#EXT-X-MEDIA-SEQUENCE:{sequence}"));
    if discontinuity_sequence > 0 {
        hls.push(format!(
            "#EXT-X-DISCONTINUITY-SEQUENCE:{discontinuity_sequence}"
        ));
    }
    if !is_live {
        hls.push("#EXT-X-PLAYLIST-TYPE:VOD".to_string());
    }

    // EXT-X-MAP for all fMP4 streams (live and VOD).
    let use_map = true;

    // Segment lines
    let mut skip_filter = if !skip_ranges.is_empty() {
        Some(SkipSegmentFilter::new(skip_ranges.to_vec()))
    } else {
        None
    };
    let mut need_discontinuity = false;
    let mut current_init_url: Option<&str> = None;
    let mut current_period: Option<usize> = None;

    for (segment, profile, _) in trimmed {
        let duration = segment.extinf;

        // Skip filter
        if let Some(ref mut sf) = skip_filter {
            if sf.check_and_advance(duration) {
                need_discontinuity = true;
                continue;
            }
        }

        let this_init = profile.init_url.as_deref().unwrap_or("");
        let first_segment_in_playlist = current_init_url.is_none();
        if first_segment_in_playlist {
            current_init_url = Some(this_init);
            current_period = Some(profile.period_index);
            if use_map && !this_init.is_empty() {
                let map_url = build_init_url(
                    proxy_base,
                    this_init,
                    &profile.mime_type,
                    profile.init_range.as_deref(),
                    params,
                    encryption_handler.as_ref(),
                );
                hls.push(format!("#EXT-X-MAP:URI=\"{map_url}\""));
            }
        } else {
            let period_changed = current_period != Some(profile.period_index);
            let init_changed = Some(this_init) != current_init_url;
            if period_changed || (use_map && init_changed) {
                hls.push("#EXT-X-DISCONTINUITY".to_string());
                need_discontinuity = false;
            }
            current_period = Some(profile.period_index);
            if use_map && init_changed {
                current_init_url = Some(this_init);
                if !this_init.is_empty() {
                    let map_url = build_init_url(
                        proxy_base,
                        this_init,
                        &profile.mime_type,
                        profile.init_range.as_deref(),
                        params,
                        encryption_handler.as_ref(),
                    );
                    hls.push(format!("#EXT-X-MAP:URI=\"{map_url}\""));
                }
            }
        }

        if need_discontinuity {
            hls.push("#EXT-X-DISCONTINUITY".to_string());
            need_discontinuity = false;
        }

        if let Some(pdt) = &segment.program_date_time {
            hls.push(format!("#EXT-X-PROGRAM-DATE-TIME:{pdt}"));
        }

        hls.push(format!("#EXTINF:{duration:.3},"));

        let seg_url = build_segment_url(
            proxy_base,
            profile.init_url.as_deref().unwrap_or(""),
            &segment.media,
            &profile.mime_type,
            is_live,
            use_map,
            profile.init_range.as_deref(),
            segment.init_range.as_deref(),
            segment.media_range.as_deref(),
            params,
            encryption_handler.as_ref(),
        );
        hls.push(seg_url);
    }

    if !is_live {
        hls.push("#EXT-X-ENDLIST".to_string());
    }

    hls.join("\n")
}

// ---------------------------------------------------------------------------
// URL builders
// ---------------------------------------------------------------------------

fn value_map_from_pairs(mut pairs: Vec<(String, String)>) -> serde_json::Value {
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut map = serde_json::Map::new();
    for (k, v) in pairs {
        map.insert(k, serde_json::Value::String(v));
    }
    serde_json::Value::Object(map)
}

fn sorted_map_pairs(map: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> =
        map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    pairs
}

fn pass_headers_value(params: &MpdProxyParams) -> serde_json::Value {
    value_map_from_pairs(sorted_map_pairs(&params.pass_headers))
}

fn response_headers_value(params: &MpdProxyParams) -> Option<serde_json::Value> {
    if params.response_headers.is_empty() {
        None
    } else {
        Some(value_map_from_pairs(sorted_map_pairs(
            &params.response_headers,
        )))
    }
}

fn push_common_token_params(params: &MpdProxyParams, query_params: &mut Vec<(String, String)>) {
    if let Some(skip) = &params.skip {
        query_params.push(("skip".to_string(), skip.clone()));
    }
    if let Some(offset) = params.start_offset {
        query_params.push(("start_offset".to_string(), offset.to_string()));
    }
    if params.remux_to_ts {
        query_params.push(("remux_to_ts".to_string(), "1".to_string()));
    }
    if !params.x_headers.is_empty() {
        query_params.push(("x_headers".to_string(), params.x_headers.join(",")));
    }
    if let Some(kid) = &params.key_id {
        query_params.push(("key_id".to_string(), kid.clone()));
    }
    if let Some(key) = &params.key {
        query_params.push(("key".to_string(), key.clone()));
    }
}

fn push_header_plain_params(url: &mut String, params: &MpdProxyParams) {
    if !params.x_headers.is_empty() {
        url.push_str(&format!(
            "&x_headers={}",
            urlencoding::encode(&params.x_headers.join(","))
        ));
    }
    for (k, v) in sorted_map_pairs(&params.response_headers) {
        url.push_str(&format!(
            "&r_{}={}",
            urlencoding::encode(&k),
            urlencoding::encode(&v)
        ));
    }
    for (k, v) in sorted_map_pairs(&params.pass_headers) {
        url.push_str(&format!(
            "&h_{}={}",
            urlencoding::encode(&k),
            urlencoding::encode(&v)
        ));
    }
}

fn token_proxy_url(
    proxy_base: &str,
    endpoint: &str,
    proxy_data: ProxyData,
    encryption_handler: &EncryptionHandler,
) -> String {
    let token = encryption_handler
        .encrypt_deterministic(&proxy_data)
        .expect("failed to encrypt MPD proxy URL");
    format!("{proxy_base}/_token_{token}{endpoint}")
}

fn build_playlist_url(
    proxy_base: &str,
    mpd_url: &str,
    profile_id: &str,
    params: &MpdProxyParams,
    encryption_handler: Option<&EncryptionHandler>,
) -> String {
    if !params.api_password.is_empty() {
        let handler = encryption_handler.expect("missing MPD encryption handler");
        let mut query_params: Vec<(String, String)> =
            vec![("profile_id".to_string(), profile_id.to_string())];
        push_common_token_params(params, &mut query_params);
        let proxy_data = ProxyData {
            destination: mpd_url.to_string(),
            query_params: Some(value_map_from_pairs(query_params)),
            request_headers: Some(pass_headers_value(params)),
            response_headers: response_headers_value(params),
            exp: params.exp,
            ip: params.ip.clone(),
        };
        return token_proxy_url(proxy_base, "/proxy/mpd/playlist", proxy_data, handler);
    }
    let encoded_mpd = urlencoding::encode(mpd_url);
    let mut url = format!(
        "{proxy_base}/proxy/mpd/playlist?d={encoded_mpd}&profile_id={}&api_password={}",
        urlencoding::encode(profile_id),
        urlencoding::encode(&params.api_password)
    );
    if let Some(kid) = &params.key_id {
        url.push_str(&format!("&key_id={}", urlencoding::encode(kid)));
    }
    if let Some(key) = &params.key {
        url.push_str(&format!("&key={}", urlencoding::encode(key)));
    }
    if let Some(skip) = &params.skip {
        url.push_str(&format!("&skip={}", urlencoding::encode(skip)));
    }
    if let Some(offset) = params.start_offset {
        url.push_str(&format!(
            "&start_offset={}",
            urlencoding::encode(&offset.to_string())
        ));
    }
    if params.remux_to_ts {
        url.push_str("&remux_to_ts=1");
    }
    push_header_plain_params(&mut url, params);
    url
}

fn build_segment_url(
    proxy_base: &str,
    init_url: &str,
    segment_url: &str,
    mime_type: &str,
    is_live: bool,
    use_map: bool,
    init_range: Option<&str>,
    seg_init_range: Option<&str>,
    segment_range: Option<&str>,
    params: &MpdProxyParams,
    encryption_handler: Option<&EncryptionHandler>,
) -> String {
    let ext = if params.remux_to_ts { "m4s" } else { "mp4" };
    if !params.api_password.is_empty() {
        let handler = encryption_handler.expect("missing MPD encryption handler");
        let mut query_params: Vec<(String, String)> = vec![
            ("init_url".to_string(), init_url.to_string()),
            ("segment_url".to_string(), segment_url.to_string()),
            ("mime_type".to_string(), mime_type.to_string()),
            (
                "is_live".to_string(),
                if is_live { "true" } else { "false" }.to_string(),
            ),
        ];
        if use_map {
            query_params.push(("use_map".to_string(), "true".to_string()));
        }
        let effective_init_range = seg_init_range.or(init_range);
        if let Some(range) = effective_init_range {
            query_params.push(("init_range".to_string(), range.to_string()));
        }
        if let Some(range) = segment_range {
            query_params.push(("segment_range".to_string(), range.to_string()));
        }
        if let Some(kid) = &params.key_id {
            query_params.push(("key_id".to_string(), kid.clone()));
        }
        if let Some(key) = &params.key {
            query_params.push(("key".to_string(), key.clone()));
        }
        if !params.x_headers.is_empty() {
            query_params.push(("x_headers".to_string(), params.x_headers.join(",")));
        }
        let proxy_data = ProxyData {
            destination: String::new(),
            query_params: Some(value_map_from_pairs(query_params)),
            request_headers: Some(pass_headers_value(params)),
            response_headers: response_headers_value(params),
            exp: params.exp,
            ip: params.ip.clone(),
        };
        return token_proxy_url(
            proxy_base,
            &format!("/proxy/mpd/segment.{ext}"),
            proxy_data,
            handler,
        );
    }
    let mut url = format!(
        "{proxy_base}/proxy/mpd/segment.{ext}?init_url={}&segment_url={}&mime_type={}&is_live={}&api_password={}",
        urlencoding::encode(init_url),
        urlencoding::encode(segment_url),
        urlencoding::encode(mime_type),
        if is_live { "true" } else { "false" },
        urlencoding::encode(&params.api_password)
    );
    if use_map {
        url.push_str("&use_map=true");
    }
    let effective_init_range = seg_init_range.or(init_range);
    if let Some(range) = effective_init_range {
        url.push_str(&format!("&init_range={}", urlencoding::encode(range)));
    }
    if let Some(range) = segment_range {
        url.push_str(&format!("&segment_range={}", urlencoding::encode(range)));
    }
    if let Some(kid) = &params.key_id {
        url.push_str(&format!("&key_id={}", urlencoding::encode(kid)));
    }
    if let Some(key) = &params.key {
        url.push_str(&format!("&key={}", urlencoding::encode(key)));
    }
    push_header_plain_params(&mut url, params);
    url
}

fn build_init_url(
    proxy_base: &str,
    init_url: &str,
    mime_type: &str,
    init_range: Option<&str>,
    params: &MpdProxyParams,
    encryption_handler: Option<&EncryptionHandler>,
) -> String {
    if !params.api_password.is_empty() {
        let handler = encryption_handler.expect("missing MPD encryption handler");
        let mut query_params: Vec<(String, String)> = vec![
            ("init_url".to_string(), init_url.to_string()),
            ("mime_type".to_string(), mime_type.to_string()),
        ];
        if let Some(range) = init_range {
            query_params.push(("init_range".to_string(), range.to_string()));
        }
        if let Some(kid) = &params.key_id {
            query_params.push(("key_id".to_string(), kid.clone()));
        }
        if let Some(key) = &params.key {
            query_params.push(("key".to_string(), key.clone()));
        }
        if !params.x_headers.is_empty() {
            query_params.push(("x_headers".to_string(), params.x_headers.join(",")));
        }
        let proxy_data = ProxyData {
            destination: String::new(),
            query_params: Some(value_map_from_pairs(query_params)),
            request_headers: Some(pass_headers_value(params)),
            response_headers: response_headers_value(params),
            exp: params.exp,
            ip: params.ip.clone(),
        };
        return token_proxy_url(proxy_base, "/proxy/mpd/init", proxy_data, handler);
    }
    let mut url = format!(
        "{proxy_base}/proxy/mpd/init?init_url={}&mime_type={}&api_password={}",
        urlencoding::encode(init_url),
        urlencoding::encode(mime_type),
        urlencoding::encode(&params.api_password)
    );
    if let Some(range) = init_range {
        url.push_str(&format!("&init_range={}", urlencoding::encode(range)));
    }
    if let Some(kid) = &params.key_id {
        url.push_str(&format!("&key_id={}", urlencoding::encode(kid)));
    }
    if let Some(key) = &params.key {
        url.push_str(&format!("&key={}", urlencoding::encode(key)));
    }
    push_header_plain_params(&mut url, params);
    url
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn parse_frame_rate(s: &str) -> f64 {
    if s.contains('/') {
        let parts: Vec<&str> = s.split('/').collect();
        if parts.len() == 2 {
            let num: f64 = parts[0].parse().unwrap_or(30000.0);
            let den: f64 = parts[1].parse().unwrap_or(1001.0);
            if den > 0.0 {
                return (num / den * 1000.0).round() / 1000.0;
            }
        }
    }
    s.parse().unwrap_or(29.97)
}

fn filter_by_resolution<'a>(profiles: Vec<&'a MpdProfile>, target: &str) -> Vec<&'a MpdProfile> {
    let target_h: u32 = target.trim_end_matches('p').parse().unwrap_or(1080);
    let mut valid: Vec<&MpdProfile> = profiles.iter().copied().filter(|p| p.height > 0).collect();
    if valid.is_empty() {
        return profiles;
    }
    // Find the profile at or below target height
    valid.sort_by_key(|p| std::cmp::Reverse(p.height));

    let selected = valid
        .iter()
        .copied()
        .find(|p| p.height <= target_h)
        .or_else(|| valid.last().copied());

    if let Some(s) = selected {
        vec![s]
    } else {
        profiles
    }
}

fn unix_to_iso8601(unix: f64) -> Option<String> {
    let ts = time::OffsetDateTime::from_unix_timestamp(unix as i64).ok()?;
    let fmt = time::format_description::well_known::Rfc3339;
    ts.format(&fmt).ok()
}

// ---------------------------------------------------------------------------
// SIDX (Segment Index) parser
// ---------------------------------------------------------------------------

/// One media subsegment described by a SIDX box.
pub struct SidxFragment {
    /// First byte of this fragment in the original media file.
    pub start: u64,
    /// Last byte of this fragment in the original media file (inclusive).
    pub end: u64,
    /// Subsegment duration in SIDX timescale ticks.
    pub duration_timescale: u64,
    /// SIDX timescale (ticks per second).
    pub timescale: u32,
}

/// Parse a SIDX box from `data` (which may contain other boxes before it, e.g. `styp`)
/// and return per-fragment byte-range descriptors.
///
/// `index_range_start` is the file offset of `data[0]` (i.e. the start byte of the
/// `@indexRange` attribute value).  Fragment file offsets are computed relative to the
/// end of the SIDX box itself:
///
/// ```text
/// first_fragment_start = sidx_box_end_in_file + first_offset
/// ```
///
/// Returns an empty `Vec` if the box cannot be parsed (bad data, missing SIDX, etc.).
pub fn parse_sidx_fragments(data: &[u8], index_range_start: u64) -> Vec<SidxFragment> {
    inner(data, index_range_start).unwrap_or_default()
}

fn inner(data: &[u8], index_range_start: u64) -> Option<Vec<SidxFragment>> {
    fn r8(d: &[u8], o: usize) -> Option<u8> {
        d.get(o).copied()
    }
    fn r16(d: &[u8], o: usize) -> Option<u16> {
        Some(u16::from_be_bytes([*d.get(o)?, *d.get(o + 1)?]))
    }
    fn r32(d: &[u8], o: usize) -> Option<u32> {
        Some(u32::from_be_bytes([
            *d.get(o)?,
            *d.get(o + 1)?,
            *d.get(o + 2)?,
            *d.get(o + 3)?,
        ]))
    }
    fn r64(d: &[u8], o: usize) -> Option<u64> {
        Some(u64::from_be_bytes([
            *d.get(o)?,
            *d.get(o + 1)?,
            *d.get(o + 2)?,
            *d.get(o + 3)?,
            *d.get(o + 4)?,
            *d.get(o + 5)?,
            *d.get(o + 6)?,
            *d.get(o + 7)?,
        ]))
    }

    // Scan forward to find the `sidx` box (may be preceded by `styp` or others).
    let mut scan = 0usize;
    let sidx_local_start = loop {
        if scan + 8 > data.len() {
            return None;
        }
        let bsize = r32(data, scan)? as usize;
        if bsize < 8 {
            return None;
        }
        if data.get(scan + 4..scan + 8) == Some(b"sidx") {
            break scan;
        }
        scan = match scan.checked_add(bsize) {
            Some(next) if next > scan && next <= data.len() => next,
            _ => return None,
        };
    };

    let sidx_file_start = index_range_start + sidx_local_start as u64;
    let sidx_box_size = r32(data, sidx_local_start)? as u64;
    let sidx_file_end = sidx_file_start + sidx_box_size; // first byte *after* sidx

    let mut off = sidx_local_start + 8; // skip box-size + box-type

    let version = r8(data, off)?;
    off += 4; // version (1) + flags (3)

    off += 4; // reference_id

    let timescale = r32(data, off)?;
    off += 4;

    let first_offset = if version == 0 {
        off += 4; // earliest_presentation_time (32-bit)
        let fo = r32(data, off)? as u64;
        off += 4;
        fo
    } else {
        off += 8; // earliest_presentation_time (64-bit)
        let fo = r64(data, off)?;
        off += 8;
        fo
    };

    off += 2; // reserved
    let reference_count = r16(data, off)? as usize;
    off += 2;
    let max_references = data.len().saturating_sub(off) / 12;
    let reference_count = reference_count.min(max_references);

    let mut frag_start = sidx_file_end.saturating_add(first_offset);
    let mut fragments = Vec::with_capacity(reference_count);

    for _ in 0..reference_count {
        if off + 12 > data.len() {
            break;
        }

        let ref_field = r32(data, off)?;
        off += 4;
        let ref_type = (ref_field >> 31) & 1;
        let referenced_size = (ref_field & 0x7FFF_FFFF) as u64;

        let duration = r32(data, off)? as u64;
        off += 4;
        off += 4; // SAP field (ignored)

        if ref_type == 0 && referenced_size > 0 {
            // media reference; skip index-of-indexes (type 1)
            fragments.push(SidxFragment {
                start: frag_start,
                end: frag_start.saturating_add(referenced_size - 1),
                duration_timescale: duration,
                timescale,
            });
        }

        frag_start = frag_start.saturating_add(referenced_size);
    }

    Some(fragments)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> MpdProxyParams {
        MpdProxyParams {
            api_password: "pass".to_string(),
            ..Default::default()
        }
    }

    fn handler_for(params: &MpdProxyParams) -> EncryptionHandler {
        EncryptionHandler::new(params.api_password.as_bytes()).unwrap()
    }

    fn decrypt_token_url(
        url: &str,
        password: &str,
        client_ip: Option<&str>,
    ) -> (String, ProxyData) {
        let (_, rest) = url.split_once("/_token_").expect("missing token path");
        let (token, endpoint) = rest.split_once('/').expect("missing endpoint");
        let handler = EncryptionHandler::new(password.as_bytes()).unwrap();
        let data = handler.decrypt(token, client_ip).unwrap();
        (format!("/{endpoint}"), data)
    }

    #[test]
    fn mpd_urls_preserve_public_path_prefix() {
        let base = "https://proxy.example.test/mediaflow/prefix";
        let params = params();
        let handler = handler_for(&params);

        let playlist = build_playlist_url(
            base,
            "https://cdn.example.test/manifest.mpd",
            "video_1080",
            &params,
            Some(&handler),
        );
        let segment = build_segment_url(
            base,
            "https://cdn.example.test/init.mp4",
            "https://cdn.example.test/seg-1.m4s",
            "video/mp4",
            false,
            false,
            None,
            None,
            None,
            &params,
            Some(&handler),
        );
        let init = build_init_url(
            base,
            "https://cdn.example.test/init.mp4",
            "video/mp4",
            None,
            &params,
            Some(&handler),
        );

        assert!(playlist.starts_with(&format!("{base}/_token_")));
        assert!(segment.starts_with(&format!("{base}/_token_")));
        assert!(init.starts_with(&format!("{base}/_token_")));

        let (endpoint, pd) = decrypt_token_url(&playlist, "pass", None);
        assert_eq!(endpoint, "/proxy/mpd/playlist");
        assert_eq!(pd.destination, "https://cdn.example.test/manifest.mpd");
        assert_eq!(pd.query_params.unwrap()["profile_id"], "video_1080");

        let (endpoint, pd) = decrypt_token_url(&segment, "pass", None);
        assert_eq!(endpoint, "/proxy/mpd/segment.mp4");
        assert_eq!(pd.destination, "");
        let qp = pd.query_params.unwrap();
        assert_eq!(qp["init_url"], "https://cdn.example.test/init.mp4");
        assert_eq!(qp["segment_url"], "https://cdn.example.test/seg-1.m4s");
        assert_eq!(qp["mime_type"], "video/mp4");
        assert_eq!(qp["is_live"], "false");

        let (endpoint, pd) = decrypt_token_url(&init, "pass", None);
        assert_eq!(endpoint, "/proxy/mpd/init");
        assert_eq!(pd.destination, "");
        assert_eq!(
            pd.query_params.unwrap()["init_url"],
            "https://cdn.example.test/init.mp4"
        );
    }

    #[test]
    fn mpd_token_urls_hide_secrets_and_carry_exp_ip() {
        let base = "https://proxy.example.test/mediaflow/prefix";
        let mut pass_headers = HashMap::new();
        pass_headers.insert("Referer".to_string(), "https://site.example/".to_string());
        let params = MpdProxyParams {
            api_password: "super-secret".to_string(),
            pass_headers,
            key_id: Some("kid-abc".to_string()),
            key: Some("drm-secret-key".to_string()),
            skip: Some("1-2".to_string()),
            remux_to_ts: false,
            exp: Some(4_102_444_800),
            ip: Some("1.2.3.4".to_string()),
            ..Default::default()
        };
        let handler = handler_for(&params);

        let build_playlist = || {
            build_playlist_url(
                base,
                "https://cdn.example.test/manifest.mpd",
                "video_1080",
                &params,
                Some(&handler),
            )
        };
        let build_segment = || {
            build_segment_url(
                base,
                "https://cdn.example.test/init.mp4",
                "https://cdn.example.test/seg-1.m4s",
                "video/mp4",
                true,
                true,
                Some("0-99"),
                None,
                Some("100-199"),
                &params,
                Some(&handler),
            )
        };
        let build_init = || {
            build_init_url(
                base,
                "https://cdn.example.test/init.mp4",
                "video/mp4",
                Some("0-99"),
                &params,
                Some(&handler),
            )
        };

        let playlist = build_playlist();
        let segment = build_segment();
        let init = build_init();

        // Identical input yields identical deterministic tokens.
        assert_eq!(playlist, build_playlist());
        assert_eq!(segment, build_segment());
        assert_eq!(init, build_init());

        for url in [&playlist, &segment, &init] {
            assert!(url.starts_with(&format!("{base}/_token_")));
            assert!(!url.contains("super-secret"));
            assert!(!url.contains("drm-secret-key"));
            assert!(!url.contains("kid-abc"));
            assert!(!url.contains("cdn.example.test"));
            assert!(!url.contains("api_password"));
        }

        let (_, pd) = decrypt_token_url(&playlist, "super-secret", Some("1.2.3.4"));
        assert_eq!(pd.exp, Some(4_102_444_800));
        assert_eq!(pd.ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(pd.response_headers, None);
        assert_eq!(
            pd.request_headers.unwrap()["Referer"],
            "https://site.example/"
        );
        let qp = pd.query_params.unwrap();
        assert_eq!(qp["profile_id"], "video_1080");
        assert_eq!(qp["key_id"], "kid-abc");
        assert_eq!(qp["key"], "drm-secret-key");
        assert_eq!(qp["skip"], "1-2");

        let (_, pd) = decrypt_token_url(&segment, "super-secret", Some("1.2.3.4"));
        assert_eq!(pd.exp, Some(4_102_444_800));
        assert_eq!(pd.ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(pd.response_headers, None);
        assert_eq!(
            pd.request_headers.unwrap()["Referer"],
            "https://site.example/"
        );
        let qp = pd.query_params.unwrap();
        assert_eq!(qp["init_range"], "0-99");
        assert_eq!(qp["segment_range"], "100-199");
        assert_eq!(qp["use_map"], "true");
        assert_eq!(qp["key_id"], "kid-abc");
        assert_eq!(qp["key"], "drm-secret-key");

        let (_, pd) = decrypt_token_url(&init, "super-secret", Some("1.2.3.4"));
        assert_eq!(pd.exp, Some(4_102_444_800));
        assert_eq!(pd.ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(pd.response_headers, None);
        assert_eq!(
            pd.request_headers.unwrap()["Referer"],
            "https://site.example/"
        );
        let qp = pd.query_params.unwrap();
        assert_eq!(qp["init_url"], "https://cdn.example.test/init.mp4");
        assert_eq!(qp["mime_type"], "video/mp4");
        assert_eq!(qp["init_range"], "0-99");
        assert_eq!(qp["key_id"], "kid-abc");
        assert_eq!(qp["key"], "drm-secret-key");
    }

    #[test]
    fn live_windows_are_bounded_in_entries_and_age() {
        let start = Instant::now();
        let keys = vec!["1".to_string()];
        let run = |stream: &str, initial, now| {
            live_sequences(stream.to_string(), &keys, &[false], 0, initial, now)
        };
        assert_eq!(run("age-test", 5, start), (5, 0));
        assert_eq!(run("age-test", 9, start), (5, 0), "carried over");
        assert_eq!(
            run("age-test", 9, start + LIVE_WINDOW_MAX_AGE),
            (9, 0),
            "forgotten once stale"
        );
        let recent = start + Duration::from_secs(1);
        assert_eq!(run("recent", 7, recent), (7, 0));
        for i in 0..MAX_LIVE_WINDOWS + 10 {
            run(&format!("cap-{i}"), 1, start);
        }
        assert_eq!(run("recent", 99, recent), (7, 0), "keep active streams");
        assert!(LIVE_WINDOWS.lock().unwrap().len() <= MAX_LIVE_WINDOWS);
    }

    #[test]
    fn mpd_urls_keep_plain_form_without_password() {
        let base = "https://proxy.example.test/mediaflow/prefix";
        let params = MpdProxyParams {
            api_password: String::new(),
            key_id: Some("kid".to_string()),
            key: Some("key123".to_string()),
            ..Default::default()
        };

        let playlist = build_playlist_url(
            base,
            "https://cdn.example.test/manifest.mpd",
            "video_1080",
            &params,
            None,
        );
        let segment = build_segment_url(
            base,
            "https://cdn.example.test/init.mp4",
            "https://cdn.example.test/seg-1.m4s",
            "video/mp4",
            false,
            false,
            None,
            None,
            None,
            &params,
            None,
        );
        let init = build_init_url(
            base,
            "https://cdn.example.test/init.mp4",
            "video/mp4",
            None,
            &params,
            None,
        );

        assert_eq!(
            playlist,
            format!(
                "{base}/proxy/mpd/playlist?d=https%3A%2F%2Fcdn.example.test%2Fmanifest.mpd&profile_id=video_1080&api_password=&key_id=kid&key=key123"
            )
        );
        assert!(segment.starts_with(&format!("{base}/proxy/mpd/segment.mp4?init_url=")));
        assert!(segment.contains("&api_password=&key_id=kid&key=key123"));
        assert!(init.starts_with(&format!("{base}/proxy/mpd/init?init_url=")));
        assert!(init.contains("&api_password=&key_id=kid&key=key123"));
        assert!(!playlist.contains("/_token_"));
        assert!(!segment.contains("/_token_"));
        assert!(!init.contains("/_token_"));
    }
}
