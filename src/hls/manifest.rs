/// HLS M3U8 manifest processor.
///
/// Rewrites an upstream M3U8 playlist line by line: only URI lines and
/// `URI="..."` attributes change; every other byte (including non-UTF-8
/// titles, comments, ordering and missing trailing newlines) is preserved.
use std::collections::HashMap;
use std::time::Duration;

use crate::hls::skip_filter::{SkipRange, SkipSegmentFilter};
use crate::utils::child_url::ChildUrl;
use crate::utils::url::resolve_url;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Local segment extension helper. Unlike the generic utility it also knows
/// the HLS/WebVTT extensions used for content types.
pub fn hls_segment_extension(url: &str) -> &'static str {
    let lower = url.to_ascii_lowercase();
    let path = lower.split(['?', '#']).next().unwrap_or(&lower);
    if path.ends_with(".m4s") {
        "m4s"
    } else if path.ends_with(".mp4") {
        "mp4"
    } else if path.ends_with(".m4v") {
        "m4v"
    } else if path.ends_with(".m4a") {
        "m4a"
    } else if path.ends_with(".aac") {
        "aac"
    } else if path.ends_with(".vtt") {
        "vtt"
    } else if path.ends_with(".json") {
        "json"
    } else {
        "ts"
    }
}

/// Content type for a segment URL based on its extension.
pub fn segment_content_type_for_url(url: &str) -> &'static str {
    match hls_segment_extension(url) {
        "ts" => "video/mp2t",
        "m4s" | "mp4" | "m4v" => "video/mp4",
        "m4a" => "audio/mp4",
        "aac" => "audio/aac",
        "vtt" => "text/vtt",
        "json" => "application/json",
        _ => "application/octet-stream",
    }
}

/// Build a proxied URL for a **manifest / sub-playlist** endpoint.
pub fn proxy_manifest_url(proxy_base: &str, destination: &str, params: &ProxyParams) -> String {
    let child_url = params.child_url(proxy_base);
    child_url.build_or_plain(
        "/proxy/hls/manifest",
        destination,
        &HashMap::new(),
        &params.pass_headers,
    )
}

/// Build a proxied URL for a **segment** endpoint.
pub fn proxy_segment_url(proxy_base: &str, destination: &str, params: &ProxyParams) -> String {
    let child_url = params.child_url(proxy_base);
    let ext = hls_segment_extension(destination);
    let mut query_params = HashMap::new();
    if let Some(playlist_url) = &params.playlist_url {
        query_params.insert("playlist_url".to_string(), playlist_url.clone());
    }

    child_url.build_or_plain(
        &format!("/proxy/hls/segment.{ext}"),
        destination,
        &query_params,
        &params.pass_headers,
    )
}

/// Build a proxied URL for a **key** endpoint.
/// Uses the segment endpoint path (no extension override).
pub fn proxy_key_url(proxy_base: &str, destination: &str, params: &ProxyParams) -> String {
    let child_url = params.child_url(proxy_base);
    child_url.build_or_plain(
        "/proxy/hls/segment",
        destination,
        &HashMap::new(),
        &params.pass_headers,
    )
}

// ---------------------------------------------------------------------------
// ProxyParams — context passed to the manifest processor
// ---------------------------------------------------------------------------

/// Parameters forwarded from the incoming request to all generated proxy URLs.
#[derive(Debug, Clone, Default)]
pub struct ProxyParams {
    /// Configured `api_password` (empty on no-auth servers).
    pub api_password: String,
    /// `h_*` request headers to re-attach to proxied URLs.
    pub pass_headers: HashMap<String, String>,
    /// Upstream media playlist URL that produced segment proxy URLs.
    pub playlist_url: Option<String>,
    /// Absolute expiry inherited from the incoming request's `ProxyData`.
    pub exp: Option<u64>,
    /// IP binding inherited from the incoming request's `ProxyData`.
    pub ip: Option<String>,
}

impl ProxyParams {
    pub fn new(api_password: &str, pass_headers: HashMap<String, String>) -> Self {
        Self {
            api_password: api_password.to_string(),
            pass_headers,
            playlist_url: None,
            exp: None,
            ip: None,
        }
    }

    fn child_url(&self, proxy_base: &str) -> ChildUrl {
        ChildUrl::from_restrictions(proxy_base, &self.api_password, self.exp, self.ip.clone())
    }

    pub fn with_playlist_url(mut self, playlist_url: &str) -> Self {
        self.playlist_url = Some(playlist_url.to_string());
        self
    }
}

// ---------------------------------------------------------------------------
// ManifestProcessor
// ---------------------------------------------------------------------------

/// Options that control manifest rewriting behaviour.
#[derive(Debug, Clone, Default)]
pub struct ManifestOptions {
    /// If set, only the key URL is proxied; segment URLs are returned direct.
    pub key_only_proxy: bool,
    /// If set, return all absolute URLs without any proxying.
    pub no_proxy: bool,
    /// Force all playlist/variant URLs through the proxy.
    pub force_playlist_proxy: bool,
    /// Skip ranges to filter out.
    pub skip_ranges: Vec<SkipRange>,
    /// Original `skip` parameter text, propagated to variant playlists.
    pub skip: Option<String>,
    /// Optional `EXT-X-START:TIME-OFFSET` value to inject.
    pub start_offset: Option<f64>,
    /// Inject `start_offset` even for VOD streams.
    pub force_start_offset: bool,
    /// Replace the original key URL with this URL.
    pub key_url: Option<String>,
    /// Redirect to the highest resolution variant when this is a master.
    pub max_res: bool,
    /// Select a variant at or below this resolution (e.g. `720p`).
    pub resolution: Option<String>,
    /// `r_*` response headers to add to this manifest response and propagate.
    pub response_headers: HashMap<String, String>,
    /// `rp_*` response headers to propagate to segment URLs.
    pub propagate_headers: HashMap<String, String>,
    /// `x_headers` response header names to remove.
    pub remove_headers: Vec<String>,
}

/// Processes an upstream M3U8 playlist, rewriting URLs through the local proxy.
pub struct ManifestProcessor {
    proxy_base: String,
    params: ProxyParams,
    opts: ManifestOptions,
    child_url: ChildUrl,
}

impl ManifestProcessor {
    pub fn new(proxy_base: &str, params: ProxyParams, opts: ManifestOptions) -> Self {
        let child_url = params.child_url(proxy_base);
        Self {
            proxy_base: proxy_base.to_string(),
            params,
            opts,
            child_url,
        }
    }

    fn option_query_params(&self) -> HashMap<String, String> {
        let mut q = HashMap::new();
        if self.opts.key_only_proxy {
            q.insert("key_only_proxy".to_string(), "true".to_string());
        }
        if self.opts.force_playlist_proxy {
            q.insert("force_playlist_proxy".to_string(), "true".to_string());
        }
        if self.opts.max_res {
            q.insert("max_res".to_string(), "true".to_string());
        }
        if let Some(res) = &self.opts.resolution {
            q.insert("resolution".to_string(), res.clone());
        }
        if let Some(key_url) = &self.opts.key_url {
            q.insert("key_url".to_string(), key_url.clone());
        }
        if let Some(skip) = &self.opts.skip {
            q.insert("skip".to_string(), skip.clone());
        }
        if let Some(offset) = self.opts.start_offset {
            q.insert("start_offset".to_string(), offset.to_string());
        }
        for (k, v) in &self.opts.response_headers {
            q.insert(format!("r_{k}"), v.clone());
        }
        for (k, v) in &self.opts.propagate_headers {
            q.insert(format!("rp_{k}"), v.clone());
        }
        if !self.opts.remove_headers.is_empty() {
            q.insert("x_headers".to_string(), self.opts.remove_headers.join(","));
        }
        q
    }

    fn manifest_url(&self, destination: &str) -> String {
        let query_params = self.option_query_params();
        self.child_url.build_or_plain(
            "/proxy/hls/manifest",
            destination,
            &query_params,
            &self.params.pass_headers,
        )
    }

    fn segment_query_params(&self) -> HashMap<String, String> {
        let mut query_params = HashMap::new();
        if let Some(playlist_url) = &self.params.playlist_url {
            query_params.insert("playlist_url".to_string(), playlist_url.clone());
        }
        for (k, v) in &self.opts.propagate_headers {
            query_params.insert(format!("r_{k}"), v.clone());
        }
        if !self.opts.remove_headers.is_empty() {
            query_params.insert("x_headers".to_string(), self.opts.remove_headers.join(","));
        }
        query_params
    }

    fn segment_url(&self, destination: &str) -> String {
        let ext = hls_segment_extension(destination);
        let query_params = self.segment_query_params();
        self.child_url.build_or_plain(
            &format!("/proxy/hls/segment.{ext}"),
            destination,
            &query_params,
            &self.params.pass_headers,
        )
    }

    fn key_url(&self, destination: &str) -> String {
        self.child_url.build_or_plain(
            "/proxy/hls/segment",
            destination,
            &HashMap::new(),
            &self.params.pass_headers,
        )
    }

    /// Process the raw `content` of an M3U8 playlist fetched from `source_url`.
    ///
    /// Returns the modified playlist as a lossy UTF-8 `String` for callers that
    /// need text. Byte-preserving callers should use [`Self::process_bytes`].
    pub fn process(&self, content: &[u8], source_url: &str) -> String {
        String::from_utf8_lossy(&self.process_bytes(content, source_url)).into_owned()
    }

    /// Process the raw bytes of an M3U8 playlist, preserving every byte that is
    /// not a rewritten URI or `URI="..."` attribute.
    pub fn process_bytes(&self, content: &[u8], source_url: &str) -> Vec<u8> {
        let content = strip_bom(content);
        let lines = split_lines_bytes(content);
        let is_vod = is_vod_playlist(content);
        let inject_start =
            self.opts.start_offset.is_some() && (self.opts.force_start_offset || !is_vod);
        let newline: &[u8] = if content.windows(2).any(|w| w == b"\r\n") {
            b"\r\n"
        } else {
            b"\n"
        };

        let mut out = Vec::with_capacity(content.len() + 256);
        // Segments are only held back when skipping; otherwise every line is
        // written where it was found.
        let mut skip_filter = (!self.opts.skip_ranges.is_empty())
            .then(|| SkipSegmentFilter::new(self.opts.skip_ranges.clone()));
        let selected_variant = self.selected_variant(&lines);
        // A list without a target duration is a channel list, not media segments.
        let is_media = lines
            .iter()
            .any(|line| trimmed_bytes(line.bytes).starts_with(b"#EXT-X-TARGETDURATION"));
        let mut variant_index = 0usize;
        let mut drop_variant = false;
        let mut pending_variant = false;
        let mut start_injected = false;

        // Tags belonging to the next media segment, and whether that segment
        // (between its #EXTINF and URI line) is being dropped.
        let mut held: Vec<u8> = Vec::new();
        let mut skipping = false;
        let mut any_skipped = false;
        let mut need_discontinuity = false;
        let mut has_discontinuity = false;
        let mut sequence = 0u64;
        // Where the previous byte range ended: `#EXT-X-BYTERANGE:n` without an
        // offset continues there, even when that segment was dropped.
        let mut range_end = 0u64;
        // Rewritten AES-128 KEY line that relies on the media sequence as IV.
        let mut implicit_iv_key: Option<Vec<u8>> = None;

        for line in lines {
            let core = line.bytes;
            let trimmed = trimmed_bytes(core);

            if trimmed.is_empty() {
                if !skipping {
                    let target = if held.is_empty() { &mut out } else { &mut held };
                    emit_line(target, core, line.ending);
                }
                continue;
            }

            if !trimmed.starts_with(b"#") {
                if drop_variant {
                    drop_variant = false;
                    pending_variant = false;
                    continue;
                }
                if skipping {
                    skipping = false;
                    sequence = sequence.saturating_add(1);
                    continue;
                }
                if need_discontinuity && !has_discontinuity {
                    out.extend_from_slice(b"#EXT-X-DISCONTINUITY");
                    out.extend_from_slice(newline);
                }
                need_discontinuity = false;
                has_discontinuity = false;
                // Dropping segments shifts the sequence numbers, so spell out
                // the IV the player would otherwise derive from them.
                if any_skipped {
                    if let Some(key) = &implicit_iv_key {
                        out.extend_from_slice(key);
                        out.extend_from_slice(format!(",IV=0x{sequence:032x}").as_bytes());
                        out.extend_from_slice(newline);
                    }
                }
                sequence = sequence.saturating_add(1);
                out.append(&mut held);
                let uri = String::from_utf8_lossy(trimmed);
                let rewritten = self.rewrite_uri_line(&uri, source_url, pending_variant, is_media);
                out.extend_from_slice(rewritten.as_bytes());
                out.extend_from_slice(line.ending);
                pending_variant = false;
                continue;
            }

            if trimmed == b"#EXTM3U" || trimmed.starts_with(b"#EXTM3U ") {
                emit_line(&mut out, core, line.ending);
                if let Some(offset) = self.opts.start_offset {
                    if inject_start && !start_injected {
                        if line.ending.is_empty() {
                            out.extend_from_slice(newline);
                        }
                        out.extend_from_slice(
                            format!("#EXT-X-START:TIME-OFFSET={offset:.1},PRECISE=YES").as_bytes(),
                        );
                        out.extend_from_slice(newline);
                        start_injected = true;
                    }
                }
                continue;
            }

            // The requested offset replaces the playlist's own.
            if inject_start && trimmed.starts_with(b"#EXT-X-START:") {
                continue;
            }

            if trimmed.starts_with(b"#EXT-X-STREAM-INF") {
                pending_variant = true;
                drop_variant = selected_variant.is_some_and(|wanted| wanted != variant_index);
                variant_index = variant_index.saturating_add(1);
            }
            if drop_variant {
                continue;
            }

            if trimmed.starts_with(b"#EXTINF:") {
                if let Some(filter) = skip_filter.as_mut() {
                    if filter.check_and_advance(parse_extinf_duration_bytes(trimmed)) {
                        skipping = true;
                        any_skipped = true;
                        need_discontinuity = true;
                        held.clear();
                    } else {
                        emit_line(&mut held, core, line.ending);
                    }
                    continue;
                }
            }

            let mut rewritten = if contains_bytes(core, b"URI=\"") {
                self.rewrite_tag_line(core, source_url)
            } else {
                core.to_vec()
            };
            if let Some(value) = trimmed.strip_prefix(b"#EXT-X-BYTERANGE:") {
                let value = String::from_utf8_lossy(value);
                let (length, offset) = value.split_once('@').unwrap_or((&value, ""));
                if let Ok(length) = length.trim().parse::<u64>() {
                    let start = offset.trim().parse().unwrap_or(range_end);
                    if any_skipped && offset.is_empty() {
                        rewritten = format!("#EXT-X-BYTERANGE:{length}@{start}").into_bytes();
                    }
                    range_end = start.saturating_add(length);
                }
            }

            if let Some(value) = trimmed.strip_prefix(b"#EXT-X-MEDIA-SEQUENCE:") {
                sequence = String::from_utf8_lossy(value).trim().parse().unwrap_or(0);
            }
            let is_key = trimmed.starts_with(b"#EXT-X-KEY:");
            if is_key {
                let text = String::from_utf8_lossy(trimmed);
                let implicit = text.contains("METHOD=AES-128") && !text.contains("IV=");
                implicit_iv_key = implicit.then(|| rewritten.clone());
            }

            if is_key || trimmed.starts_with(b"#EXT-X-MAP:") {
                // Later segments need these even when this one is dropped.
                emit_line(&mut out, &rewritten, line.ending);
                continue;
            }
            if skipping {
                continue;
            }
            if trimmed == b"#EXT-X-DISCONTINUITY" {
                has_discontinuity = true;
            }
            let segment_tag = skip_filter.is_some()
                && [
                    &b"#EXT-X-BYTERANGE"[..],
                    b"#EXT-X-PROGRAM-DATE-TIME",
                    b"#EXT-X-GAP",
                    b"#EXT-X-BITRATE",
                    b"#EXT-X-PART:",
                ]
                .iter()
                .any(|tag| trimmed.starts_with(tag));
            if segment_tag || !held.is_empty() {
                emit_line(&mut held, &rewritten, line.ending);
            } else {
                emit_line(&mut out, &rewritten, line.ending);
            }
        }

        // Preserve trailing segment tags (e.g. LL-HLS parts).
        out.append(&mut held);
        out
    }

    fn rewrite_uri_line(
        &self,
        uri: &str,
        base_url: &str,
        force_playlist: bool,
        is_media: bool,
    ) -> String {
        if has_non_http_scheme(uri) {
            return uri.to_string();
        }
        let abs = resolve_url(base_url, uri);
        if self.opts.no_proxy {
            return abs;
        }
        if force_playlist {
            return self.manifest_url(&abs);
        }
        if self.opts.key_only_proxy && !is_playlist_url(&abs) {
            return abs;
        }
        if is_playlist_url(&abs) {
            return self.manifest_url(&abs);
        }
        // `force_playlist_proxy` is for channel entries whose URL does not say
        // they are playlists; segments and raw media are never playlists.
        if self.opts.force_playlist_proxy && !is_media {
            if is_raw_media_url(&abs) {
                return self.child_url.build_or_plain(
                    "/proxy/stream",
                    &abs,
                    &HashMap::new(),
                    &self.params.pass_headers,
                );
            }
            return self.manifest_url(&abs);
        }
        self.segment_url(&abs)
    }

    fn rewrite_tag_line(&self, line: &[u8], base_url: &str) -> Vec<u8> {
        let tag = extract_tag_name(trimmed_bytes(line));
        let mut out = Vec::with_capacity(line.len() + 64);
        let mut copied = 0usize;
        let mut search = 0usize;
        while let Some(rel) = find_bytes(&line[search..], b"URI=\"") {
            let start = search + rel;
            if start > 0 {
                let prev = line[start - 1];
                if prev.is_ascii_alphanumeric() || prev == b'-' {
                    search = start + 1;
                    continue;
                }
            }
            let value_start = start + 5;
            let Some(end_rel) = line[value_start..].iter().position(|&b| b == b'"') else {
                break;
            };
            let value_end = value_start + end_rel;
            let original = String::from_utf8_lossy(&line[value_start..value_end]).into_owned();
            let rewritten = self.rewrite_uri_attribute(&tag, &original, base_url);
            out.extend_from_slice(&line[copied..value_start]);
            out.extend_from_slice(rewritten.as_bytes());
            copied = value_end;
            search = value_end;
        }
        out.extend_from_slice(&line[copied..]);
        out
    }

    fn rewrite_uri_attribute(&self, tag: &str, original: &str, base_url: &str) -> String {
        if original.is_empty() {
            return original.to_string();
        }
        let is_key_tag = matches!(tag, "KEY" | "SESSION-KEY");
        let override_key = if is_key_tag {
            self.opts.key_url.as_deref()
        } else {
            None
        };
        // `data:`, `skd:` and friends are never fetched or replaced.
        if has_non_http_scheme(original) {
            return original.to_string();
        }
        let resolved = resolve_url(base_url, override_key.unwrap_or(original));
        let segment_tag = matches!(tag, "MAP" | "PART" | "PRELOAD-HINT" | "SESSION-DATA");
        if self.opts.no_proxy || (self.opts.key_only_proxy && segment_tag) {
            return resolved;
        }
        match tag {
            "MEDIA" | "I-FRAME-STREAM-INF" | "IMAGE-STREAM-INF" | "RENDITION-REPORT" => {
                self.manifest_url(&resolved)
            }
            "MAP" | "PART" | "PRELOAD-HINT" | "SESSION-DATA" => self.segment_url(&resolved),
            _ => self.key_url(&resolved),
        }
    }

    /// Index of the variant to keep when `max_res` or `resolution` is set.
    ///
    /// The master playlist is filtered rather than replaced by the variant, so
    /// its separate audio and subtitle renditions stay available.
    fn selected_variant(&self, lines: &[ByteLine<'_>]) -> Option<usize> {
        if !self.opts.max_res && self.opts.resolution.is_none() {
            return None;
        }
        // (height, bandwidth) of each variant, in playlist order.
        let variants: Vec<(u32, u64)> = lines
            .iter()
            .map(|line| trimmed_bytes(line.bytes))
            .filter(|line| line.starts_with(b"#EXT-X-STREAM-INF"))
            .map(|line| {
                let text = String::from_utf8_lossy(line);
                let height = attr_value(&text, "RESOLUTION")
                    .as_deref()
                    .and_then(parse_resolution)
                    .map_or(0, |(_, h)| h);
                let bandwidth = attr_value(&text, "BANDWIDTH")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                (height, bandwidth)
            })
            .collect();

        let best = variants.iter().enumerate();
        if self.opts.max_res {
            return best.max_by_key(|(_, v)| **v).map(|(i, _)| i);
        }
        let target_raw = self.opts.resolution.as_deref()?;
        let target = parse_resolution(target_raw)
            .map(|(_, h)| h)
            .or_else(|| target_raw.trim().trim_end_matches(['p', 'P']).parse().ok())?;
        best.clone()
            .filter(|(_, v)| v.0 > 0 && v.0 <= target)
            .max_by_key(|(_, v)| **v)
            .or_else(|| best.filter(|(_, v)| v.0 > 0).min_by_key(|(_, v)| **v))
            .map(|(i, _)| i)
    }

    /// Extract absolute media segment URLs from an upstream media playlist.
    pub fn media_segment_urls(content: &[u8], source_url: &str) -> Vec<String> {
        Self::playable_segment_urls(content, source_url, &[])
    }

    /// Like [`Self::media_segment_urls`], without the segments `skip` removes.
    pub fn playable_segment_urls(
        content: &[u8],
        source_url: &str,
        skip_ranges: &[SkipRange],
    ) -> Vec<String> {
        let mut filter = SkipSegmentFilter::new(skip_ranges.to_vec());
        let content = strip_bom(content);
        let lines = split_lines_bytes(content);
        let mut urls = Vec::new();
        let mut pending_extinf = false;

        for line in lines {
            let trimmed = trimmed_bytes(line.bytes);
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with(b"#EXTINF:") {
                pending_extinf = !filter.check_and_advance(parse_extinf_duration_bytes(trimmed));
                continue;
            }
            if trimmed.starts_with(b"#") {
                continue;
            }
            if pending_extinf {
                let uri = String::from_utf8_lossy(trimmed);
                let resolved = resolve_url(source_url, uri.trim());
                if !is_playlist_url(&resolved) {
                    urls.push(resolved);
                }
                pending_extinf = false;
            }
        }

        urls
    }

    /// Duration of a live media playlist's window, or `None` for VOD / unknown.
    pub fn live_window(content: &[u8]) -> Option<Duration> {
        let content = strip_bom(content);
        let mut is_vod = false;
        let mut total = 0.0f64;
        let mut has_duration = false;
        for line in split_lines_bytes(content) {
            let trimmed = trimmed_bytes(line.bytes);
            if trimmed.starts_with(b"#EXT-X-ENDLIST")
                || trimmed.starts_with(b"#EXT-X-PLAYLIST-TYPE:VOD")
            {
                is_vod = true;
            } else if trimmed.starts_with(b"#EXTINF:") {
                let d = parse_extinf_duration_bytes(trimmed);
                if d.is_finite() && d > 0.0 {
                    total += d;
                    has_duration = true;
                }
            }
        }
        if is_vod || !has_duration || !total.is_finite() || total <= 0.0 {
            return None;
        }
        let secs = total.min(86_400.0);
        Some(Duration::from_secs_f64(secs.max(1.0)))
    }
}

// ---------------------------------------------------------------------------
// Byte/line helpers
// ---------------------------------------------------------------------------

struct ByteLine<'a> {
    bytes: &'a [u8],
    ending: &'a [u8],
}

fn strip_bom(content: &[u8]) -> &[u8] {
    content.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(content)
}

fn split_lines_bytes(content: &[u8]) -> Vec<ByteLine<'_>> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    while start < content.len() {
        match content[start..].iter().position(|&b| b == b'\n') {
            Some(rel) => {
                let nl = start + rel;
                if nl > start && content[nl - 1] == b'\r' {
                    lines.push(ByteLine {
                        bytes: &content[start..nl - 1],
                        ending: &content[nl - 1..=nl],
                    });
                } else {
                    lines.push(ByteLine {
                        bytes: &content[start..nl],
                        ending: &content[nl..=nl],
                    });
                }
                start = nl + 1;
            }
            None => {
                let bytes = if content[start..].last() == Some(&b'\r') {
                    &content[start..content.len() - 1]
                } else {
                    &content[start..]
                };
                let ending: &[u8] = if bytes.len() < content.len() - start {
                    b"\r"
                } else {
                    b""
                };
                lines.push(ByteLine { bytes, ending });
                break;
            }
        }
    }
    lines
}

fn trimmed_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn emit_line(out: &mut Vec<u8>, core: &[u8], ending: &[u8]) {
    out.extend_from_slice(core);
    out.extend_from_slice(ending);
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    find_bytes(haystack, needle).is_some()
}

fn extract_tag_name(line: &[u8]) -> String {
    let after = line
        .strip_prefix(b"#EXT-X-")
        .or_else(|| line.strip_prefix(b"#EXT-"))
        .unwrap_or(b"");
    let end = after
        .iter()
        .position(|&b| b == b':' || b == b',' || b.is_ascii_whitespace())
        .unwrap_or(after.len());
    String::from_utf8_lossy(&after[..end]).to_ascii_uppercase()
}

fn is_key_or_map_tag(line: &[u8]) -> bool {
    line.starts_with(b"#EXT-X-KEY")
        || line.starts_with(b"#EXT-X-MAP")
        || line.starts_with(b"#EXT-X-SESSION-KEY")
}

fn parse_extinf_duration_bytes(line: &[u8]) -> f64 {
    let rest = line.strip_prefix(b"#EXTINF:").unwrap_or(b"");
    let duration = rest.split(|&b| b == b',').next().unwrap_or(b"");
    String::from_utf8_lossy(duration)
        .split_ascii_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|d| d.is_finite())
        .unwrap_or(0.0)
}

fn is_vod_playlist(content: &[u8]) -> bool {
    split_lines_bytes(content).iter().any(|line| {
        let trimmed = trimmed_bytes(line.bytes);
        trimmed.starts_with(b"#EXT-X-ENDLIST") || trimmed.starts_with(b"#EXT-X-PLAYLIST-TYPE:VOD")
    })
}

fn is_playlist_url(url: &str) -> bool {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".m3u8") || lower.ends_with(".m3u")
}

fn is_raw_media_url(url: &str) -> bool {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let lower = path.to_ascii_lowercase();
    [
        ".ts", ".m2ts", ".m4s", ".mp4", ".m4v", ".m4a", ".aac", ".mp3", ".vtt", ".mkv",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn has_non_http_scheme(uri: &str) -> bool {
    let s = uri.trim();
    let Some(idx) = s.find(':') else {
        return false;
    };
    if idx == 0 {
        return false;
    }
    let scheme = &s[..idx];
    if !scheme
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
    {
        return false;
    }
    let lower = scheme.to_ascii_lowercase();
    lower != "http" && lower != "https"
}

fn attr_value(line: &str, name: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let needle = format!("{name}=");
    let mut search_from = 0usize;
    while let Some(rel) = line[search_from..].find(&needle) {
        let idx = search_from + rel;
        let valid_boundary =
            idx == 0 || matches!(bytes.get(idx - 1), Some(b',' | b':' | b' ' | b'\t'));
        if !valid_boundary {
            search_from = idx + 1;
            continue;
        }
        let value_start = idx + needle.len();
        let value_end = line[value_start..]
            .find(',')
            .map(|i| value_start + i)
            .unwrap_or(line.len());
        let value = line[value_start..value_end].trim().trim_matches('"');
        return Some(value.to_string());
    }
    None
}

fn parse_resolution(value: &str) -> Option<(u32, u32)> {
    let trimmed = value.trim().trim_end_matches(['p', 'P']);
    let (w, h) = trimmed.split_once(['x', 'X'])?;
    Some((w.trim().parse().ok()?, h.trim().parse().ok()?))
}

/// Parse a `skip` parameter like `0-90,1750-1800` into ranges.
pub fn parse_skip_ranges(spec: &str) -> Vec<SkipRange> {
    let mut ranges = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((start, end)) = part.split_once('-') else {
            continue;
        };
        let Ok(start) = start.trim().parse::<f64>() else {
            continue;
        };
        let Ok(end) = end.trim().parse::<f64>() else {
            continue;
        };
        if start.is_finite() && end.is_finite() && end > start && start >= 0.0 {
            ranges.push(SkipRange::new(start, end));
        }
    }
    ranges
}

/// Returns true if any media segment is addressed with `EXT-X-BYTERANGE`.
/// Such playlists must not be registered for whole-segment prefetching.
pub fn has_byte_range(content: &[u8]) -> bool {
    split_lines_bytes(strip_bom(content)).iter().any(|line| {
        trimmed_bytes(line.bytes)
            .to_ascii_lowercase()
            .starts_with(b"#ext-x-byterange:")
    })
}

/// Returns true if the content is an IPTV channel list rather than a segment
/// playlist. Such lists must not be registered for segment prefetching.
pub fn is_iptv_playlist(content: &[u8]) -> bool {
    let content = strip_bom(content);
    let text = String::from_utf8_lossy(content);
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("#EXTM3U") {
            let lower = t.to_ascii_lowercase();
            if lower.contains("x-tvg-url") || lower.contains("url-tvg") {
                return true;
            }
        }
        if let Some(rest) = t.strip_prefix("#EXTINF:") {
            if rest.trim_start().starts_with('-') {
                return true;
            }
            if t.contains("group-title=")
                || t.contains("tvg-id=")
                || t.contains("tvg-name=")
                || t.contains("tvg-logo=")
                || t.contains("tvg-")
            {
                return true;
            }
        }
    }
    false
}

/// Inject `#EXT-X-START:TIME-OFFSET=<offset>,PRECISE=YES` right after `#EXTM3U`.
fn inject_ext_x_start(content: &str, offset: f64) -> String {
    if content
        .lines()
        .any(|line| line.trim().starts_with("#EXT-X-START"))
    {
        return content.to_string();
    }
    if let Some(pos) = content.find("#EXTM3U") {
        let after = pos + "#EXTM3U".len();
        // Find end of the #EXTM3U line
        let nl = content[after..]
            .find('\n')
            .map(|i| after + i + 1)
            .unwrap_or(after);
        let tag = format!("#EXT-X-START:TIME-OFFSET={:.1},PRECISE=YES\n", offset);
        format!("{}{}{}", &content[..nl], tag, &content[nl..])
    } else {
        content.to_string()
    }
}

/// Generate a minimal valid M3U8 that signals a normal stream end.
pub fn graceful_end_playlist(message: &str) -> String {
    format!(
        "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:1\n#EXT-X-PLAYLIST-TYPE:VOD\n# {}\n#EXT-X-ENDLIST\n",
        message
    )
}

/// Generate a minimal valid M3U8 for error scenarios.
pub fn error_playlist(error_message: &str) -> String {
    format!(
        "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:1\n#EXT-X-PLAYLIST-TYPE:VOD\n# Error: {}\n#EXT-X-ENDLIST\n",
        error_message
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::encryption::EncryptionHandler;

    fn extract_token_from_url(url: &str) -> &str {
        let (_, rest) = url
            .split_once("/_token_")
            .unwrap_or_else(|| panic!("expected tokenized URL, got: {url}"));
        let end = rest.find('/').unwrap_or(rest.len());
        &rest[..end]
    }

    fn extract_uri_value(line: &str) -> Option<&str> {
        let start = line.find("URI=\"")? + 5;
        let end = line[start..].find('"')?;
        Some(&line[start..start + end])
    }

    fn default_processor(proxy_base: &str) -> ManifestProcessor {
        ManifestProcessor::new(
            proxy_base,
            ProxyParams::new("secret", HashMap::new()),
            ManifestOptions::default(),
        )
    }

    #[test]
    fn test_proxy_segment_url_ts() {
        let params = ProxyParams::new("pass", HashMap::new());
        let url = proxy_segment_url(
            "http://proxy:8888",
            "https://cdn.example.com/seg001.ts",
            &params,
        );
        assert!(url.starts_with("http://proxy:8888/_token_"));
        assert!(url.ends_with("/proxy/hls/segment.ts"));

        let token = extract_token_from_url(&url);
        let pd = EncryptionHandler::new(b"pass")
            .unwrap()
            .decrypt(token, None)
            .unwrap();
        assert_eq!(pd.destination, "https://cdn.example.com/seg001.ts");
    }

    #[test]
    fn test_proxy_segment_url_includes_playlist_url() {
        let params = ProxyParams::new("pass", HashMap::new())
            .with_playlist_url("https://cdn.example.com/live.m3u8");
        let url = proxy_segment_url(
            "http://proxy:8888",
            "https://cdn.example.com/seg001.ts",
            &params,
        );
        let token = extract_token_from_url(&url);
        let pd = EncryptionHandler::new(b"pass")
            .unwrap()
            .decrypt(token, None)
            .unwrap();

        assert_eq!(pd.destination, "https://cdn.example.com/seg001.ts");
        assert_eq!(
            pd.query_params
                .as_ref()
                .and_then(|v| v.get("playlist_url"))
                .and_then(|v| v.as_str()),
            Some("https://cdn.example.com/live.m3u8")
        );
    }

    #[test]
    fn test_proxy_manifest_url() {
        let params = ProxyParams::new("pass", HashMap::new());
        let url = proxy_manifest_url(
            "http://proxy:8888",
            "https://cdn.example.com/playlist.m3u8",
            &params,
        );
        assert!(url.starts_with("http://proxy:8888/_token_"));
        assert!(url.ends_with("/proxy/hls/manifest"));
    }

    #[test]
    fn test_proxy_urls_preserve_public_path_prefix() {
        let params = ProxyParams::new("pass", HashMap::new());
        let base = "https://proxy.example.test/mediaflow/prefix";

        let manifest = proxy_manifest_url(base, "https://cdn.example.com/master.m3u8", &params);
        let segment = proxy_segment_url(base, "https://cdn.example.com/seg001.ts", &params);
        let key = proxy_key_url(base, "https://cdn.example.com/key.bin", &params);

        assert!(manifest.starts_with("https://proxy.example.test/mediaflow/prefix/_token_"));
        assert!(manifest.ends_with("/proxy/hls/manifest"));
        assert!(segment.starts_with("https://proxy.example.test/mediaflow/prefix/_token_"));
        assert!(segment.ends_with("/proxy/hls/segment.ts"));
        assert!(key.starts_with("https://proxy.example.test/mediaflow/prefix/_token_"));
        assert!(key.ends_with("/proxy/hls/segment"));
    }

    #[test]
    fn test_process_media_playlist() {
        let processor = default_processor("http://proxy:8888");
        let m3u8 = b"#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:10\n\
            #EXTINF:10.0,\nseg001.ts\n#EXTINF:10.0,\nseg002.ts\n#EXT-X-ENDLIST\n";

        let result = processor.process(m3u8, "https://cdn.example.com/playlist.m3u8");
        let segment_url = result
            .lines()
            .find(|line| !line.is_empty() && !line.starts_with('#'))
            .expect("expected segment URL");

        assert!(segment_url.starts_with("http://proxy:8888/_token_"));
        assert!(segment_url.ends_with("/proxy/hls/segment.ts"));

        let token = extract_token_from_url(segment_url);
        let pd = EncryptionHandler::new(b"secret")
            .unwrap()
            .decrypt(token, None)
            .unwrap();
        assert_eq!(pd.destination, "https://cdn.example.com/seg001.ts");
        // Should NOT contain original relative URLs
        assert!(!result.contains("\nseg001.ts\n"));
    }

    #[test]
    fn test_process_master_playlist() {
        let processor = default_processor("http://proxy:8888");
        let m3u8 = b"#EXTM3U\n#EXT-X-VERSION:3\n\
            #EXT-X-STREAM-INF:BANDWIDTH=1400000\nhigh/playlist.m3u8\n\
            #EXT-X-STREAM-INF:BANDWIDTH=400000\nlow/playlist.m3u8\n";

        let result = processor.process(m3u8, "https://cdn.example.com/master.m3u8");
        let variant_url = result
            .lines()
            .find(|line| !line.is_empty() && !line.starts_with('#'))
            .expect("expected variant URL");

        assert!(variant_url.starts_with("http://proxy:8888/_token_"));
        assert!(variant_url.ends_with("/proxy/hls/manifest"));
    }

    #[test]
    fn test_process_master_playlist_resolves_relative_variants_against_effective_url() {
        let processor = default_processor("http://proxy:8888");
        let m3u8 = b"#EXTM3U\n#EXT-X-VERSION:3\n\
            #EXT-X-STREAM-INF:BANDWIDTH=1400000\nhigh/playlist.m3u8\n";

        let result = processor.process(m3u8, "https://edge.example.com/live/master.m3u8");
        let variant_url = result
            .lines()
            .find(|line| !line.is_empty() && !line.starts_with('#'))
            .expect("expected variant URL");
        let token = extract_token_from_url(variant_url);
        let pd = EncryptionHandler::new(b"secret")
            .unwrap()
            .decrypt(token, None)
            .unwrap();

        assert_eq!(
            pd.destination,
            "https://edge.example.com/live/high/playlist.m3u8"
        );
    }

    #[test]
    fn test_media_segment_urls_extracts_only_media_segments() {
        let media = b"#EXTM3U\n#EXT-X-TARGETDURATION:10\n\
            #EXTINF:10.0,\nseg001.ts\n#EXTINF:10.0,\nhttps://cdn.example.com/seg002.ts\n\
            #EXT-X-ENDLIST\n";
        let urls =
            ManifestProcessor::media_segment_urls(media, "https://cdn.example.com/path/live.m3u8");

        assert_eq!(
            urls,
            vec![
                "https://cdn.example.com/path/seg001.ts".to_string(),
                "https://cdn.example.com/seg002.ts".to_string(),
            ]
        );

        let master = b"#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nvariant.m3u8\n";
        assert!(ManifestProcessor::media_segment_urls(
            master,
            "https://cdn.example.com/master.m3u8"
        )
        .is_empty());
    }

    #[test]
    fn test_media_segment_urls_use_effective_manifest_url_as_base() {
        let media = b"#EXTM3U\n#EXT-X-TARGETDURATION:10\n\
            #EXTINF:10.0,\nsegments/seg001.ts\n#EXT-X-ENDLIST\n";
        let urls = ManifestProcessor::media_segment_urls(
            media,
            "https://edge.example.com/live/redirected/manifest.m3u8",
        );

        assert_eq!(
            urls,
            vec!["https://edge.example.com/live/redirected/segments/seg001.ts".to_string()]
        );
    }

    #[test]
    fn test_no_proxy_mode() {
        let processor = ManifestProcessor::new(
            "http://proxy:8888",
            ProxyParams::new("pass", HashMap::new()),
            ManifestOptions {
                no_proxy: true,
                ..Default::default()
            },
        );
        let m3u8 = b"#EXTM3U\n#EXT-X-TARGETDURATION:10\n\
            #EXTINF:10.0,\nseg001.ts\n#EXT-X-ENDLIST\n";

        let result = processor.process(m3u8, "https://cdn.example.com/playlist.m3u8");

        // Should contain the absolute URL but NOT the proxy path
        assert!(result.contains("cdn.example.com"));
        assert!(!result.contains("/proxy/hls/segment"));
    }

    #[test]
    fn test_inject_ext_x_start() {
        let content = "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:10\n";
        let result = inject_ext_x_start(content, -30.0);
        assert!(result.contains("#EXT-X-START:TIME-OFFSET=-30.0,PRECISE=YES"));
        // Must appear after #EXTM3U line
        let extm3u_pos = result.find("#EXTM3U").unwrap();
        let start_pos = result.find("#EXT-X-START").unwrap();
        assert!(start_pos > extm3u_pos);
    }

    /// When a video sub-playlist embeds #EXT-X-MEDIA audio references inline,
    /// m3u8-rs stores them in MediaSegment.unknown_tags and writes them back
    /// verbatim — we must rewrite the URI through the manifest proxy.
    #[test]
    fn test_process_media_with_embedded_ext_x_media() {
        let processor = default_processor("http://proxy:8888");
        let m3u8 = concat!(
            "#EXTM3U\n",
            "#EXT-X-VERSION:3\n",
            "#EXT-X-TARGETDURATION:6\n",
            "#EXT-X-MEDIA-SEQUENCE:0\n",
            // EXT-X-MEDIA embedded inside a video sub-playlist
            "#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"audio-0\",NAME=\"lang\",DEFAULT=YES,",
            "URI=\"https://upstream.example.com/playlist?type=audio&rendition=lang&token=TOK\"\n",
            "#EXT-X-KEY:METHOD=AES-128,URI=\"https://upstream.example.com/enc.key\",IV=0x0000\n",
            "#EXTINF:6.0,\n",
            "https://cdn.example.com/seg001.ts\n",
            "#EXT-X-ENDLIST\n",
        );
        let result = processor.process(
            m3u8.as_bytes(),
            "https://upstream.example.com/playlist?type=video&rendition=hd",
        );
        let tokenized_uri = result
            .lines()
            .find(|line| line.starts_with("#EXT-X-MEDIA:"))
            .and_then(extract_uri_value)
            .expect("expected tokenized media URI");

        assert!(tokenized_uri.contains("/_token_"));
        assert!(tokenized_uri.ends_with("/proxy/hls/manifest"));
        // Must NOT contain the bare audio URL
        assert!(
            !result.contains("URI=\"https://upstream.example.com/playlist?type=audio"),
            "Audio URI is still bare. Got:\n{}",
            result
        );
    }

    /// m3u8-rs rejects FORCED=NO on TYPE=AUDIO (only valid on SUBTITLES) and
    /// puts the whole tag into MasterPlaylist.unknown_tags, where write_to emits
    /// it verbatim with an unproxied URI.  We must catch and rewrite it.
    #[test]
    fn test_process_master_audio_forced_no_proxied() {
        let processor = default_processor("http://proxy:8888");
        let m3u8 = concat!(
            "#EXTM3U\n",
            "#EXT-X-VERSION:3\n",
            // FORCED=NO on AUDIO — m3u8-rs rejects this → goes into unknown_tags
            "#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"audio\",NAME=\"lang1\",",
            "DEFAULT=YES,AUTOSELECT=YES,FORCED=NO,LANGUAGE=\"ita\",",
            "URI=\"https://upstream.example.com/playlist?type=audio&rendition=ita&token=TOK\"\n",
            "#EXT-X-STREAM-INF:BANDWIDTH=3000000,AUDIO=\"audio\"\n",
            "https://upstream.example.com/playlist?type=video&rendition=hd&token=VID\n",
        );
        let result = processor.process(m3u8.as_bytes(), "https://upstream.example.com/master.m3u8");
        let tokenized_uri = result
            .lines()
            .find_map(extract_uri_value)
            .expect("expected tokenized URI");

        assert!(tokenized_uri.contains("/_token_"));
        assert!(tokenized_uri.ends_with("/proxy/hls/manifest"));
        assert!(
            !result.contains("URI=\"https://upstream.example.com/playlist?type=audio"),
            "Audio URI is still bare. Got:\n{}",
            result
        );
    }

    /// IPTV-style m3u8 playlists use non-standard EXTINF attributes that m3u8-rs
    /// strips on write_to.  The proxy must preserve group-title, tvg-id, etc.
    /// so that IPTV players can group channels correctly (issue #21).
    #[test]
    fn test_iptv_playlist_preserves_extinf_attributes() {
        let processor = ManifestProcessor::new(
            "http://proxy:8888",
            ProxyParams::new("secret", HashMap::new()),
            ManifestOptions {
                force_playlist_proxy: true,
                ..Default::default()
            },
        );
        let m3u8 = concat!(
            "#EXTM3U x-tvg-url=\"http://epg.example.com/epg.xml\"\n",
            "#EXTINF:-1 tvg-id=\"ch1\" tvg-name=\"Channel 1\" tvg-logo=\"http://logo.example.com/ch1.png\" group-title=\"Sports\",Channel 1\n",
            "http://stream.example.com/ch1\n",
            "#EXTINF:-1 tvg-id=\"ch2\" tvg-name=\"Channel 2\" tvg-logo=\"http://logo.example.com/ch2.png\" group-title=\"News\",Channel 2\n",
            "http://stream.example.com/ch2\n",
        );

        let result =
            processor.process(m3u8.as_bytes(), "http://upstream.example.com/playlist.m3u8");

        assert!(
            result.contains("group-title=\"Sports\""),
            "group-title stripped:\n{result}"
        );
        assert!(
            result.contains("group-title=\"News\""),
            "group-title stripped:\n{result}"
        );
        assert!(
            result.contains("tvg-id=\"ch1\""),
            "tvg-id stripped:\n{result}"
        );
        assert!(
            result.contains("tvg-name=\"Channel 1\""),
            "tvg-name stripped:\n{result}"
        );
        assert!(result.contains("tvg-logo="), "tvg-logo stripped:\n{result}");
        // Channel URLs must be proxied through manifest endpoint
        assert!(
            result.contains("/proxy/hls/manifest"),
            "URLs not proxied:\n{result}"
        );
        // Must not contain bare stream URLs
        assert!(
            !result.contains("http://stream.example.com/ch1\n"),
            "bare stream URL present:\n{result}"
        );
    }

    #[test]
    fn test_process_master_ext_x_media_proxied() {
        let processor = default_processor("http://proxy:8888");
        // Master playlist with EXT-X-MEDIA whose URI contains & in the query string
        let m3u8 = concat!(
            "#EXTM3U\n",
            "#EXT-X-VERSION:3\n",
            "#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"audio-0\",NAME=\"lang1\",DEFAULT=YES,AUTOSELECT=YES,",
            "URI=\"https://upstream.example.com/playlist?type=audio&rendition=lang1&token=TOK\"\n",
            "#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"audio-0\",NAME=\"lang2\",DEFAULT=NO,AUTOSELECT=YES,",
            "URI=\"https://upstream.example.com/playlist?type=audio&rendition=lang2&token=TOK\"\n",
            "#EXT-X-STREAM-INF:BANDWIDTH=3000000,AUDIO=\"audio-0\"\n",
            "https://upstream.example.com/playlist?type=video&rendition=hd&token=VID\n",
        );
        let result = processor.process(m3u8.as_bytes(), "https://upstream.example.com/master.m3u8");
        let tokenized_uri = result
            .lines()
            .find_map(extract_uri_value)
            .expect("expected tokenized URI");

        assert!(tokenized_uri.contains("/_token_"));
        assert!(tokenized_uri.ends_with("/proxy/hls/manifest"));
        // The audio URI must NOT appear bare
        assert!(
            !result.contains("URI=\"https://upstream.example.com/playlist?type=audio"),
            "Audio sub-playlist URI is still bare (unproxied). Got:\n{}",
            result
        );
    }

    #[test]
    fn test_process_media_playlist_resolves_relative_key_map_and_segment_against_effective_url() {
        let processor = default_processor("http://proxy:8888");
        let m3u8 = concat!(
            "#EXTM3U\n",
            "#EXT-X-VERSION:7\n",
            "#EXT-X-TARGETDURATION:6\n",
            "#EXT-X-KEY:METHOD=AES-128,URI=\"keys/key.bin\"\n",
            "#EXT-X-MAP:URI=\"init/init.mp4\"\n",
            "#EXTINF:6.0,\n",
            "segments/seg001.ts\n",
            "#EXT-X-ENDLIST\n",
        );

        let result = processor.process(
            m3u8.as_bytes(),
            "https://edge.example.com/live/redirected/playlist.m3u8",
        );
        let mut token_destinations = Vec::new();
        let decrypt = EncryptionHandler::new(b"secret").unwrap();
        for line in result.lines() {
            if let Some(url) = extract_uri_value(line) {
                let token = extract_token_from_url(url);
                let pd = decrypt.decrypt(token, None).unwrap();
                token_destinations.push(pd.destination);
            } else if !line.is_empty() && !line.starts_with('#') {
                let token = extract_token_from_url(line);
                let pd = decrypt.decrypt(token, None).unwrap();
                token_destinations.push(pd.destination);
            }
        }

        assert!(token_destinations
            .contains(&"https://edge.example.com/live/redirected/keys/key.bin".to_string()));
        assert!(token_destinations
            .contains(&"https://edge.example.com/live/redirected/init/init.mp4".to_string()));
        assert!(token_destinations
            .contains(&"https://edge.example.com/live/redirected/segments/seg001.ts".to_string()));
    }

    fn collect_playlist_links(result: &str) -> Vec<String> {
        let mut links = Vec::new();
        for line in result.lines() {
            if line.starts_with('#') {
                if let Some(url) = extract_uri_value(line) {
                    links.push(url.to_string());
                }
            } else if !line.trim().is_empty() {
                links.push(line.trim().to_string());
            }
        }
        links
    }

    fn assert_token_children_inherit_restrictions(
        result: &str,
        password: &str,
        exp: Option<u64>,
        ip: Option<&str>,
    ) {
        let decrypt = EncryptionHandler::new(password.as_bytes()).unwrap();
        let links = collect_playlist_links(result);
        assert!(!links.is_empty(), "expected rewritten links in:\n{result}");
        assert!(!result.contains(password), "password leaked:\n{result}");
        assert!(
            !result.contains("api_password="),
            "password param leaked:\n{result}"
        );
        for link in links {
            assert!(
                link.starts_with("https://proxy.example/prefix/_token_")
                    || link.starts_with("http://proxy:8888/_token_"),
                "link is not a token URL: {link}"
            );
            let token = extract_token_from_url(&link);
            let pd = decrypt.decrypt(token, ip).unwrap();
            assert_eq!(pd.exp, exp, "exp missing on {link}");
            assert_eq!(pd.ip.as_deref(), ip, "ip missing on {link}");
            assert_eq!(
                pd.request_headers,
                Some(serde_json::json!({"Referer": "https://site.example/"})),
                "headers missing on {link}"
            );
        }
    }

    #[test]
    fn test_token_children_inherit_exp_ip_and_headers_for_every_type() {
        let mut headers = HashMap::new();
        headers.insert("Referer".to_string(), "https://site.example/".to_string());
        let mut params = ProxyParams::new("secret", headers)
            .with_playlist_url("https://cdn.example.com/live.m3u8");
        params.exp = Some(4_102_444_800);
        params.ip = Some("203.0.113.7".to_string());
        let base = "https://proxy.example/prefix";

        let master = concat!(
            "#EXTM3U\n",
            "#EXT-X-VERSION:6\n",
            "#EXT-X-SESSION-KEY:METHOD=AES-128,URI=\"keys/session.key\"\n",
            "#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"audio\",NAME=\"English\",",
            "URI=\"audio/playlist.m3u8\"\n",
            "#EXT-X-STREAM-INF:BANDWIDTH=1000000,AUDIO=\"audio\"\n",
            "video/playlist.m3u8\n",
        );
        let master_processor =
            ManifestProcessor::new(base, params.clone(), ManifestOptions::default());
        let master_out =
            master_processor.process(master.as_bytes(), "https://cdn.example.com/master.m3u8");
        let master_again =
            master_processor.process(master.as_bytes(), "https://cdn.example.com/master.m3u8");
        assert_eq!(master_out, master_again, "master child URLs must be stable");
        assert_token_children_inherit_restrictions(
            &master_out,
            "secret",
            Some(4_102_444_800),
            Some("203.0.113.7"),
        );
        let destinations: Vec<String> = collect_playlist_links(&master_out)
            .into_iter()
            .map(|url| {
                let token = extract_token_from_url(&url);
                EncryptionHandler::new(b"secret")
                    .unwrap()
                    .decrypt(token, Some("203.0.113.7"))
                    .unwrap()
                    .destination
            })
            .collect();
        assert!(destinations.contains(&"https://cdn.example.com/keys/session.key".to_string()));
        assert!(destinations.contains(&"https://cdn.example.com/audio/playlist.m3u8".to_string()));
        assert!(destinations.contains(&"https://cdn.example.com/video/playlist.m3u8".to_string()));

        let media = concat!(
            "#EXTM3U\n",
            "#EXT-X-VERSION:7\n",
            "#EXT-X-TARGETDURATION:4\n",
            "#EXT-X-KEY:METHOD=AES-128,URI=\"keys/key.bin\"\n",
            "#EXT-X-MAP:URI=\"init/init.mp4\"\n",
            "#EXTINF:4.0,\n",
            "segments/seg1.m4s\n",
            "#EXT-X-ENDLIST\n",
        );
        let media_processor =
            ManifestProcessor::new(base, params.clone(), ManifestOptions::default());
        let media_out =
            media_processor.process(media.as_bytes(), "https://cdn.example.com/live/index.m3u8");
        let media_again =
            media_processor.process(media.as_bytes(), "https://cdn.example.com/live/index.m3u8");
        assert_eq!(media_out, media_again, "media child URLs must be stable");
        assert_token_children_inherit_restrictions(
            &media_out,
            "secret",
            Some(4_102_444_800),
            Some("203.0.113.7"),
        );
        assert_eq!(collect_playlist_links(&media_out).len(), 3);

        let low_latency = concat!(
            "#EXTM3U\n",
            "#EXT-X-VERSION:7\n",
            "#EXT-X-TARGETDURATION:4\n",
            "#EXT-X-MAP:URI=\"init/init.mp4\"\n",
            "#EXT-X-PART:DURATION=0.5,URI=\"parts/part1.m4s\"\n",
            "#EXT-X-PRELOAD-HINT:TYPE=PART,URI=\"parts/hint.m4s\"\n",
            "#EXTINF:4.0,\n",
            "segments/seg1.m4s\n",
            "#EXT-X-ENDLIST\n",
        );
        let ll_out = media_processor.process(
            low_latency.as_bytes(),
            "https://cdn.example.com/live/index.m3u8",
        );
        assert_token_children_inherit_restrictions(
            &ll_out,
            "secret",
            Some(4_102_444_800),
            Some("203.0.113.7"),
        );
        assert_eq!(collect_playlist_links(&ll_out).len(), 4);
        assert!(ll_out.contains("#EXT-X-PART:"));
        assert!(ll_out.contains("#EXT-X-PRELOAD-HINT:"));
    }

    #[test]
    fn test_plain_hls_children_keep_query_format() {
        let mut headers = HashMap::new();
        headers.insert("Referer".to_string(), "https://site.example/".to_string());
        let params =
            ProxyParams::new("", headers).with_playlist_url("https://cdn.example.com/live.m3u8");
        let media = concat!(
            "#EXTM3U\n",
            "#EXT-X-VERSION:7\n",
            "#EXT-X-TARGETDURATION:4\n",
            "#EXT-X-MAP:URI=\"init.mp4\"\n",
            "#EXTINF:4.0,\n",
            "seg1.ts\n",
            "#EXT-X-ENDLIST\n",
        );
        let processor =
            ManifestProcessor::new("http://proxy:8888", params, ManifestOptions::default());
        let out = processor.process(media.as_bytes(), "https://cdn.example.com/live/index.m3u8");
        assert!(!out.contains("/_token_"), "unexpected token URL:\n{out}");
        assert!(
            !out.contains("api_password"),
            "unexpected password param:\n{out}"
        );
        assert!(out.contains(
            "http://proxy:8888/proxy/hls/segment.mp4?d=https%3A%2F%2Fcdn.example.com%2Flive%2Finit.mp4&playlist_url=https%3A%2F%2Fcdn.example.com%2Flive.m3u8&h_Referer=https%3A%2F%2Fsite.example%2F"
        ), "map URL changed format:\n{out}");
        assert!(out.contains(
            "http://proxy:8888/proxy/hls/segment.ts?d=https%3A%2F%2Fcdn.example.com%2Flive%2Fseg1.ts&playlist_url=https%3A%2F%2Fcdn.example.com%2Flive.m3u8&h_Referer=https%3A%2F%2Fsite.example%2F"
        ), "segment URL changed format:\n{out}");
    }

    #[test]
    fn test_byte_range_playlist_detected() {
        let media = b"#EXTM3U\n#EXT-X-TARGETDURATION:10\n#EXT-X-BYTERANGE:100@0\n#EXTINF:10.0,\nall.ts\n#EXT-X-ENDLIST\n";
        assert!(has_byte_range(media));
        let plain = b"#EXTM3U\n#EXT-X-TARGETDURATION:10\n#EXTINF:10.0,\nseg.ts\n#EXT-X-ENDLIST\n";
        assert!(!has_byte_range(plain));
    }
}
