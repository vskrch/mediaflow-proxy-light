//! DASH segment URL template expansion and URL resolution utilities.
//!
//! Ports `create_segment_data()` and `resolve_url()` from `mpd_utils.py`.

use std::borrow::Cow;

use url::Url;

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// Longest URL built from manifest text. A manifest can repeat a long `@id` or
/// BaseURL thousands of times, so this is enforced while building.
pub const MAX_URL_BYTES: usize = 8 * 1024;
/// Longest text (ids, codecs, language ...) copied into one representation.
pub const MAX_ATTRIBUTE_BYTES: usize = 2 * 1024;
/// URL and attribute text one request may generate, URLs counted as written
/// into the playlist.
pub const MAX_TOTAL_URL_BYTES: usize = 32 * 1024 * 1024;

/// What one request has generated; once over a limit it stays over.
#[derive(Debug, Clone, Copy, Default)]
pub struct UrlBudget {
    used: usize,
    exceeded: bool,
}

impl UrlBudget {
    /// Count `bytes` of URL text; `false` once a limit has been passed.
    pub fn charge(&mut self, bytes: usize) -> bool {
        self.used = self.used.saturating_add(bytes);
        self.exceeded |= self.used > MAX_TOTAL_URL_BYTES;
        !self.exceeded
    }

    /// Record a URL that was too long to build.
    pub fn fail(&mut self) {
        self.exceeded = true;
    }

    pub fn exceeded(&self) -> bool {
        self.exceeded
    }

    pub fn check(&self) -> Result<(), String> {
        if self.exceeded {
            return Err(format!(
                "Manifest text is too long: over {MAX_URL_BYTES} bytes for a URL, \
                 {MAX_ATTRIBUTE_BYTES} for one representation's attributes or \
                 {MAX_TOTAL_URL_BYTES} in total"
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// URL resolution
// ---------------------------------------------------------------------------

/// Resolve a (potentially relative) URL against a base URL.
/// - Absolute URLs (start with http:// / https://) are returned unchanged.
/// - Absolute path URLs (start with /) are resolved against the origin.
/// - Relative paths are resolved against the directory portion of `base_url`.
pub fn resolve_url(base_url: &str, relative: &str) -> String {
    if relative.is_empty() {
        return base_url.to_string();
    }
    if relative.starts_with("http://") || relative.starts_with("https://") {
        return relative.to_string();
    }
    if let Ok(base) = Url::parse(base_url) {
        if let Ok(resolved) = base.join(relative) {
            return resolved.to_string();
        }
    }
    // Fallback: simple concatenation for relative paths
    if base_url.ends_with('/') {
        format!("{base_url}{relative}")
    } else if let Some(dir) = base_url.rfind('/') {
        format!("{}/{relative}", &base_url[..dir])
    } else {
        relative.to_string()
    }
}

/// [`resolve_url`], or `None` if the result would pass [`MAX_URL_BYTES`].
pub fn resolve_url_capped(base_url: &str, relative: &str) -> Option<String> {
    if relative.len() > MAX_URL_BYTES {
        return None;
    }
    Some(resolve_url(base_url, relative)).filter(|url| url.len() <= MAX_URL_BYTES)
}

// ---------------------------------------------------------------------------
// Template variable expansion
// ---------------------------------------------------------------------------

/// Expand a DASH SegmentTemplate URL pattern.
///
/// Supports `$RepresentationID$`, `$Number$`, `$Bandwidth$`, `$Time$`, each
/// optionally with a `%0Nd` width specifier (widths are capped at 20), and
/// `$$` for a literal `$`. `None` if the result would pass [`MAX_URL_BYTES`].
pub fn expand_template(
    template: &str,
    representation_id: &str,
    bandwidth: u64,
    number: u64,
    time: Option<u64>,
) -> Option<String> {
    let mut out = String::with_capacity(template.len().min(MAX_URL_BYTES));
    let push = |out: &mut String, text: &str| {
        (out.len() + text.len() <= MAX_URL_BYTES).then(|| out.push_str(text))
    };
    let bytes = template.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'$' {
                push(&mut out, "$")?;
                i += 2;
                continue;
            }
            if let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == b'$') {
                let end = i + 1 + rel_end;
                let token = &template[i + 1..end];
                if let Some(value) =
                    expand_template_token(token, representation_id, bandwidth, number, time)
                {
                    push(&mut out, &value)?;
                    i = end + 1;
                    continue;
                }
                push(&mut out, &template[i..=end])?;
                i = end + 1;
                continue;
            }
        }
        if let Some(ch) = template[i..].chars().next() {
            push(&mut out, ch.encode_utf8(&mut [0; 4]))?;
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    Some(out)
}

fn expand_template_token<'a>(
    token: &str,
    representation_id: &'a str,
    bandwidth: u64,
    number: u64,
    time: Option<u64>,
) -> Option<Cow<'a, str>> {
    let (ident, fmt) = match token.split_once('%') {
        Some((ident, fmt)) => (ident, Some(fmt)),
        None => (token, None),
    };
    let width = match fmt {
        None => None,
        Some(spec) => {
            let digits = spec.strip_suffix('d')?;
            let digits = digits.strip_prefix('0').unwrap_or(digits);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(digits.parse::<usize>().ok()?.min(20))
        }
    };
    match ident {
        "RepresentationID" => {
            if fmt.is_some() {
                return None;
            }
            Some(representation_id.into())
        }
        "Number" => Some(format_padded(number, width).into()),
        "Bandwidth" => Some(format_padded(bandwidth, width).into()),
        "Time" => Some(format_padded(time?, width).into()),
        _ => None,
    }
}

fn format_padded(n: u64, width: Option<usize>) -> String {
    let raw = n.to_string();
    match width {
        Some(width) if width > 0 && raw.len() < width => {
            let mut out = String::with_capacity(width);
            for _ in 0..(width - raw.len()) {
                out.push('0');
            }
            out.push_str(&raw);
            out
        }
        _ => raw,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_expand_template_number() {
        let tmpl = "seg$Number$.m4s";
        assert_eq!(
            expand_template(tmpl, "v1", 1000000, 5, None).unwrap(),
            "seg5.m4s"
        );
    }

    #[test]
    fn test_expand_template_padded() {
        let tmpl = "seg$Number%05d$.m4s";
        assert_eq!(
            expand_template(tmpl, "v1", 1000000, 5, None).unwrap(),
            "seg00005.m4s"
        );
    }

    #[test]
    fn test_expand_template_time() {
        let tmpl = "chunk_ctvideo_cfm4s_ridv0_ts$Time$.m4s";
        assert_eq!(
            expand_template(tmpl, "v0", 1000000, 1, Some(180000)).unwrap(),
            "chunk_ctvideo_cfm4s_ridv0_ts180000.m4s"
        );
    }

    #[test]
    fn test_expand_template_init() {
        let tmpl = "init_$RepresentationID$.mp4";
        assert_eq!(
            expand_template(tmpl, "video_1", 2000000, 1, None).unwrap(),
            "init_video_1.mp4"
        );
    }

    #[test]
    fn test_resolve_url_absolute() {
        assert_eq!(
            resolve_url(
                "https://example.com/manifest.mpd",
                "https://cdn.com/seg1.mp4"
            ),
            "https://cdn.com/seg1.mp4"
        );
    }

    #[test]
    fn test_resolve_url_relative() {
        assert_eq!(
            resolve_url("https://example.com/path/manifest.mpd", "segs/seg1.mp4"),
            "https://example.com/path/segs/seg1.mp4"
        );
    }

    #[test]
    fn test_resolve_url_absolute_path() {
        assert_eq!(
            resolve_url("https://example.com/path/manifest.mpd", "/segs/seg1.mp4"),
            "https://example.com/segs/seg1.mp4"
        );
    }
}
