/// URL joining and manipulation utilities.
use actix_web::HttpRequest;
use url::Url;

/// Join a potentially relative `path` against an absolute `base_url`.
///
/// If `path` is already absolute (starts with a scheme), return it as-is.
/// Falls back to string concatenation if parsing fails.
pub fn resolve_url(base_url: &str, path: &str) -> String {
    // Already absolute
    if path.starts_with("http://") || path.starts_with("https://") {
        return path.to_string();
    }

    // Use url::Url for proper RFC 3986 resolution
    match Url::parse(base_url) {
        Ok(base) => match base.join(path) {
            Ok(resolved) => resolved.to_string(),
            Err(_) => {
                // Fallback: naive join
                let base_str = base_url.trim_end_matches('/');
                let path_str = path.trim_start_matches('/');
                format!("{}/{}", base_str, path_str)
            }
        },
        Err(_) => path.to_string(),
    }
}

/// Detect the segment file extension from a URL path (e.g. "ts", "m4s", "mp4").
/// Defaults to "ts" for unknown/missing extensions.
pub fn segment_extension(url: &str) -> &'static str {
    let lower = url.to_lowercase();
    // Strip query string for extension detection
    let path = lower.split('?').next().unwrap_or(&lower);
    if path.ends_with(".m4s") {
        "m4s"
    } else if path.ends_with(".mp4") {
        "mp4"
    } else if path.ends_with(".m4a") {
        "m4a"
    } else if path.ends_with(".m4v") {
        "m4v"
    } else if path.ends_with(".aac") {
        "aac"
    } else {
        "ts"
    }
}

/// Extract the scheme and authority (host[:port]) from a URL string.
/// Returns e.g. `("https", "example.com:8080")`.
pub fn scheme_and_authority(url: &str) -> Option<(String, String)> {
    let parsed = Url::parse(url).ok()?;
    let scheme = parsed.scheme().to_string();
    let host = parsed.host_str()?.to_string();
    let authority = match parsed.port() {
        Some(port) => format!("{}:{}", host, port),
        None => host,
    };
    Some((scheme, authority))
}

/// Normalize a public path prefix from config/env.
///
/// Empty, `/`, and whitespace-only values mean no prefix. Non-empty values are
/// returned with one leading slash and no trailing slash.
pub fn normalize_public_path(path: &str) -> String {
    let trimmed = path.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("/{trimmed}")
    }
}

/// Build the public-facing base URL used by manifest and API rewriters.
///
/// This keeps reverse-proxy path prefixes explicit via `APP__SERVER__PATH`,
/// while still respecting forwarded host/proto headers when present.
pub fn public_proxy_base_url(req: &HttpRequest, public_path: &str) -> String {
    let conn = req.connection_info();
    let fallback_scheme = req
        .uri()
        .scheme_str()
        .and_then(sanitize_forwarded_scheme)
        .unwrap_or_else(|| "http".to_string());
    let fallback_host = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_forwarded_host)
        .or_else(|| sanitize_forwarded_host(conn.host()))
        .unwrap_or("localhost");
    let scheme = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(first_forwarded_value)
        .and_then(sanitize_forwarded_scheme)
        .unwrap_or(fallback_scheme);
    let host = req
        .headers()
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .and_then(first_forwarded_value)
        .and_then(sanitize_forwarded_host)
        .unwrap_or(fallback_host);
    format!("{scheme}://{host}{}", normalize_public_path(public_path))
}

fn first_forwarded_value(value: &str) -> Option<&str> {
    value.split(',').map(str::trim).find(|v| !v.is_empty())
}

fn sanitize_forwarded_scheme(value: &str) -> Option<String> {
    let normalized = value.to_ascii_lowercase();

    match normalized.as_str() {
        "http" | "https" => Some(normalized),
        _ => None,
    }
}

fn sanitize_forwarded_host(value: &str) -> Option<&str> {
    if value.is_empty()
        || value
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || value.contains(['/', '\\', '@', '?', '#'])
    {
        return None;
    }

    if let Some(rest) = value.strip_prefix('[') {
        let (inside, port) = rest.split_once(']')?;
        if inside.is_empty()
            || !inside
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        if !valid_optional_port(port) {
            return None;
        }
        return Some(value);
    }

    let (host, port) = match value.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            (host, Some(port))
        }
        Some(_) => return None,
        None => (value, None),
    };

    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    if let Some(port) = port {
        if port.parse::<u16>().is_err() {
            return None;
        }
    }
    Some(value)
}

fn valid_optional_port(port: &str) -> bool {
    if port.is_empty() {
        return true;
    }
    let Some(port) = port.strip_prefix(':') else {
        return false;
    };
    !port.is_empty() && port.parse::<u16>().is_ok()
}

/// Redact credentials/tokens from a request path for access-log output.
///
/// Query strings are never part of the input. Encrypted `/_token_…` paths,
/// Xtream credential segments and panel short-stream paths are reduced to a
/// shape that still identifies the endpoint without leaking secrets.
pub fn sanitize_access_path(path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        // A destination written straight into the path: drop it and the rest.
        if segment.eq_ignore_ascii_case("http:") || segment.eq_ignore_ascii_case("https:") {
            segments.push("<redacted>");
            break;
        }
        segments.push(if segment.starts_with("_token_") {
            "_token_<redacted>"
        } else if is_destination_segment(segment) {
            "<redacted>"
        } else {
            segment
        });
    }

    let mut out: Vec<&str> = Vec::new();
    let mut rest = segments.as_slice();
    if let Some((first, tail)) = rest.split_first() {
        if *first == "_token_<redacted>" {
            out.push(first);
            rest = tail;
        }
    }

    const INTERNAL_PREFIXES: &[&str] = &[
        "proxy",
        "extractor",
        "playlist",
        "speedtest",
        "health",
        "metrics",
        "warp",
        "base64",
    ];

    // How many leading segments are kept, and how many after them are secret.
    let (keep, hide) = match rest.first().copied() {
        Some("live" | "movie" | "series" | "timeshift") if rest.len() >= 3 => (1, 2),
        // `/hls/{user}/{password}/{stream}` and `/hls/{user}/_panel/{path}`:
        // only the file name is safe.
        Some("hls") if rest.len() >= 4 => (1, rest.len() - 2),
        Some("hls") if rest.len() >= 2 => (1, 1),
        Some("hlsr") if rest.len() >= 4 => (1, 3),
        Some(first) if rest.len() == 3 && !INTERNAL_PREFIXES.contains(&first) => (0, 2),
        _ => (rest.len(), 0),
    };
    out.extend(rest.iter().take(keep));
    out.extend(std::iter::repeat_n("<redacted>", hide));
    out.extend(rest.iter().skip(keep + hide));
    format!("/{}", out.join("/"))
}

/// Whether one path segment carries a destination URL (percent-encoded or
/// base64, as `/proxy/stream/<base64>` does).
fn is_destination_segment(segment: &str) -> bool {
    let decoded = urlencoding::decode(segment).unwrap_or_else(|_| segment.into());
    decoded.contains("://")
        || crate::utils::base64_url::decode_base64_url(&decoded).is_some()
        // `name.ext` after the payload, e.g. `<base64>.ts`.
        || decoded
            .rsplit_once('.')
            .is_some_and(|(stem, _)| crate::utils::base64_url::decode_base64_url(stem).is_some())
}

/// Extract only the host (and optional port) from a URL for safe logging.
pub fn url_host_only(url: &str) -> String {
    match Url::parse(url) {
        Ok(parsed) => match parsed.host_str() {
            Some(host) => match parsed.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            },
            None => "unknown host".to_string(),
        },
        Err(_) => "invalid url".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_absolute() {
        let resolved = resolve_url("https://example.com/base/", "https://other.com/path");
        assert_eq!(resolved, "https://other.com/path");
    }

    #[test]
    fn test_resolve_relative() {
        let resolved = resolve_url("https://example.com/base/playlist.m3u8", "segment001.ts");
        assert_eq!(resolved, "https://example.com/base/segment001.ts");
    }

    #[test]
    fn test_resolve_absolute_path() {
        let resolved = resolve_url("https://example.com/base/", "/segments/001.ts");
        assert_eq!(resolved, "https://example.com/segments/001.ts");
    }

    #[test]
    fn test_segment_extension() {
        assert_eq!(segment_extension("https://cdn.example.com/seg001.ts"), "ts");
        assert_eq!(
            segment_extension("https://cdn.example.com/seg001.m4s?t=123"),
            "m4s"
        );
        assert_eq!(segment_extension("https://cdn.example.com/init.mp4"), "mp4");
    }

    #[test]
    fn test_normalize_public_path() {
        assert_eq!(normalize_public_path(""), "");
        assert_eq!(normalize_public_path("/"), "");
        assert_eq!(
            normalize_public_path("mediaflow/prefix"),
            "/mediaflow/prefix"
        );
        assert_eq!(
            normalize_public_path("/mediaflow/prefix/"),
            "/mediaflow/prefix"
        );
    }

    #[test]
    fn test_public_proxy_base_url_uses_first_forwarded_value() {
        let req = actix_web::test::TestRequest::default()
            .insert_header(("x-forwarded-proto", "https, http"))
            .insert_header(("x-forwarded-host", "public.example, internal.local"))
            .to_http_request();

        assert_eq!(
            public_proxy_base_url(&req, "/mediaflow"),
            "https://public.example/mediaflow"
        );
    }

    #[test]
    fn test_public_proxy_base_url_fallback_without_headers() {
        let req = actix_web::test::TestRequest::with_uri("http://localhost:8080/test")
            .insert_header(("host", "localhost:8080"))
            .to_http_request();

        assert_eq!(
            public_proxy_base_url(&req, "/api"),
            "http://localhost:8080/api"
        );
    }

    #[test]
    fn test_public_proxy_base_url_ignores_empty_forwarded_values() {
        let req = actix_web::test::TestRequest::with_uri("http://localhost:8080/test")
            .insert_header(("host", "localhost:8080"))
            .insert_header(("x-forwarded-proto", "   "))
            .insert_header(("x-forwarded-host", "   "))
            .to_http_request();

        assert_eq!(
            public_proxy_base_url(&req, "/mediaflow"),
            "http://localhost:8080/mediaflow"
        );
    }

    #[test]
    fn test_public_proxy_base_url_rejects_unsafe_forwarded_values() {
        let req = actix_web::test::TestRequest::with_uri("http://localhost:8080/test")
            .insert_header(("host", "localhost:8080"))
            .insert_header(("x-forwarded-proto", "javascript"))
            .insert_header(("x-forwarded-host", "evil.example/path"))
            .to_http_request();

        assert_eq!(
            public_proxy_base_url(&req, "/mediaflow"),
            "http://localhost:8080/mediaflow"
        );
    }

    #[test]
    fn test_sanitize_forwarded_host_ipv6_and_port_boundaries() {
        assert_eq!(sanitize_forwarded_host("[::1]:8080"), Some("[::1]:8080"));
        assert_eq!(
            sanitize_forwarded_host("[2001:db8::1]"),
            Some("[2001:db8::1]")
        );
        assert_eq!(sanitize_forwarded_host("[::1"), None);
        assert_eq!(sanitize_forwarded_host("localhost:0"), Some("localhost:0"));
        assert_eq!(
            sanitize_forwarded_host("localhost:65535"),
            Some("localhost:65535")
        );
        assert_eq!(sanitize_forwarded_host("localhost:65536"), None);
    }

    #[test]
    fn test_public_proxy_base_url_accepts_ipv6_forwarded_host() {
        let req = actix_web::test::TestRequest::with_uri("http://localhost/test")
            .insert_header(("host", "localhost"))
            .insert_header(("x-forwarded-proto", "https"))
            .insert_header(("x-forwarded-host", "[::1]:8080"))
            .to_http_request();

        assert_eq!(
            public_proxy_base_url(&req, "/mediaflow"),
            "https://[::1]:8080/mediaflow"
        );
    }
    #[test]
    fn test_sanitize_access_path_redacts_credentials() {
        assert_eq!(sanitize_access_path("/"), "/");
        assert_eq!(sanitize_access_path("/proxy/stream"), "/proxy/stream");
        assert_eq!(
            sanitize_access_path("/proxy/stream/cover.jpg"),
            "/proxy/stream/cover.jpg"
        );
        assert_eq!(
            sanitize_access_path("/_token_abcdef/proxy/stream"),
            "/_token_<redacted>/proxy/stream"
        );
        assert_eq!(
            sanitize_access_path("/_token_abcdef/live/user/pass/1.ts"),
            "/_token_<redacted>/live/<redacted>/<redacted>/1.ts"
        );
        let packed =
            crate::utils::base64_url::encode_url_to_base64("https://secret.example/v.ts?t=1");
        for path in [
            format!("/proxy/stream/{packed}"),
            format!("/proxy/stream/{packed}.ts"),
            "/proxy/stream/https%3A%2F%2Fsecret.example%2Fv.ts".to_string(),
            "/proxy/stream/https://secret.example/v.ts".to_string(),
        ] {
            let safe = sanitize_access_path(&path);
            assert!(safe.starts_with("/proxy/stream/<redacted>"), "{safe}");
            assert!(!safe.contains("secret.example"), "{safe}");
            assert!(!safe.contains(&packed), "{safe}");
        }
        assert_eq!(
            sanitize_access_path("/live/dXNlcg/pass/1.ts"),
            "/live/<redacted>/<redacted>/1.ts"
        );
        assert_eq!(
            sanitize_access_path("/movie/dXNlcg/pass/1.mp4"),
            "/movie/<redacted>/<redacted>/1.mp4"
        );
        assert_eq!(
            sanitize_access_path("/series/dXNlcg/pass/1/2/3.mp4"),
            "/series/<redacted>/<redacted>/1/2/3.mp4"
        );
        assert_eq!(
            sanitize_access_path("/timeshift/dXNlcg/pass/60/2024-01-01/1.ts"),
            "/timeshift/<redacted>/<redacted>/60/2024-01-01/1.ts"
        );
        assert_eq!(
            sanitize_access_path("/hls/tokenvalue/1.m3u8"),
            "/hls/<redacted>/1.m3u8"
        );
        assert_eq!(
            sanitize_access_path("/dXNlcg/pass/1.ts"),
            "/<redacted>/<redacted>/1.ts"
        );
        assert_eq!(
            sanitize_access_path("/hlsr/tok/user/pass/5/start/end/index.m3u8"),
            "/hlsr/<redacted>/<redacted>/<redacted>/5/start/end/index.m3u8"
        );
        assert_eq!(
            sanitize_access_path("/streaming/timeshift.php"),
            "/streaming/timeshift.php"
        );
        for path in [
            "/live/user/password/1.ts",
            "/dXNlcg/cGFzcw==/1",
            "/hls/token/1.m3u8",
            "/_token_secret/proxy/stream",
            "/hls/dXNlcg/password/6.ts",
            "/hls/dXNlcg/password/6",
            "/hls/dXNlcg/_panel/password/7.ts",
            "/hls/dXNlcg/_panel/hlsr/password/secret/7.ts",
        ] {
            let safe = sanitize_access_path(path);
            assert!(!safe.contains("password"));
            assert!(!safe.contains("secret"));
            assert!(!safe.contains("token/"));
        }
    }

    #[test]
    fn test_url_host_only_drops_credentials_and_query() {
        assert_eq!(
            url_host_only("https://user:pass@example.com:8443/path?token=abc"),
            "example.com:8443"
        );
        assert_eq!(url_host_only("not a url"), "invalid url");
    }
}
