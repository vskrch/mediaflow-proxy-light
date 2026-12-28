//! Embedded static Web UI assets via `rust-embed`.

use actix_web::{HttpRequest, HttpResponse};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "static/"]
pub struct StaticAssets;

/// Serve a static asset from the embedded `static/` directory.
pub async fn static_asset_handler(req: HttpRequest) -> HttpResponse {
    let path = req.match_info().get("path").unwrap_or("index.html");

    match StaticAssets::get(path) {
        Some(content) => {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            HttpResponse::Ok()
                .content_type(mime.as_ref())
                .body(content.data.into_owned())
        }
        None => HttpResponse::NotFound().body("Not Found"),
    }
}

/// Serve index.html at the root.
pub async fn index_handler() -> HttpResponse {
    match StaticAssets::get("index.html") {
        Some(content) => HttpResponse::Ok()
            .content_type("text/html; charset=utf-8")
            .body(content.data.into_owned()),
        None => HttpResponse::NotFound().body("Web UI not available"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Paths the UI may name; each is registered in `src/app.rs` (the
    /// transcode ones only with the `transcode` feature).
    const ROUTES: &[&str] = &[
        "/proxy/acestream/manifest.m3u8",
        "/proxy/acestream/stream",
        "/proxy/epg",
        "/proxy/hls/manifest.m3u8",
        "/proxy/mpd/manifest.m3u8",
        "/proxy/stream",
        "/proxy/telegram/info",
        "/proxy/telegram/session", // + start | verify | 2fa | cancel
        "/proxy/telegram/session/cancel",
        "/proxy/telegram/status",
        "/proxy/telegram/stream",
        "/proxy/transcode",
        "/proxy/transcode/playlist.m3u8",
        "/playlist/playlist",
        "/extractor/video",
        "/extractor/video.m3u8",
        "/extractor/video.mp4",
    ];

    fn path_literals(text: &str) -> Vec<&str> {
        let mut found = Vec::new();
        for prefix in ["/proxy/", "/playlist/", "/extractor/"] {
            for (start, _) in text.match_indices(prefix) {
                let rest = text.get(start..).unwrap_or_default();
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || "/._-".contains(c)))
                    .unwrap_or(rest.len());
                let path = rest.get(..end).unwrap_or_default();
                found.push(path.trim_end_matches(['/', '.']));
            }
        }
        found
    }

    #[test]
    fn ui_names_only_real_routes() {
        let mut checked = 0;
        for name in StaticAssets::iter() {
            if !(name.ends_with(".html") || name.ends_with(".js")) {
                continue;
            }
            let file = StaticAssets::get(&name).expect("listed asset");
            let text = String::from_utf8_lossy(&file.data);
            for path in path_literals(&text) {
                assert!(ROUTES.contains(&path), "{name} names unknown route {path}");
                checked += 1;
            }
            assert!(!text.contains("transcode=true"), "{name}: no such option");
        }
        assert!(checked > 10, "the scan found almost nothing");
    }

    #[test]
    fn ui_keeps_a_reverse_proxy_path_prefix() {
        for name in StaticAssets::iter() {
            if !(name.ends_with(".html") || name.ends_with(".js")) {
                continue;
            }
            let file = StaticAssets::get(&name).expect("listed asset");
            let text = String::from_utf8_lossy(&file.data);
            for absolute in ["window.location.origin", "href=\"/", "src=\"/", "fetch('/"] {
                assert!(!text.contains(absolute), "{name} contains {absolute}");
            }
        }
    }
}
