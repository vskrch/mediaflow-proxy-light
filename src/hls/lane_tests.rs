//! End-to-end checks of the HLS, playlist builder and EPG handlers against a
//! local upstream.

use std::sync::{Arc, Mutex};

use actix_web::{test, web, App};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::{
    auth::encryption::{EncryptionHandler, ProxyData},
    auth::middleware::AuthMiddleware,
    config::Config,
    epg::handler::{epg_proxy_handler, EpgCache},
    hls::{
        handler::hls_manifest_handler,
        manifest::{ManifestOptions, ManifestProcessor, ProxyParams},
        prebuffer::{HlsPrebuffer, PrebufferConfig},
        segment::hls_segment_handler,
    },
    metrics::AppMetrics,
    playlist_builder::handler::{playlist_builder_handler, playlist_playlist_handler},
    proxy::stream::StreamManager,
};

type Reply = (&'static str, Vec<(&'static str, String)>, Vec<u8>);

struct Upstream {
    base: String,
    /// Request head of every request received.
    seen: Arc<Mutex<Vec<String>>>,
}

impl Upstream {
    fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

async fn upstream(reply: impl Fn(&str) -> Reply + Send + Sync + 'static) -> Upstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let reply = Arc::new(reply);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = log.clone();
            let reply = reply.clone();
            tokio::spawn(async move {
                let mut buf = [0_u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                log.lock().unwrap().push(request);
                let (status, headers, body) = reply(&path);
                let mut head = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");
                for (name, value) in headers {
                    head.push_str(&format!("{name}: {value}\r\n"));
                }
                head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&body).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    Upstream { base, seen }
}

fn ok(body: impl Into<Vec<u8>>) -> Reply {
    ("200 OK", Vec::new(), body.into())
}

struct Response {
    status: u16,
    headers: actix_web::http::header::HeaderMap,
    body: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn config(epg_ttl: u64) -> Arc<Config> {
    let mut config: Config = serde_json::from_value(serde_json::json!({
        "server": {"host": "127.0.0.1", "port": 8080, "workers": 1, "path": ""},
        "proxy": {
            "connect_timeout": 5, "buffer_size": 8192, "follow_redirects": true,
            "proxy_url": null, "all_proxy": false, "transport_routes": {},
            "request_timeout_factor": 2, "max_concurrent_per_host": 4,
            "pool_idle_timeout": 5, "pool_max_idle_per_host": 5, "body_read_timeout": 5
        },
        "auth": {"api_password": "secret"},
        "hls": {
            "prebuffer_segments": 2, "prebuffer_cache_size": 10,
            "segment_cache_ttl": 60, "inactivity_timeout": 60
        },
        "log_level": "info"
    }))
    .unwrap();
    config.epg.cache_ttl = epg_ttl;
    Arc::new(config)
}

struct Proxy {
    config: Arc<Config>,
    stream_manager: web::Data<StreamManager>,
    prebuffer: web::Data<HlsPrebuffer>,
    epg_cache: web::Data<EpgCache>,
}

impl Proxy {
    fn new() -> Self {
        Self::with_epg_ttl(3600)
    }

    fn with_epg_ttl(ttl: u64) -> Self {
        let config = config(ttl);
        let stream_manager = StreamManager::new(config.proxy.clone());
        let prebuffer = HlsPrebuffer::new_with_stream_manager(
            PrebufferConfig::default(),
            stream_manager.clone(),
        );
        Self {
            config,
            stream_manager: web::Data::new(stream_manager),
            prebuffer: web::Data::new(prebuffer),
            epg_cache: web::Data::new(EpgCache::new()),
        }
    }

    async fn call(&self, method: actix_web::http::Method, uri: &str) -> Response {
        let app = test::init_service(
            App::new()
                .app_data(self.stream_manager.clone())
                .app_data(web::Data::new(self.config.clone()))
                .app_data(web::Data::new(AppMetrics::new()))
                .app_data(self.prebuffer.clone())
                .app_data(self.epg_cache.clone())
                .wrap(AuthMiddleware::new("secret".into()))
                .route("/proxy/hls/manifest", web::to(hls_manifest_handler))
                .route(
                    "/proxy/hls/key_proxy/manifest.m3u8",
                    web::to(hls_manifest_handler),
                )
                .route("/proxy/hls/segment", web::to(hls_segment_handler))
                .route("/proxy/hls/segment.{ext}", web::to(hls_segment_handler))
                .route("/proxy/epg", web::to(epg_proxy_handler))
                .route("/playlist/builder", web::to(playlist_builder_handler))
                .route("/playlist/playlist", web::to(playlist_playlist_handler)),
        )
        .await;
        let request = test::TestRequest::default()
            .method(method)
            .uri(uri)
            .to_request();
        let response = match test::try_call_service(&app, request).await {
            Ok(response) => response.into_parts().1.map_into_boxed_body(),
            Err(error) => error.error_response().map_into_boxed_body(),
        };
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body = actix_web::body::to_bytes(response.into_body())
            .await
            .unwrap()
            .to_vec();
        Response {
            status,
            headers,
            body,
        }
    }

    async fn get(&self, uri: &str) -> Response {
        self.call(actix_web::http::Method::GET, uri).await
    }
}

fn enc(value: &str) -> String {
    urlencoding::encode(value).into_owned()
}

fn with_password(path: &str, destination: &str, extra: &str) -> String {
    format!("{path}?api_password=secret&d={}{extra}", enc(destination))
}

fn token_of(url: &str) -> ProxyData {
    let (_, rest) = url.split_once("/_token_").expect("token URL");
    let end = rest.find('/').unwrap_or(rest.len());
    EncryptionHandler::new(b"secret")
        .unwrap()
        .decrypt(&rest[..end], None)
        .unwrap()
}

fn links(playlist: &str) -> Vec<&str> {
    playlist
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

fn processor(opts: ManifestOptions) -> ManifestProcessor {
    ManifestProcessor::new(
        "http://proxy",
        ProxyParams::new("secret", Default::default()),
        opts,
    )
}

const BASE: &str = "https://cdn.example/live/index.m3u8";

// --- B1 --------------------------------------------------------------------

#[::core::prelude::v1::test]
fn b1_only_uris_change_and_every_other_byte_survives() {
    let mut source = b"\xef\xbb\xbf#EXTM3U\r\n#EXT-X-TARGETDURATION:6.006\r\n\
#EXT-X-SESSION-DATA:DATA-ID=\"a\",URI=\"https://h/data.json\"\r\n\
#EXT-X-SESSION-KEY:METHOD=AES-128,URI=\"https://h/s.key\"\r\n\
#EXT-X-I-FRAME-STREAM-INF:URI=\"https://h/iframe.m3u8\"\r\n\
#EXT-X-IMAGE-STREAM-INF:URI=\"https://h/image.m3u8\"\r\n\
#EXT-X-MAP:URI=\"https://h/init.mp4\"\r\n\
#EXT-X-KEY:METHOD=AES-128,URI=\"https://h/a.key\"\r\n\
#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"skd://asset\"\r\n\
#EXT-X-KEY:METHOD=AES-128,URI=\"data:text/plain;base64,AAAA\"\r\n\
#EXT-X-UNKNOWN:a,b\r\n#EXTINF:-1,Name, with, commas "
        .to_vec();
    source.push(0xe9); // Latin-1 title byte
    source.extend_from_slice(
        b"\r\nhttps://h/1.ts\r\n\
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"a\",NAME=\"x\",URI=\"https://h/audio.m3u8\"\r\n\
#EXT-X-PART:DURATION=1,URI=\"https://h/part.m4s\"\r\n\
#EXT-X-PRELOAD-HINT:TYPE=PART,URI=\"https://h/hint.m4s\"\r\n\
#EXT-X-RENDITION-REPORT:URI=\"https://h/report.m3u8\"",
    );

    let untouched = processor(ManifestOptions {
        no_proxy: true,
        ..Default::default()
    })
    .process_bytes(&source, BASE);
    assert_eq!(untouched, source[3..].to_vec());

    let proxied = processor(ManifestOptions {
        key_url: Some("https://other/key".into()),
        ..Default::default()
    })
    .process(&source, BASE);
    assert!(!proxied.contains("https://h/"), "{proxied}");
    assert!(proxied.contains("URI=\"skd://asset\""));
    assert!(proxied.contains("URI=\"data:text/plain;base64,AAAA\""));
    assert!(!proxied.ends_with('\n'));
}

#[::core::prelude::v1::test]
fn b1_variant_without_bandwidth_goes_to_the_manifest_endpoint() {
    let out = processor(ManifestOptions::default()).process(
        b"#EXTM3U\n#EXT-X-STREAM-INF:RESOLUTION=1x1\nvariant\n",
        BASE,
    );
    assert!(links(&out)[0].ends_with("/proxy/hls/manifest"), "{out}");
}

#[::core::prelude::v1::test]
fn force_playlist_proxy_never_sends_segments_to_the_manifest_endpoint() {
    let force = ManifestOptions {
        force_playlist_proxy: true,
        ..Default::default()
    };
    let media = processor(force.clone()).process(
        b"#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXTINF:6,\na.ts\n#EXTINF:6,\nsegment?n=2\n",
        BASE,
    );
    for link in links(&media) {
        assert!(link.contains("/proxy/hls/segment."), "{media}");
    }
    let channels = processor(force).process(
        b"#EXTM3U\n#EXTINF:-1,Raw\nhttp://h/live.ts\n#EXTINF:-1,List\nhttp://h/channel\n",
        BASE,
    );
    let channels = links(&channels);
    assert!(channels[0].ends_with("/proxy/stream"), "{channels:?}");
    assert!(channels[1].ends_with("/proxy/hls/manifest"), "{channels:?}");
}

// --- B2, B10 ---------------------------------------------------------------

#[actix_web::test]
async fn b2_upstream_failures_keep_their_status_and_are_not_playlists() {
    let server = upstream(|path| match path {
        "/404" => ("404 Not Found", Vec::new(), Vec::new()),
        "/429" => (
            "429 Too Many Requests",
            vec![("Retry-After", "7".into())],
            Vec::new(),
        ),
        "/401" => ("401 Unauthorized", Vec::new(), Vec::new()),
        "/500" => ("500 Internal Server Error", Vec::new(), Vec::new()),
        "/html" => ok("<html></html>"),
        _ => {
            let mut body = b"#EXTM3U\n".to_vec();
            body.resize(11 * 1024 * 1024, b'#');
            ok(body)
        }
    })
    .await;
    let proxy = Proxy::new();
    for (path, status) in [
        ("404", 404),
        ("429", 429),
        ("401", 502),
        ("500", 502),
        ("html", 502),
        ("huge", 502),
    ] {
        let destination = format!("{}/{path}", server.base);
        let response = proxy
            .get(&with_password(
                "/proxy/hls/manifest",
                &destination,
                "&r_cache-control=public",
            ))
            .await;
        assert_eq!(response.status, status, "{path}");
        assert_eq!(response.header("cache-control"), "no-store", "{path}");
        assert!(!response.text().contains("#EXT"), "{path}");
        if path == "429" {
            assert_eq!(response.header("retry-after"), "7");
        }
    }
}

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[actix_web::test]
async fn b10_logs_and_error_bodies_name_hosts_only() {
    // A port with no listener, so every fetch fails with a connect error.
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    let destination = format!("http://user:pw@{closed}/private-path?token=private-token");
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let proxy = Proxy::new();
    for path in [
        "/proxy/hls/manifest",
        "/proxy/hls/segment.ts",
        "/proxy/epg",
        "/playlist/builder",
        "/playlist/playlist",
    ] {
        let response = proxy.get(&with_password(path, &destination, "")).await;
        assert!(response.status >= 500, "{path}: {}", response.status);
        assert!(
            !response.text().contains("private"),
            "{path}: {}",
            response.text()
        );
    }
    let logs = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    // Only this crate's handlers; HTTP libraries are not under test here.
    let ours: Vec<&str> = logs.lines().filter(|l| l.contains("mediaflow")).collect();
    assert!(!ours.is_empty(), "{logs}");
    for line in ours {
        assert!(!line.contains("private"), "{line}");
    }
}

// --- B3 --------------------------------------------------------------------

#[actix_web::test]
async fn b3_iptv_channel_lists_are_never_prefetched() {
    let server = upstream(|_| ok("#EXTM3U\n#EXTINF:-1 tvg-id=\"a\",A\nchannel-a.ts\n")).await;
    let proxy = Proxy::new();
    let url = format!("{}/list.m3u8", server.base);
    let response = proxy
        .get(&with_password("/proxy/hls/manifest", &url, ""))
        .await;
    assert_eq!(response.status, 200);
    assert_eq!(proxy.prebuffer.active_count(), 0);
}

// --- B5 --------------------------------------------------------------------

#[actix_web::test]
async fn b5_base64_destination_and_accept_encoding_is_dropped() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let server = upstream(|path| match path {
        "/a.m3u8" => ok("#EXTM3U\n#EXT-X-TARGETDURATION:6\n"),
        _ => ok("data"),
    })
    .await;
    let proxy = Proxy::new();
    for (route, path) in [
        ("/proxy/hls/manifest", "a.m3u8"),
        ("/proxy/hls/segment.vtt", "b.vtt"),
    ] {
        let destination = URL_SAFE_NO_PAD.encode(format!("{}/{path}", server.base));
        let response = proxy
            .get(&with_password(route, &destination, "&h_accept-encoding=br"))
            .await;
        assert_eq!(response.status, 200, "{route}: {}", response.text());
    }
    for request in server.requests() {
        assert!(!request.to_lowercase().contains("accept-encoding: br"));
    }
}

#[actix_web::test]
async fn b5_head_does_not_download_and_content_type_follows_upstream_or_extension() {
    let server = upstream(|path| match path {
        "/typed.ts" => (
            "200 OK",
            vec![("Content-Type", "video/custom".into())],
            b"data".to_vec(),
        ),
        _ => ok("data"),
    })
    .await;
    let proxy = Proxy::new();
    let url = format!("{}/x.ts", server.base);
    let response = proxy
        .call(
            actix_web::http::Method::HEAD,
            &with_password("/proxy/hls/segment.ts", &url, ""),
        )
        .await;
    assert_eq!(response.status, 200);
    assert!(server.requests()[0].starts_with("HEAD "));
    assert_eq!(server.requests().len(), 1);

    for (file, expected) in [
        ("typed.ts", "video/custom"),
        ("a.vtt", "text/vtt"),
        ("a.aac", "audio/aac"),
        ("a.m4a", "audio/mp4"),
        ("a.m4v", "video/mp4"),
        ("a.m4s", "video/mp4"),
        ("a.mp4", "video/mp4"),
    ] {
        let url = format!("{}/{file}", server.base);
        let response = proxy
            .get(&with_password("/proxy/hls/segment", &url, ""))
            .await;
        assert_eq!(response.header("content-type"), expected, "{file}");
    }
}

// --- B6 --------------------------------------------------------------------

const MASTER: &str = "#EXTM3U\n\
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"a\",NAME=\"en\",URI=\"audio.m3u8\"\n\
#EXT-X-STREAM-INF:BANDWIDTH=1,RESOLUTION=640x360,AUDIO=\"a\"\nlow.m3u8\n\
#EXT-X-STREAM-INF:BANDWIDTH=2,RESOLUTION=1280x720,AUDIO=\"a\"\nmid.m3u8\n\
#EXT-X-STREAM-INF:BANDWIDTH=3,RESOLUTION=1920x1080,AUDIO=\"a\"\nhigh.m3u8\n";

#[actix_web::test]
async fn b6_variant_selection_keeps_audio_and_options_reach_variants() {
    let server = upstream(|_| ok(MASTER)).await;
    let proxy = Proxy::new();
    let url = format!("{}/master.m3u8", server.base);
    for (option, wanted) in [("&max_res=true", "high"), ("&resolution=720p", "mid")] {
        let extra = format!(
            "{option}&force_playlist_proxy=true&start_offset=-12&skip=0-4&key_url=https%3A%2F%2Fk%2Fk\
             &rp_x-rp=1&x_headers=x-drop&r_x-added=yes"
        );
        let response = proxy
            .get(&with_password("/proxy/hls/manifest", &url, &extra))
            .await;
        assert_eq!(response.status, 200, "{}", response.text());
        assert_eq!(response.header("x-added"), "yes");
        let body = response.text();
        assert!(body.contains("#EXT-X-MEDIA:TYPE=AUDIO"), "{body}");
        assert_eq!(links(&body).len(), 1, "{body}");
        let variant = token_of(links(&body)[0]);
        assert!(variant.destination.ends_with(&format!("{wanted}.m3u8")));
        let query = variant.query_params.unwrap();
        for key in [
            "force_playlist_proxy",
            "start_offset",
            "skip",
            "key_url",
            "rp_x-rp",
            "x_headers",
            "r_x-added",
        ] {
            assert!(query.get(key).is_some(), "{key} not propagated: {query}");
        }
    }
}

#[actix_web::test]
async fn b6_key_proxy_route_only_proxies_keys() {
    let server = upstream(|_| {
        ok(
            "#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXT-X-MAP:URI=\"init.mp4\"\n\
            #EXT-X-KEY:METHOD=AES-128,URI=\"k\"\n#EXTINF:6,\na.ts\n",
        )
    })
    .await;
    let url = format!("{}/a.m3u8", server.base);
    let body = Proxy::new()
        .get(&with_password(
            "/proxy/hls/key_proxy/manifest.m3u8",
            &url,
            "",
        ))
        .await
        .text();
    assert_eq!(links(&body), [format!("{}/a.ts", server.base)]);
    assert!(body.contains(&format!("#EXT-X-MAP:URI=\"{}/init.mp4\"", server.base)));
    assert!(
        body.contains("METHOD=AES-128,URI=\"http://localhost:8080/_token_"),
        "{body}"
    );
}

#[::core::prelude::v1::test]
fn b6_start_offset_is_not_duplicated() {
    let opts = ManifestOptions {
        start_offset: Some(-10.0),
        force_start_offset: true,
        ..Default::default()
    };
    let out = processor(opts.clone()).process(b"#EXTM3U\n#EXT-X-START:TIME-OFFSET=1\n", BASE);
    assert_eq!(out.matches("#EXT-X-START").count(), 1);
    assert!(out.contains("TIME-OFFSET=-10.0"), "{out}");
    let out = processor(opts).process(b"#EXTM3U\n", BASE);
    assert_eq!(out.matches("#EXT-X-START").count(), 1);
}

#[::core::prelude::v1::test]
fn b6_skip_keeps_key_and_map_marks_a_discontinuity_and_fixes_the_iv() {
    let out = processor(ManifestOptions {
        skip_ranges: crate::hls::manifest::parse_skip_ranges("0-6"),
        no_proxy: true,
        ..Default::default()
    })
    .process(
        b"#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXT-X-MEDIA-SEQUENCE:5\n\
#EXT-X-PROGRAM-DATE-TIME:2020-01-01T00:00:00Z\n#EXTINF:6,\n\
#EXT-X-KEY:METHOD=AES-128,URI=\"https://h/k\"\n#EXT-X-MAP:URI=\"https://h/i\"\n\
https://h/0.ts\n#EXTINF:6,\nhttps://h/1.ts\n",
        BASE,
    );
    assert!(
        !out.contains("0.ts") && !out.contains("PROGRAM-DATE-TIME"),
        "{out}"
    );
    assert!(out.contains("#EXT-X-MAP:URI=\"https://h/i\""), "{out}");
    let tail = "#EXT-X-DISCONTINUITY\n\
#EXT-X-KEY:METHOD=AES-128,URI=\"https://h/k\",IV=0x00000000000000000000000000000006\n\
#EXTINF:6,\nhttps://h/1.ts\n";
    assert!(out.ends_with(tail), "{out}");
}

#[actix_web::test]
async fn b6_response_header_options_apply_to_segments() {
    let server = upstream(|path| match path {
        "/a.m3u8" => ok("#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXTINF:6,\na.ts\n"),
        _ => (
            "200 OK",
            vec![("Cache-Control", "max-age=9".into())],
            b"data".to_vec(),
        ),
    })
    .await;
    let proxy = Proxy::new();
    let url = format!("{}/a.m3u8", server.base);
    let body = proxy
        .get(&with_password(
            "/proxy/hls/manifest",
            &url,
            "&rp_x-rp=1&x_headers=cache-control",
        ))
        .await
        .text();
    let link = links(&body)[0];
    let path = &link[link.find("/_token_").unwrap()..];
    let response = proxy.get(path).await;
    assert_eq!(response.status, 200, "{}", response.text());
    assert_eq!(response.header("x-rp"), "1");
    assert_eq!(response.header("cache-control"), "");
}

// --- B7, B8 ----------------------------------------------------------------

#[actix_web::test]
async fn b7_merge_sort_no_proxy_and_percent_encoded_items() {
    let server = upstream(|path| match path {
        "/a" => ok(
            "\u{feff}#EXTM3U\n#KODIPROP:z=1\n#EXTINF:-1,Zed\nhttp://a/z.ts\n\
                    #EXTINF:-1,Alpha\nhttp://a/a.ts\n",
        ),
        _ => ok("#EXTM3U\n#EXTINF:-1,Beta\nhttp://b/b.ts\n"),
    })
    .await;
    let proxy = Proxy::new();
    let d = format!(
        "sort:{};no_proxy:{}/b",
        enc(&format!("{}/a", server.base)),
        server.base
    );
    let response = proxy
        .get(&with_password("/playlist/playlist", &d, ""))
        .await;
    assert_eq!(response.status, 200, "{}", response.text());
    let body = response.text();
    assert_eq!(body.matches("#EXTM3U").count(), 1, "{body}");
    assert!(body.starts_with("#EXTM3U\n"), "{body}");
    // The property written before Zed's #EXTINF moves with Zed.
    assert!(body.contains("#KODIPROP:z=1\n#EXTINF:-1,Zed"), "{body}");
    assert!(body.find("Alpha") < body.find("Zed"), "{body}");
    assert_eq!(links(&body)[2], "http://b/b.ts");
    assert!(links(&body)[0].contains("/_token_"));
}

#[actix_web::test]
async fn b7_builder_accepts_url_d_and_encrypted_links() {
    let server = upstream(|_| ok("#EXTM3U\nhttp://a/a.ts\n")).await;
    let proxy = Proxy::new();
    let list = format!("{}/list+one", server.base);
    let token = EncryptionHandler::new(b"secret")
        .unwrap()
        .encrypt(&ProxyData {
            destination: list.clone(),
            query_params: None,
            request_headers: None,
            response_headers: None,
            exp: None,
            ip: None,
        })
        .unwrap();
    for uri in [
        format!("/playlist/builder?api_password=secret&url={}", enc(&list)),
        with_password("/playlist/builder", &list, ""),
        format!("/_token_{token}/playlist/builder"),
    ] {
        let response = proxy.get(&uri).await;
        assert_eq!(response.status, 200, "{uri}: {}", response.text());
    }
    for request in server.requests() {
        assert!(request.starts_with("GET /list+one "), "{request}");
    }
}

// --- B9 --------------------------------------------------------------------

/// gzip of `<tv><channel id="c1"></channel></tv>`
const GZIPPED_GUIDE: &str = "H4sIAAAAAAAA/7MpKbOzSc5IzMtLzVHITLFVSjZUsrPRh4oAWUB5ALOkdZQkAAAA";

fn gzipped_guide() -> Vec<u8> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD.decode(GZIPPED_GUIDE).unwrap()
}

#[actix_web::test]
async fn b9_gzip_guides_are_served_decompressed() {
    let server = upstream(|path| match path {
        "/good.xml.gz" => ok(gzipped_guide()),
        _ => ok(gzipped_guide()[..20].to_vec()),
    })
    .await;
    let proxy = Proxy::new();
    let good = format!("{}/good.xml.gz", server.base);
    let response = proxy.get(&with_password("/proxy/epg", &good, "")).await;
    assert_eq!(response.text(), "<tv><channel id=\"c1\"></channel></tv>");
    let cut = format!("{}/cut.xml.gz", server.base);
    let response = proxy.get(&with_password("/proxy/epg", &cut, "")).await;
    assert_eq!(response.status, 502, "{}", response.text());
}

#[actix_web::test]
async fn b9_cache_is_per_credential_and_honours_ttl() {
    let server = upstream(|path| match path {
        "/html" => ok("<html></html>"),
        _ => ok("<tv></tv>"),
    })
    .await;
    let proxy = Proxy::new();
    let guide = format!("{}/guide", server.base);
    let html = format!("{}/html", server.base);
    let cached = |response: Response| response.header("x-epg-cache").to_string();
    for (destination, extra, expected) in [
        (&guide, "&h_authorization=one", "MISS"),
        (&guide, "&h_authorization=one", "HIT"),
        (&guide, "&h_authorization=two", "MISS"),
        (&guide, "&h_authorization=one&cache_ttl=0", "MISS"),
        (&html, "", "MISS"),
        (&html, "", "MISS"),
    ] {
        let response = proxy
            .get(&with_password("/proxy/epg", destination, extra))
            .await;
        assert_eq!(cached(response), expected, "{extra}");
    }

    // A global TTL of 0 cannot be overridden by the request.
    let disabled = Proxy::with_epg_ttl(0);
    for _ in 0..2 {
        let response = disabled
            .get(&with_password("/proxy/epg", &guide, "&cache_ttl=60"))
            .await;
        assert_eq!(cached(response), "MISS");
    }
}

#[::core::prelude::v1::test]
fn b6_skip_spells_out_byte_offsets_after_a_dropped_segment() {
    let opts = ManifestOptions {
        skip_ranges: crate::hls::manifest::parse_skip_ranges("4-8"),
        ..Default::default()
    };
    let list = b"#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXTINF:4,\n#EXT-X-BYTERANGE:100@50\na.ts\n\
        #EXTINF:4,\n#EXT-X-BYTERANGE:200\na.ts\n#EXTINF:4,\n#EXT-X-BYTERANGE:300\na.ts\n#EXT-X-ENDLIST\n";
    let out = processor(opts).process(list, BASE);
    assert!(out.contains("#EXT-X-BYTERANGE:100@50\n"), "{out}");
    assert!(!out.contains("BYTERANGE:200"), "{out}");
    assert!(out.contains("#EXT-X-BYTERANGE:300@350\n"), "{out}");
}
