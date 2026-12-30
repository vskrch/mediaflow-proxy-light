//! Behaviour tests: the real handlers in front of a loopback origin.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use actix_web::body::MessageBody;
use actix_web::{test, web, App};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::handler::{
    mpd_init_handler, mpd_manifest_handler, mpd_playlist_handler, mpd_segment_handler,
};
use crate::{
    auth::middleware::AuthMiddleware, cache::local::LocalCache, config::Config,
    metrics::AppMetrics, proxy::stream::StreamManager,
};

// ---------------------------------------------------------------------------
// Loopback origin
// ---------------------------------------------------------------------------

#[derive(Default)]
struct OriginState {
    files: HashMap<String, Vec<u8>>,
    redirects: HashMap<String, String>,
    /// Paths whose `Range` header is ignored: always 200 with the whole file.
    ignore_range: std::collections::HashSet<String>,
    /// Paths that send this much of the body and then stall.
    stalls: HashMap<String, usize>,
    requests: Vec<String>,
}

#[derive(Clone)]
struct Origin {
    base: String,
    state: Arc<Mutex<OriginState>>,
}

impl Origin {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(OriginState::default()));
        let shared = state.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let shared = shared.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut chunk).await {
                            Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    }
                    let request = String::from_utf8_lossy(&request).to_string();
                    let path = request.split_whitespace().nth(1).unwrap_or("").to_string();
                    let range = request
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                        .and_then(|l| l.split_once("bytes="))
                        .map(|(_, r)| r.trim().to_string());
                    let (range, file, redirect, stall) = {
                        let mut state = shared.lock().unwrap();
                        state.requests.push(path.clone());
                        let range = range.filter(|_| !state.ignore_range.contains(&path));
                        (
                            range,
                            state.files.get(&path).cloned(),
                            state.redirects.get(&path).cloned(),
                            state.stalls.get(&path).copied(),
                        )
                    };
                    let (head, body) = if let Some(to) = redirect {
                        (format!("302 Found\r\nLocation: {to}"), Vec::new())
                    } else if let Some(mut body) = file {
                        let mut status = "200 OK";
                        if let Some((from, to)) = range.as_deref().and_then(|r| r.split_once('-')) {
                            let from = from.parse::<usize>().unwrap_or(0).min(body.len());
                            let to = to
                                .parse::<usize>()
                                .map(|t| t + 1)
                                .unwrap_or(body.len())
                                .min(body.len());
                            body = body[from..to.max(from)].to_vec();
                            status = "206 Partial Content";
                        }
                        (status.to_string(), body)
                    } else {
                        ("404 Not Found".to_string(), b"nope".to_vec())
                    };
                    let head = format!(
                        "HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(head.as_bytes()).await;
                    match stall {
                        Some(sent) => {
                            let _ = socket.write_all(&body[..sent.min(body.len())]).await;
                            tokio::time::sleep(Duration::from_secs(30)).await;
                        }
                        None => {
                            let _ = socket.write_all(&body).await;
                        }
                    }
                });
            }
        });
        Self { base, state }
    }

    fn put(&self, path: &str, body: impl Into<Vec<u8>>) {
        self.state
            .lock()
            .unwrap()
            .files
            .insert(path.to_string(), body.into());
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn hits(&self, path: &str) -> usize {
        let state = self.state.lock().unwrap();
        state.requests.iter().filter(|p| *p == path).count()
    }
}

// ---------------------------------------------------------------------------
// Proxy under test
// ---------------------------------------------------------------------------

struct Reply {
    status: u16,
    headers: actix_web::http::header::HeaderMap,
    body: String,
}

struct Proxy {
    stream: StreamManager,
    config: Arc<Config>,
    cache: web::Data<LocalCache>,
}

impl Proxy {
    fn new() -> Self {
        Self::with(|_| {})
    }

    fn with(change: impl FnOnce(&mut Config)) -> Self {
        let mut config = Config::from_env().unwrap();
        config.auth.api_password = String::new();
        config.proxy.proxy_url = None;
        config.proxy.all_proxy = false;
        change(&mut config);
        Self {
            stream: StreamManager::new(config.proxy.clone()),
            config: Arc::new(config),
            cache: web::Data::new(LocalCache::new(100, Duration::from_secs(30))),
        }
    }

    async fn raw(&self, target: &str) -> actix_web::dev::ServiceResponse<impl MessageBody> {
        let app = test::init_service(
            App::new()
                .wrap(AuthMiddleware::new(String::new()))
                .app_data(web::Data::new(self.stream.clone()))
                .app_data(web::Data::new(self.config.clone()))
                .app_data(web::Data::new(AppMetrics::new()))
                .app_data(self.cache.clone())
                .route(
                    "/proxy/mpd/manifest.m3u8",
                    web::get().to(mpd_manifest_handler),
                )
                .route("/proxy/mpd/playlist", web::get().to(mpd_playlist_handler))
                .route(
                    "/proxy/mpd/segment.{ext}",
                    web::get().to(mpd_segment_handler),
                )
                .route("/proxy/mpd/init", web::get().to(mpd_init_handler)),
        )
        .await;
        // Child URLs are absolute; keep the path and query.
        let target = match target.find("/proxy/") {
            Some(at) => &target[at..],
            None => target,
        };
        test::call_service(&app, test::TestRequest::get().uri(target).to_request()).await
    }

    async fn get(&self, target: &str) -> Reply {
        let response = self.raw(target).await;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body = test::read_body(response).await;
        Reply {
            status,
            headers,
            body: String::from_utf8_lossy(&body).to_string(),
        }
    }

    async fn playlist(&self, mpd: &str, profile: &str, extra: &str) -> String {
        let reply = self
            .get(&format!(
                "/proxy/mpd/playlist?d={}&profile_id={}{extra}",
                urlencoding::encode(mpd),
                urlencoding::encode(profile)
            ))
            .await;
        assert_eq!(reply.status, 200, "{}", reply.body);
        reply.body
    }

    async fn manifest(&self, mpd: &str, extra: &str) -> Reply {
        self.get(&format!(
            "/proxy/mpd/manifest.m3u8?d={}{extra}",
            urlencoding::encode(mpd)
        ))
        .await
    }
}

fn param(url: &str, name: &str) -> Option<String> {
    let url = url::Url::parse(url).ok()?;
    url.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

/// The upstream segment URLs listed by a media playlist.
fn segments(playlist: &str) -> Vec<String> {
    playlist
        .lines()
        .filter_map(|l| param(l, "segment_url"))
        .collect()
}

fn segment_names(playlist: &str) -> Vec<String> {
    segments(playlist)
        .iter()
        .map(|u| u.rsplit('/').next().unwrap_or("").to_string())
        .collect()
}

fn tag(playlist: &str, name: &str) -> Option<String> {
    playlist
        .lines()
        .find_map(|l| l.strip_prefix(name))
        .map(str::to_string)
}

fn map_url(playlist: &str) -> String {
    tag(playlist, "#EXT-X-MAP:URI=\"")
        .expect("EXT-X-MAP")
        .trim_end_matches('"')
        .to_string()
}

fn mpd(attributes: &str, body: &str) -> String {
    format!("<?xml version=\"1.0\"?><MPD {attributes}>{body}</MPD>")
}

fn video(inner: &str) -> String {
    format!(
        "<AdaptationSet id=\"v\" mimeType=\"video/mp4\">\
         <Representation id=\"r\" bandwidth=\"100\" width=\"640\" height=\"360\">{inner}\
         </Representation></AdaptationSet>"
    )
}

const VIDEO: &str = "v_r_100";

fn template(attributes: &str, timeline: &str) -> String {
    if timeline.is_empty() {
        format!("<SegmentTemplate {attributes}/>")
    } else {
        format!(
            "<SegmentTemplate {attributes}><SegmentTimeline>{timeline}</SegmentTimeline>\
             </SegmentTemplate>"
        )
    }
}

/// `availabilityStartTime` `seconds_ago`, without a zone designator.
fn zoneless_time(seconds_ago: u64) -> String {
    let at = time::OffsetDateTime::from(SystemTime::now() - Duration::from_secs(seconds_ago));
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

async fn vod(origin: &Origin, path: &str, duration: &str, body: &str) -> String {
    origin.put(
        path,
        mpd(&format!("mediaPresentationDuration=\"{duration}\""), body),
    );
    origin.url(path)
}

// ---------------------------------------------------------------------------
// C1 - C7
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn c1_base_urls_chain_from_the_redirected_manifest_url() {
    let origin = Origin::start().await;
    origin
        .state
        .lock()
        .unwrap()
        .redirects
        .insert("/c1/old.mpd".into(), origin.url("/c1/cdn/new.mpd"));
    origin.put(
        "/c1/cdn/new.mpd",
        mpd(
            "mediaPresentationDuration=\"PT2S\"",
            "<BaseURL>one/</BaseURL><BaseURL>unused/</BaseURL><Period><BaseURL>two/</BaseURL>\
             <AdaptationSet id=\"v\" mimeType=\"video/mp4\"><BaseURL>three/</BaseURL>\
             <Representation id=\"r\" bandwidth=\"100\">\
             <AudioChannelConfiguration value=\"2\"/><AudioChannelConfiguration value=\"6\"/>\
             <BaseURL>four/</BaseURL><BaseURL>spare/</BaseURL>\
             <SegmentTemplate media=\"s$Number$.m4s\" initialization=\"i.mp4\" duration=\"2\"/>\
             </Representation>\
             <Representation id=\"list\" bandwidth=\"100\"><BaseURL>list/</BaseURL>\
             <SegmentList><Initialization sourceURL=\"i.mp4\"/><SegmentURL media=\"a.m4s\"/>\
             </SegmentList></Representation></AdaptationSet></Period>",
        ),
    );
    let proxy = Proxy::new();
    let old = origin.url("/c1/old.mpd");

    let playlist = proxy.playlist(&old, VIDEO, "").await;
    assert_eq!(
        segments(&playlist),
        vec![origin.url("/c1/cdn/one/two/three/four/s1.m4s")]
    );
    let list = proxy.playlist(&old, "v_list_100", "").await;
    assert_eq!(
        segments(&list),
        vec![origin.url("/c1/cdn/one/two/three/list/a.m4s")]
    );
}

#[actix_web::test]
async fn c2_time_zero_negative_repeat_and_identifiers() {
    let origin = Origin::start().await;
    let body = format!(
        "<Period>{}</Period>",
        video(&template(
            "media=\"$$-$Time$-$Number%03d$-$Bandwidth%05d$-$Time%02d$-$RepresentationID$.m4s\"",
            "<S t=\"0\" d=\"2\" r=\"-1\"/><S t=\"6\" d=\"2\" r=\"-2\"/>",
        ))
    );
    let url = vod(&origin, "/c2/timeline.mpd", "PT10S", &body).await;
    let playlist = Proxy::new().playlist(&url, VIDEO, "").await;
    assert_eq!(
        segment_names(&playlist),
        [(0, 1), (2, 2), (4, 3), (6, 4), (8, 5)]
            .map(|(t, n)| format!("$-{t}-{n:03}-00100-{t:02}-r.m4s"))
    );

    let body = format!(
        "<Period>{}</Period>",
        video(&template("media=\"t$Time$.m4s\" duration=\"2\"", ""))
    );
    let url = vod(&origin, "/c2/duration.mpd", "PT4S", &body).await;
    let playlist = Proxy::new().playlist(&url, VIDEO, "").await;
    assert_eq!(segment_names(&playlist), ["t0.m4s", "t2.m4s"]);
}

#[actix_web::test]
async fn c3_periods_bound_their_segments() {
    let origin = Origin::start().await;
    let period = |attributes: &str, prefix: &str| {
        format!(
            "<Period {attributes}>{}</Period>",
            video(&template(
                &format!("media=\"{prefix}$Number$.m4s\" duration=\"2\""),
                ""
            ))
        )
    };
    // No presentation duration and no @start on the second period.
    origin.put(
        "/c3/vod.mpd",
        mpd(
            "",
            &format!(
                "{}{}",
                period("duration=\"PT4S\"", "a"),
                period("duration=\"PT2S\"", "b")
            ),
        ),
    );
    let playlist = Proxy::new()
        .playlist(&origin.url("/c3/vod.mpd"), VIDEO, "")
        .await;
    assert_eq!(segment_names(&playlist), ["a1.m4s", "a2.m4s", "b1.m4s"]);

    // Live: a finished period stops at its end, the next starts where it ended.
    origin.put(
        "/c3/live.mpd",
        mpd(
            &format!(
                "type=\"dynamic\" availabilityStartTime=\"{}\"",
                zoneless_time(9)
            ),
            &format!("{}{}", period("duration=\"PT4S\"", "a"), period("", "b")),
        ),
    );
    let playlist = Proxy::new()
        .playlist(&origin.url("/c3/live.mpd"), VIDEO, "")
        .await;
    assert_eq!(
        segment_names(&playlist),
        ["a1.m4s", "a2.m4s", "b1.m4s", "b2.m4s"]
    );
}

#[actix_web::test]
async fn c4_live_lists_only_available_segments() {
    let origin = Origin::start().await;
    let proxy = Proxy::with(|c| c.mpd.live_playlist_depth = 100);
    let live = |timeline: &str, attributes: &str| {
        mpd(
            &format!(
                "type=\"dynamic\" availabilityStartTime=\"{}\" timeShiftBufferDepth=\"PT1H\"",
                zoneless_time(21)
            ),
            &format!(
                "<Period>{}</Period>",
                video(&template(attributes, timeline))
            ),
        )
    };
    origin.put(
        "/c4/duration.mpd",
        live("", "media=\"s$Number$.m4s\" duration=\"2\""),
    );
    origin.put(
        "/c4/timeline.mpd",
        live("<S t=\"0\" d=\"2\" r=\"-1\"/>", "media=\"s$Number$.m4s\""),
    );
    for path in ["/c4/duration.mpd", "/c4/timeline.mpd"] {
        let playlist = proxy.playlist(&origin.url(path), VIDEO, "").await;
        let names = segment_names(&playlist);
        assert_eq!(names.first().unwrap(), "s1.m4s", "{path}");
        // Segment 11 spans 20-22 s and is still being produced.
        assert_eq!(names.last().unwrap(), "s10.m4s", "{path}");
    }

    // A long-running r=-1 timeline still reaches the live edge.
    origin.put(
        "/c4/long.mpd",
        mpd(
            "type=\"dynamic\" availabilityStartTime=\"1970-01-01T00:00:00Z\"",
            &format!(
                "<Period>{}</Period>",
                video(&template(
                    "media=\"t$Time$.m4s\"",
                    "<S t=\"0\" d=\"2\" r=\"-1\"/>"
                ))
            ),
        ),
    );
    let playlist = proxy.playlist(&origin.url("/c4/long.mpd"), VIDEO, "").await;
    let last: u64 = segment_names(&playlist)
        .last()
        .unwrap()
        .trim_start_matches('t')
        .trim_end_matches(".m4s")
        .parse()
        .unwrap();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        now - last < 10,
        "last segment {last} is not at the live edge"
    );
}

#[actix_web::test]
async fn oversized_manifest_is_rejected_before_caching() {
    let origin = Origin::start().await;
    let proxy = Proxy::new();
    origin.put("/large.mpd", vec![b' '; 16 * 1024 * 1024 + 1]);
    let reply = proxy.manifest(&origin.url("/large.mpd"), "").await;
    assert_eq!(reply.status, 502, "{}", reply.body);
    assert!(reply.body.contains("too large"), "{}", reply.body);
    proxy.manifest(&origin.url("/large.mpd"), "").await;
    assert_eq!(origin.hits("/large.mpd"), 2);
}

#[actix_web::test]
async fn c4_manifest_cache_follows_update_period_and_headers() {
    let origin = Origin::start().await;
    let proxy = Proxy::new();
    let body = format!(
        "<Period>{}</Period>",
        video(&template("media=\"s$Number$.m4s\" duration=\"2\"", ""))
    );
    origin.put(
        "/c4c/live.mpd",
        mpd("type=\"dynamic\" minimumUpdatePeriod=\"PT0.2S\"", &body),
    );
    origin.put(
        "/c4c/vod.mpd",
        mpd("mediaPresentationDuration=\"PT2S\"", &body),
    );
    for path in ["/c4c/live.mpd", "/c4c/vod.mpd"] {
        proxy.manifest(&origin.url(path), "").await;
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    for path in ["/c4c/live.mpd", "/c4c/vod.mpd"] {
        proxy.manifest(&origin.url(path), "").await;
    }
    assert_eq!(origin.hits("/c4c/live.mpd"), 2);
    assert_eq!(origin.hits("/c4c/vod.mpd"), 1);

    proxy
        .manifest(&origin.url("/c4c/vod.mpd"), "&h_authorization=other")
        .await;
    assert_eq!(origin.hits("/c4c/vod.mpd"), 2);
}

#[actix_web::test]
async fn c4_media_and_discontinuity_sequences_survive_refreshes() {
    let origin = Origin::start().await;
    let proxy = Proxy::with(|c| c.mpd.live_playlist_depth = 100);
    let period = |start: u64, prefix: &str, first: u64, count: u64| {
        format!(
            "<Period start=\"PT{start}S\">{}</Period>",
            video(&template(
                &format!(
                    "media=\"{prefix}$Time$.m4s\" initialization=\"{prefix}.mp4\" \
                     presentationTimeOffset=\"0\""
                ),
                &format!("<S t=\"{first}\" d=\"2\" r=\"{}\"/>", count - 1),
            ))
        )
    };
    let publish = |periods: String| {
        origin.put(
            "/c4s/live.mpd",
            mpd(
                "type=\"dynamic\" availabilityStartTime=\"2020-01-01T00:00:00Z\" \
                 minimumUpdatePeriod=\"PT0S\"",
                &periods,
            ),
        )
    };
    let url = origin.url("/c4s/live.mpd");
    let numbers = |playlist: &str| {
        let number = |name: &str| {
            tag(playlist, name)
                .map(|v| v.parse::<u64>().unwrap())
                .unwrap_or(0)
        };
        (
            number("#EXT-X-MEDIA-SEQUENCE:"),
            number("#EXT-X-DISCONTINUITY-SEQUENCE:"),
        )
    };

    publish(format!("{}{}", period(0, "a", 0, 3), period(6, "b", 0, 2)));
    let (first, discontinuity) = numbers(&proxy.playlist(&url, VIDEO, "").await);
    assert_eq!(discontinuity, 0);

    // Without @startNumber the window slides by one segment.
    publish(format!("{}{}", period(0, "a", 2, 2), period(6, "b", 0, 3)));
    assert_eq!(
        numbers(&proxy.playlist(&url, VIDEO, "").await),
        (first + 1, 0)
    );

    // The first period drops out: two more segments and one discontinuity gone.
    publish(period(6, "b", 0, 4));
    assert_eq!(
        numbers(&proxy.playlist(&url, VIDEO, "").await),
        (first + 3, 1)
    );
}

#[actix_web::test]
async fn c5_segment_template_attributes_inherit_one_by_one() {
    let origin = Origin::start().await;
    let body = "<Period><SegmentTemplate media=\"s$Number$.m4s\" duration=\"9\"/>\
        <AdaptationSet id=\"v\" mimeType=\"video/mp4\">\
        <SegmentTemplate initialization=\"init.mp4\" timescale=\"10\" duration=\"20\"/>\
        <Representation id=\"r\" bandwidth=\"100\"><SegmentTemplate startNumber=\"7\"/>\
        </Representation></AdaptationSet></Period>";
    let url = vod(&origin, "/c5/m.mpd", "PT4S", body).await;
    let playlist = Proxy::new().playlist(&url, VIDEO, "").await;
    assert_eq!(segment_names(&playlist), ["s7.m4s", "s8.m4s"]);
    assert!(param(&map_url(&playlist), "init_url")
        .unwrap()
        .ends_with("/c5/init.mp4"));
}

#[actix_web::test]
async fn c6_variants_follow_the_best_match_in_every_period() {
    let origin = Origin::start().await;
    let set = |id: &str, kind: &str, lang: &str, height: u32, bandwidth: u32, name: &str| {
        format!(
            "<AdaptationSet id=\"{id}\" mimeType=\"{kind}/mp4\" lang=\"{lang}\">\
             <Representation id=\"{id}\" bandwidth=\"{bandwidth}\" height=\"{height}\">\
             <SegmentTemplate media=\"{name}$Number$.m4s\" duration=\"2\"/>\
             </Representation></AdaptationSet>"
        )
    };
    let body = format!(
        "<Period duration=\"PT2S\">{}{}{}</Period><Period duration=\"PT2S\">{}{}{}</Period>",
        set("1", "video", "en", 720, 900, "hd"),
        set("2", "video", "en", 360, 300, "sd"),
        set("3", "audio", "fr", 0, 64, "fr"),
        set("4", "video", "en", 368, 310, "sd2"),
        set("5", "video", "en", 704, 800, "hd2"),
        set("6", "audio", "fr", 0, 96, "fr2"),
    );
    let url = vod(&origin, "/c6/m.mpd", "PT4S", &body).await;
    let proxy = Proxy::new();
    for (profile, expected) in [
        ("1_1_900", ["hd1.m4s", "hd21.m4s"]),
        ("2_2_300", ["sd1.m4s", "sd21.m4s"]),
        ("3_3_64", ["fr1.m4s", "fr21.m4s"]),
    ] {
        let playlist = proxy.playlist(&url, profile, "").await;
        assert_eq!(segment_names(&playlist), expected, "{profile}");
    }

    let body = format!("<Period>{}</Period>", set("3", "audio", "fr", 0, 64, "fr"));
    let url = vod(&origin, "/c6/audio.mpd", "PT2S", &body).await;
    let master = proxy.manifest(&url, "").await.body;
    assert!(
        master.contains("#EXT-X-STREAM-INF:BANDWIDTH=64"),
        "{master}"
    );
}

#[actix_web::test]
async fn c7_segment_base_and_list_ranges() {
    let origin = Origin::start().await;
    let proxy = Proxy::new();
    let body = format!(
        "<Period>{}</Period>",
        video("<BaseURL>movie.mp4</BaseURL><SegmentBase indexRange=\"100-199\"/>")
    );
    let url = vod(&origin, "/c7/base.mpd", "PT10S", &body).await;
    let playlist = proxy.playlist(&url, VIDEO, "").await;
    assert_eq!(
        param(&map_url(&playlist), "init_range").as_deref(),
        Some("0-99")
    );

    let body = format!(
        "<Period>{}</Period>",
        video(
            "<SegmentList><Initialization sourceURL=\"all.mp4\" range=\"0-9\"/>\
             <SegmentURL media=\"all.mp4\" mediaRange=\"10-19\"/></SegmentList>"
        )
    );
    let url = vod(&origin, "/c7/list.mpd", "PT2S", &body).await;
    let playlist = proxy.playlist(&url, VIDEO, "").await;
    assert_eq!(
        param(&map_url(&playlist), "init_range").as_deref(),
        Some("0-9")
    );
}

#[actix_web::test]
async fn c7_byte_range_segments_stream_and_check_the_status() {
    let origin = Origin::start().await;
    origin.put("/c7s/movie.mp4", vec![b'x'; 4096]);
    origin
        .state
        .lock()
        .unwrap()
        .stalls
        .insert("/c7s/movie.mp4".into(), 16);
    let proxy = Proxy::new();
    let target = |file: &str| {
        format!(
            "/proxy/mpd/segment.mp4?init_url=&segment_url={}&use_map=true&segment_range=100-",
            urlencoding::encode(&origin.url(file))
        )
    };
    let response = proxy.raw(&target("/c7s/movie.mp4")).await;
    assert_eq!(response.status().as_u16(), 200);
    let mut body = std::pin::pin!(response.into_body());
    let first = tokio::time::timeout(
        Duration::from_secs(10),
        std::future::poll_fn(|cx| body.as_mut().poll_next(cx)),
    )
    .await
    .expect("first bytes arrive before the upstream finishes")
    .unwrap()
    .ok()
    .unwrap();
    assert!(!first.is_empty() && first.iter().all(|&b| b == b'x'));

    let missing = proxy.get(&target("/c7s/missing.mp4")).await;
    assert_eq!(missing.status, 502, "{}", missing.body);
}

// ---------------------------------------------------------------------------
// C9 - C14
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn c9_tiny_hostile_manifests_stay_bounded() {
    let origin = Origin::start().await;
    let proxy = Proxy::new();
    for (name, duration, segment_template) in [
        (
            "repeat",
            "PT2S",
            template(
                "media=\"s$Number$.m4s\"",
                "<S t=\"0\" d=\"1\" r=\"9000000000000000000\"/>",
            ),
        ),
        (
            "duration",
            "P99999999D",
            template("media=\"s$Number$.m4s\" duration=\"1\"", ""),
        ),
        (
            "width",
            "PT2S",
            template("media=\"s$Number%0100000d$.m4s\" duration=\"2\"", ""),
        ),
    ] {
        let body = format!("<Period>{}</Period>", video(&segment_template));
        let url = vod(&origin, &format!("/c9/{name}.mpd"), duration, &body).await;
        let playlist = proxy.playlist(&url, VIDEO, "").await;
        assert!(
            segments(&playlist).len() <= super::timeline::MAX_SEGMENTS,
            "{name}"
        );
    }

    // Many periods cannot multiply the per-timeline cap.
    let period = format!(
        "<Period duration=\"PT20000S\">{}</Period>",
        video(&template("media=\"s$Number$.m4s\" duration=\"1\"", ""))
    );
    origin.put("/c9/periods.mpd", mpd("", &period.repeat(20)));
    let playlist = proxy
        .playlist(&origin.url("/c9/periods.mpd"), VIDEO, "")
        .await;
    assert!(segments(&playlist).len() <= 50_000);
}

#[actix_web::test]
async fn c10_remux_to_ts_still_serves_valid_fmp4_hls() {
    let origin = Origin::start().await;
    let body = format!(
        "<Period>{}</Period>",
        video(&template(
            "media=\"s$Number$.m4s\" initialization=\"i.mp4\" duration=\"2\"",
            ""
        ))
    );
    let url = vod(&origin, "/c10/m.mpd", "PT2S", &body).await;
    origin.put("/c10/s1.m4s", b"segment".to_vec());
    let proxy = Proxy::with(|c| c.mpd.remux_to_ts = true);
    let playlist = proxy.playlist(&url, VIDEO, "").await;
    assert!(playlist.contains("#EXT-X-MAP:"));
    let segment = playlist
        .lines()
        .find(|l| param(l, "segment_url").is_some())
        .unwrap();
    assert!(segment.contains("/proxy/mpd/segment.m4s?"), "{segment}");
    let reply = proxy.get(segment).await;
    assert_eq!((reply.status, reply.body.as_str()), (200, "segment"));
    assert_eq!(reply.headers.get("content-type").unwrap(), "video/mp4");
}

#[actix_web::test]
async fn c11_manifest_options_reach_the_playlist() {
    let origin = Origin::start().await;
    let body = format!(
        "<Period><AdaptationSet id=\"a&amp;b\" mimeType=\"video/mp4\">\
         <Representation id=\"r+#\" bandwidth=\"100\">{}</Representation>\
         </AdaptationSet></Period>",
        template("media=\"s$Number$.m4s\" duration=\"2\"", "")
    );
    let url = vod(&origin, "/c11/m.mpd", "PT8S", &body).await;
    let proxy = Proxy::new();
    let encoded = crate::utils::base64_url::encode_url_to_base64(&url);
    let extra = "&skip=0-4&start_offset=3&r_x-extra=yes&x_headers=cache-control\
                 &h_referer=a&h_origin=b&h_user-agent=c";
    let master = proxy
        .get(&format!("/proxy/mpd/manifest.m3u8?d={encoded}{extra}"))
        .await;
    assert_eq!(master.status, 200, "{}", master.body);
    assert_eq!(master.headers.get("x-extra").unwrap(), "yes");
    assert!(master.headers.get("cache-control").is_none());
    let again = proxy
        .get(&format!("/proxy/mpd/manifest.m3u8?d={encoded}{extra}"))
        .await;
    assert_eq!(master.body, again.body, "child URLs keep a fixed order");

    let child = master.body.lines().find(|l| l.starts_with("http")).unwrap();
    assert_eq!(param(child, "profile_id").as_deref(), Some("a&b_r+#_100"));
    let playlist = proxy.get(child).await;
    assert_eq!(playlist.status, 200, "{}", playlist.body);
    assert_eq!(playlist.headers.get("x-extra").unwrap(), "yes");
    assert_eq!(segment_names(&playlist.body), ["s3.m4s", "s4.m4s"]);
    assert!(playlist.body.contains("#EXT-X-START:TIME-OFFSET=3.0"));
}

#[actix_web::test]
async fn c12_init_is_fetched_once_and_only_when_needed() {
    let origin = Origin::start().await;
    origin.put("/c12/i.mp4", b"INIT".to_vec());
    origin.put("/c12/s.m4s", b"SEG".to_vec());
    let proxy = Proxy::new();
    let target = format!(
        "/proxy/mpd/segment.mp4?init_url={}&segment_url={}",
        urlencoding::encode(&origin.url("/c12/i.mp4")),
        urlencoding::encode(&origin.url("/c12/s.m4s"))
    );
    assert_eq!(
        proxy.get(&format!("{target}&use_map=true")).await.body,
        "SEG"
    );
    assert_eq!(origin.hits("/c12/i.mp4"), 0);
    assert_eq!(proxy.get(&target).await.body, "INITSEG");
    assert_eq!(proxy.get(&target).await.body, "INITSEG");
    assert_eq!(origin.hits("/c12/i.mp4"), 1);
    proxy.get(&format!("{target}&h_referer=other")).await;
    assert_eq!(origin.hits("/c12/i.mp4"), 2);
}

#[actix_web::test]
async fn small_ranges_are_cut_out_when_the_origin_ignores_them() {
    let origin = Origin::start().await;
    origin.put("/ign/f.mp4", b"0123456789abcdef".to_vec());
    origin
        .state
        .lock()
        .unwrap()
        .ignore_range
        .insert("/ign/f.mp4".to_string());
    let proxy = Proxy::new();
    let url = origin.url("/ign/f.mp4");
    let url = urlencoding::encode(&url);
    let init = |range: &str| format!("/proxy/mpd/init?init_url={url}&init_range={range}");
    assert_eq!(proxy.get(&init("4-7")).await.body, "4567");
    // Past the end, and too far in to skip to: errors, never the wrong bytes.
    assert_eq!(proxy.get(&init("50-60")).await.status, 502);
    assert_eq!(proxy.get(&init("900000000-900000009")).await.status, 502);
    assert_eq!(proxy.get(&init("9-2")).await.status, 400);
}

#[actix_web::test]
async fn c13_bad_requests_get_the_right_status() {
    let origin = Origin::start().await;
    let body = format!(
        "<Period>{}</Period>",
        video(&template("media=\"s$Number$.m4s\" duration=\"2\"", ""))
    );
    let url = vod(&origin, "/c13/m.mpd", "PT2S", &body).await;
    let proxy = Proxy::new();
    let d = urlencoding::encode(&url);
    let kid = "11".repeat(16);
    let playlist = "/proxy/mpd/playlist";
    for (target, status) in [
        (format!("{playlist}?d={d}&profile_id=nope"), 404),
        (format!("{playlist}?profile_id={VIDEO}"), 400),
        ("/proxy/mpd/manifest.m3u8".to_string(), 400),
        (
            format!("{playlist}?d={d}&profile_id={VIDEO}&key_id={kid}&key=zz"),
            400,
        ),
        (
            format!("{playlist}?d={d}&profile_id={VIDEO}&key={kid}"),
            400,
        ),
    ] {
        let reply = proxy.get(&target).await;
        assert_eq!(reply.status, status, "{target}: {}", reply.body);
    }
}

#[actix_web::test]
async fn c14_live_depth_is_the_configured_one() {
    let origin = Origin::start().await;
    origin.put(
        "/c14/live.mpd",
        mpd(
            &format!(
                "type=\"dynamic\" availabilityStartTime=\"{}\"",
                zoneless_time(100)
            ),
            &format!(
                "<Period>{}</Period>",
                video(&template("media=\"s$Number$.m4s\" duration=\"2\"", ""))
            ),
        ),
    );
    let playlist = Proxy::with(|c| c.mpd.live_playlist_depth = 3)
        .playlist(&origin.url("/c14/live.mpd"), VIDEO, "")
        .await;
    assert_eq!(segments(&playlist).len(), 3);
}
