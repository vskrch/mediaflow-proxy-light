//! Second round of black-box acceptance tests: gaps found when reviewing the
//! "fix first" bugs.  Companion of `fix_first_regression.rs`; the helpers are
//! copied so that both files can be frozen independently.
//!
//! Run:  cargo test --test fix_first_review

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use mediaflow_proxy_light::auth::encryption::{EncryptionHandler, ProxyData};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Contains characters that need percent-encoding, so escaped leaks are caught.
const PASSWORD: &str = "s3cret+Pw/42&x";
const KID_HEX: &str = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0";
const KEY_HEX: &str = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf";
const REFERER: &str = "http://referer.example/page";
const OTHER_IP: &str = "203.0.113.77";

// ===========================================================================
// Mock upstream
// ===========================================================================

#[derive(Debug, Clone)]
struct Hit {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

impl Hit {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn path(&self) -> &str {
        self.target.split('?').next().unwrap()
    }
}

enum Reply {
    /// Finite resource; honours `Range` and `HEAD`.
    Full(u16, &'static str, Vec<u8>),
}

fn ok(body: impl Into<Vec<u8>>) -> Reply {
    Reply::Full(200, "application/octet-stream", body.into())
}

struct Mock {
    addr: SocketAddr,
    hits: Arc<Mutex<Vec<Hit>>>,
}

impl Mock {
    fn start(handler: impl Fn(&Hit) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(handler);
        let log = Arc::clone(&hits);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (handler, log) = (Arc::clone(&handler), Arc::clone(&log));
                std::thread::spawn(move || {
                    let _ = serve_connection(conn, &*handler, &log);
                });
            }
        });
        Self { addr, hits }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
    fn hits(&self) -> Vec<Hit> {
        self.hits.lock().unwrap().clone()
    }
}

fn serve_connection(
    mut conn: TcpStream,
    handler: &(dyn Fn(&Hit) -> Reply + Send + Sync),
    log: &Mutex<Vec<Hit>>,
) -> std::io::Result<()> {
    conn.set_nodelay(true)?;
    conn.set_read_timeout(Some(Duration::from_secs(90)))?;
    let mut buf = Vec::new();
    loop {
        // Requests from the proxy to this mock never carry a body.
        let end = loop {
            if let Some(p) = find(&buf, b"\r\n\r\n") {
                break p;
            }
            let mut tmp = [0u8; 4096];
            let n = conn.read(&mut tmp)?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        buf.drain(..end + 4);
        let mut lines = head.split("\r\n");
        let mut request_line = lines.next().unwrap_or("").split(' ');
        let hit = Hit {
            method: request_line.next().unwrap_or("").to_string(),
            target: request_line.next().unwrap_or("").to_string(),
            headers: lines
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                .collect(),
        };
        log.lock().unwrap().push(hit.clone());
        let is_head = hit.method == "HEAD";

        match handler(&hit) {
            Reply::Full(status, content_type, body) => {
                let total = body.len();
                let range = (status == 200)
                    .then(|| hit.header("range").and_then(|r| parse_range(r, total)))
                    .flatten();
                let (status, extra, slice) = match range {
                    Some((a, b)) => (
                        206,
                        format!("Content-Range: bytes {a}-{b}/{total}\r\n"),
                        &body[a..=b],
                    ),
                    None => (status, String::new(), &body[..]),
                };
                let mut out = format!(
                    "HTTP/1.1 {status} Mock\r\nContent-Type: {content_type}\r\n\
                     Accept-Ranges: bytes\r\n{extra}Content-Length: {}\r\n\r\n",
                    slice.len()
                )
                .into_bytes();
                if !is_head {
                    out.extend_from_slice(slice);
                }
                conn.write_all(&out)?;
            }
        }
    }
}

fn parse_range(value: &str, total: usize) -> Option<(usize, usize)> {
    let (a, b) = value.strip_prefix("bytes=")?.split_once('-')?;
    let last = total.checked_sub(1)?;
    let (start, end) = if a.is_empty() {
        (total.saturating_sub(b.parse().ok()?), last)
    } else if b.is_empty() {
        (a.parse().ok()?, last)
    } else {
        (a.parse().ok()?, b.parse::<usize>().ok()?.min(last))
    };
    (start <= end).then_some((start, end))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ===========================================================================
// Proxy process
// ===========================================================================

struct Proxy {
    child: Mutex<Child>,
    addr: SocketAddr,
    dir: tempfile::TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.kill();
    }
}

/// A free port never handed out twice within this test process, so parallel
/// tests cannot end up talking to each other's proxy.
fn free_port() -> u16 {
    static USED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    loop {
        let port = TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("allocate port")
            .port();
        if USED
            .get_or_init(Default::default)
            .lock()
            .unwrap()
            .insert(port)
        {
            return port;
        }
    }
}

impl Proxy {
    async fn start(password: &str) -> Self {
        for _ in 0..5 {
            let port = free_port();
            let dir = tempfile::tempdir().expect("tempdir");
            let log = |name: &str| std::fs::File::create(dir.path().join(name)).unwrap();
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_mediaflow-proxy-light"));
            for (name, _) in std::env::vars_os() {
                let n = name.to_string_lossy().to_uppercase();
                if n.starts_with("APP__")
                    || n.ends_with("_PROXY")
                    || ["CONFIG_PATH", "RUST_LOG", "RUST_BACKTRACE", "PORT"].contains(&n.as_str())
                {
                    cmd.env_remove(&name);
                }
            }
            cmd.current_dir(dir.path())
                .env("APP__SERVER__HOST", "127.0.0.1")
                .env("APP__SERVER__PORT", port.to_string())
                .env("APP__SERVER__WORKERS", "2")
                .env("APP__AUTH__API_PASSWORD", password)
                .env("APP__FORWARD__PUBLIC_IP", "9.9.9.9")
                .env("APP__PROXY__CONNECT_TIMEOUT", "2")
                .stdin(Stdio::null())
                .stdout(log("stdout"))
                .stderr(log("stderr"));
            let proxy = Self {
                child: Mutex::new(cmd.spawn().expect("spawn proxy binary")),
                addr: SocketAddr::from(([127, 0, 0, 1], port)),
                dir,
            };
            let http = client();
            let deadline = Instant::now() + Duration::from_secs(20);
            while Instant::now() < deadline && proxy.is_alive() {
                let up = http.get(proxy.url("/health")).send().await;
                if up.is_ok_and(|r| r.status() == 200) && proxy.is_alive() {
                    return proxy;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            eprintln!("proxy did not start: {}", proxy.stderr());
        }
        panic!("SETUP: proxy binary did not become healthy");
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
    fn is_alive(&self) -> bool {
        matches!(self.child.lock().unwrap().try_wait(), Ok(None))
    }
    fn kill(&self) {
        let mut child = self.child.lock().unwrap();
        let _ = child.kill();
        let _ = child.wait();
    }
    fn stderr(&self) -> String {
        let bytes = std::fs::read(self.dir.path().join("stderr")).unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    }
    /// Everything the process has printed so far.
    fn logs(&self) -> String {
        let bytes = std::fs::read(self.dir.path().join("stdout")).unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned() + &self.stderr()
    }
    fn panics(&self) -> Vec<String> {
        self.stderr()
            .lines()
            .filter(|l| l.contains("panicked at"))
            .map(str::to_string)
            .collect()
    }
    /// Resident memory of the proxy process in MiB, if it can be determined.
    fn rss_mib(&self) -> Option<u64> {
        let pid = self.child.lock().unwrap().id().to_string();
        let out = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
            .ok()?;
        let kib: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
        Some(kib / 1024)
    }
}

/// One HTTP client per test (connections belong to the test's runtime), so that
/// connections are reused instead of opening thousands of them.
fn client() -> reqwest::Client {
    static CLIENTS: OnceLock<Mutex<HashMap<tokio::runtime::Id, reqwest::Client>>> = OnceLock::new();
    CLIENTS
        .get_or_init(Default::default)
        .lock()
        .unwrap()
        .entry(tokio::runtime::Handle::current().id())
        .or_insert_with(|| {
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .connect_timeout(Duration::from_secs(2))
                // Well below the proxy's own keep-alive timeout.
                .pool_idle_timeout(Duration::from_secs(2))
                .build()
                .unwrap()
        })
        .clone()
}

/// Send a request, repeating it only while no TCP connection can be made: with
/// VPN or firewall extensions active, loopback handshakes get lost now and
/// then, which says nothing about the proxy.  Anything after connecting counts.
async fn send(request: reqwest::RequestBuilder) -> Result<reqwest::Response, reqwest::Error> {
    for _ in 0..7 {
        match request.try_clone().unwrap().send().await {
            Err(e) if e.is_connect() => continue,
            result => return result,
        }
    }
    request.send().await
}

struct Answer {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: Result<Vec<u8>, reqwest::Error>,
}

/// Send a request and read the whole response.  Lost handshakes between proxy
/// and mock upstream surface as 502 (or as a "Stream unavailable" playlist);
/// those are repeated a few times, so only persistent ones are reported.
async fn fetch(request: reqwest::RequestBuilder) -> Result<Answer, reqwest::Error> {
    let mut attempts = 0;
    loop {
        let resp = send(request.try_clone().unwrap()).await?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let body = resp.bytes().await.map(|b| b.to_vec());
        attempts += 1;
        let unreachable = status == 502
            || body
                .as_ref()
                .is_ok_and(|b| find(b, b"Stream unavailable").is_some());
        if !unreachable || attempts == 4 {
            return Ok(Answer {
                status,
                headers,
                body,
            });
        }
    }
}

/// Status + body; a dropped connection or timeout becomes `Err`.
async fn get(url: &str) -> Result<(u16, Vec<u8>), String> {
    let answer = fetch(client().get(url))
        .await
        .map_err(|e| format!("{e:?}"))?;
    let body = answer.body.map_err(|e| format!("body: {e:?}"))?;
    Ok((answer.status, body))
}

fn enc(s: &str) -> String {
    urlencoding::encode(s).into_owned()
}

#[track_caller]
fn assert_no_failures(failures: Vec<String>) {
    assert!(
        failures.is_empty(),
        "{} case(s) failed:\n  - {}",
        failures.len(),
        failures.join("\n  - ")
    );
}

// ===========================================================================
// Encrypted links
// ===========================================================================

/// Several headers, so that an unordered map shows up as unstable URLs.
fn link_headers() -> serde_json::Value {
    serde_json::json!({
        "referer": REFERER, "x-session": "abc", "x-one": "1", "x-two": "2", "x-three": "3",
    })
}

async fn generate_link(
    proxy: &Proxy,
    endpoint: &str,
    destination: &str,
    query_params: serde_json::Value,
    expiration: Option<u64>,
    ip: Option<&str>,
) -> String {
    let request = client()
        .post(proxy.url("/generate_url"))
        .json(&serde_json::json!({
            "mediaflow_proxy_url": proxy.url(""),
            "endpoint": endpoint,
            "destination_url": destination,
            "query_params": query_params,
            "request_headers": link_headers(),
            "expiration": expiration,
            "ip": ip,
            "api_password": PASSWORD,
        }));
    let resp = send(request).await.expect("POST /generate_url");
    assert_eq!(resp.status(), 200, "POST /generate_url");
    let body: serde_json::Value = resp.json().await.unwrap();
    let url = body["url"].as_str().expect("url in response").to_string();
    let original = open_token(&url).expect("SETUP: link is not encrypted");
    assert_eq!(original.exp.is_some(), expiration.is_some(), "SETUP exp");
    assert_eq!(original.ip.as_deref(), ip, "SETUP ip");
    url
}

/// The same token in `{endpoint}?token=…` form.
fn query_style(proxy: &Proxy, endpoint: &str, link: &str) -> String {
    proxy.url(&format!("{endpoint}?token={}", token_of(link).unwrap()))
}

/// Token of a `/_token_{t}/…` or `…?token={t}` link.
fn token_of(url: &str) -> Option<String> {
    if let Some((_, rest)) = url.split_once("/_token_") {
        return Some(rest.split(['/', '?']).next().unwrap().to_string());
    }
    url.split_once('?')?
        .1
        .split('&')
        .find_map(|p| p.strip_prefix("token="))
        .map(|t| urlencoding::decode(t).unwrap().into_owned())
}

fn open_token(url: &str) -> Result<ProxyData, String> {
    let token = token_of(url).ok_or("link carries no encrypted token")?;
    EncryptionHandler::new(PASSWORD.as_bytes())
        .unwrap()
        .decrypt(&token, Some("127.0.0.1"))
        .map_err(|e| format!("token does not decrypt: {e}"))
}

/// Looks for `secrets` in plain, percent-encoded and base64 form.
fn find_leak(text: &str, secrets: &[&str]) -> Option<String> {
    let mut views = vec![text.to_string()];
    for _ in 0..2 {
        let decoded = urlencoding::decode_binary(views.last().unwrap().as_bytes()).into_owned();
        views.push(String::from_utf8_lossy(&decoded).into_owned());
    }
    let runs: Vec<String> = views
        .iter()
        .flat_map(|v| v.split(|c: char| !(c.is_ascii_alphanumeric() || "-_+/".contains(c))))
        .filter(|run| run.len() >= 8)
        .filter_map(|run| {
            let run = run.replace('+', "-").replace('/', "_");
            let usable = run.len() - usize::from(run.len() % 4 == 1);
            URL_SAFE_NO_PAD.decode(&run[..usable]).ok()
        })
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .collect();
    views.extend(runs);
    for view in &views {
        let lower = view.to_lowercase();
        for secret in secrets {
            if view.contains(secret) || lower.contains(&secret.to_lowercase()) {
                return Some(format!("{secret:?} is readable in {text:?}"));
            }
        }
    }
    None
}

/// Every URL in a playlist: `URI="…"` attributes and plain lines.
fn playlist_links(playlist: &str) -> Vec<String> {
    playlist
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.starts_with('#') {
                let (_, rest) = line.split_once("URI=\"")?;
                Some(rest.split('"').next().unwrap().to_string())
            } else {
                (!line.is_empty()).then(|| line.to_string())
            }
        })
        .collect()
}

// ===========================================================================
// Playing a playlist
// ===========================================================================

#[derive(Default)]
struct Walk {
    /// Text and headers of every playlist returned.
    playlists: Vec<String>,
    /// Every link found in those playlists, in order.
    links: Vec<String>,
    /// Bodies of everything that is not a playlist, sorted.
    media: Vec<String>,
}

/// Fetch `start` and everything reachable from it, like a player would.
/// Links that do not work are added to `failures`.
async fn walk(proxy: &Proxy, start: &str, failures: &mut Vec<String>) -> Walk {
    let http = client();
    let mut walk = Walk::default();
    let mut queue = VecDeque::from([start.to_string()]);
    while let Some(url) = queue.pop_front() {
        if !url.starts_with(&proxy.url("/")) {
            failures.push(format!("link does not go through the proxy: {url}"));
            continue;
        }
        let answer = match fetch(http.get(&url)).await {
            Ok(answer) => answer,
            Err(e) => {
                failures.push(format!("{url}: {e:?}"));
                continue;
            }
        };
        let status = answer.status;
        let headers = format!("{:?}", answer.headers);
        let body = answer.body.unwrap_or_default();
        let text = String::from_utf8_lossy(&body).into_owned();
        if status != 200 {
            failures.push(format!("status {status} ({text}) for {url}"));
        } else if text.starts_with("#EXTM3U") {
            for link in playlist_links(&text) {
                if !walk.links.contains(&link) {
                    queue.push_back(link.clone());
                    walk.links.push(link);
                }
            }
            walk.playlists.extend([text, headers]);
        } else {
            walk.media.push(text);
        }
    }
    walk.media.sort();
    walk
}

/// Every child must be a token with exactly these restrictions, and nothing
/// the caller receives may reveal the password.
fn check_children(walk: &Walk, exp: Option<u64>, ip: Option<&str>, failures: &mut Vec<String>) {
    for text in walk.playlists.iter().chain(&walk.links) {
        if let Some(leak) = find_leak(text, &[PASSWORD, "api_password="]) {
            failures.push(leak);
        }
    }
    for link in &walk.links {
        match open_token(link) {
            Err(e) => failures.push(format!("{e}: {link}")),
            Ok(child) if (child.exp, child.ip.as_deref()) != (exp, ip) => {
                failures.push(format!(
                    "child of a link with exp={exp:?} ip={ip:?} has exp={:?} ip={:?}: {link}",
                    child.exp, child.ip
                ));
            }
            Ok(_) => {}
        }
    }
}

async fn status_from(url: &str, forwarded_for: Option<&str>) -> Result<u16, String> {
    let mut request = client().get(url);
    if let Some(ip) = forwarded_for {
        request = request.header("X-Forwarded-For", ip);
    }
    let answer = fetch(request).await.map_err(|e| format!("{e:?}"))?;
    Ok(answer.status)
}

/// From another client address, `original` and all its children are refused.
async fn check_refused_elsewhere(original: &str, links: &[String], failures: &mut Vec<String>) {
    for link in std::iter::once(original).chain(links.iter().map(String::as_str)) {
        let status = status_from(link, Some(OTHER_IP)).await;
        if status != Ok(401) {
            failures.push(format!("{status:?} for another client IP: {link}"));
        }
    }
}

/// Wait until `original` has expired; all its children must then be refused.
async fn check_refused_after_expiry(original: &str, links: &[String], failures: &mut Vec<String>) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while status_from(original, None).await != Ok(401) {
        assert!(Instant::now() < deadline, "SETUP: the link never expires");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for link in links {
        let status = status_from(link, None).await;
        if status != Ok(401) {
            failures.push(format!("{status:?} after expiry: {link}"));
        }
    }
}

// ===========================================================================
// HLS / DASH origin
// ===========================================================================

const MASTER: &str = r#"#EXTM3U
#EXT-X-VERSION:6
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="aud",NAME="English",LANGUAGE="en",DEFAULT=YES,AUTOSELECT=YES,URI="audio.m3u8"
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="aud",NAME="French",LANGUAGE="fr",DEFAULT=NO,AUTOSELECT=YES,FORCED=NO,URI="audio-fr.m3u8"
#EXT-X-STREAM-INF:BANDWIDTH=1000000,RESOLUTION=1280x720,CODECS="avc1.64001f,mp4a.40.2",AUDIO="aud"
video.m3u8
"#;

/// `audio.m3u8` → key `audio-key.bin`, init `audio-init.mp4`, `audio-1.m4s` …
fn media_playlist(name: &str) -> String {
    format!(
        r#"#EXTM3U
#EXT-X-VERSION:6
#EXT-X-TARGETDURATION:4
#EXT-X-MEDIA-SEQUENCE:1
#EXT-X-KEY:METHOD=AES-128,URI="{name}-key.bin",IV=0x00000000000000000000000000000001
#EXT-X-MAP:URI="{name}-init.mp4"
#EXTINF:4.0,
{name}-1.m4s
#EXTINF:4.0,
{name}-2.m4s
#EXT-X-ENDLIST
"#
    )
}

/// IPTV-style list, which the proxy rewrites with different code.
const IPTV: &str = "#EXTM3U\n#EXTINF:-1 tvg-id=\"1\" group-title=\"News\",One\niptv-1.ts\n#EXTINF:-1 tvg-id=\"2\" group-title=\"News\",Two\nvideo.m3u8\n";

const DASH: &str = r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" mediaPresentationDuration="PT8S">
 <Period>
  <AdaptationSet id="1" mimeType="video/mp4">
   <SegmentTemplate initialization="dash-init.mp4" media="dash-$Number$.m4s" startNumber="1" timescale="1" duration="4"/>
   <Representation id="v" bandwidth="1000000" width="1280" height="720" codecs="avc1.64001f"/>
  </AdaptationSet>
 </Period>
</MPD>"#;

fn body_of(path: &str) -> String {
    format!("body of {path}")
}

fn bodies(names: &[&str]) -> Vec<String> {
    let mut all: Vec<String> = names.iter().map(|n| body_of(n)).collect();
    all.sort();
    all
}

fn track_media(name: &str) -> Vec<String> {
    ["key.bin", "init.mp4", "1.m4s", "2.m4s"]
        .iter()
        .map(|n| body_of(&format!("{name}-{n}")))
        .collect()
}

fn master_media() -> Vec<String> {
    let mut all = ["audio", "audio-fr", "video"].map(track_media).concat();
    all.sort();
    all
}

fn forbidden() -> Reply {
    Reply::Full(403, "text/plain", b"required header missing".to_vec())
}

fn media_file(name: &str) -> Reply {
    match name {
        "master.m3u8" => ok(MASTER),
        "iptv.m3u8" => ok(IPTV),
        "vod.mpd" => ok(DASH),
        n if n.ends_with(".m3u8") => ok(media_playlist(n.trim_end_matches(".m3u8"))),
        n => ok(body_of(n)),
    }
}

/// Origin that insists on the headers configured in the link, on all files.
fn hls_origin() -> Mock {
    Mock::start(|hit| {
        let host = hit.header("host").unwrap();
        let name = hit.path().trim_start_matches('/');
        if name == "watch" {
            return ok(format!("player({{source: 'http://{host}/master.m3u8'}})"));
        }
        // The LiveTV extractor replaces the Referer with the page's origin.
        let page = format!("http://{host}/");
        let referer_ok = hit
            .header("referer")
            .is_some_and(|r| r == REFERER || r == page);
        if !referer_ok || hit.header("x-session") != Some("abc") {
            return forbidden();
        }
        media_file(name)
    })
}

// ===========================================================================
// MP4 fixtures
// ===========================================================================

fn mp4_box(tag: &[u8; 4], parts: &[&[u8]]) -> Vec<u8> {
    let payload = parts.concat();
    let mut out = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
    out.extend_from_slice(tag);
    out.extend(payload);
    out
}

fn tkhd() -> Vec<u8> {
    let mut data = vec![0u8; 84];
    data[12..16].copy_from_slice(&1u32.to_be_bytes()); // track id 1
    mp4_box(b"tkhd", &[&data])
}

/// ftyp + moov with one encrypted avc1 track, `tkhd` given as raw bytes.
fn init_segment_with(scheme: &[u8; 4], iv_size: u8, tkhd: &[u8]) -> Vec<u8> {
    let kid = hex::decode(KID_HEX).unwrap();
    let tenc = [&[1, 0, 0, 0, 0, 0x19, 1, iv_size], &kid[..]].concat();
    init_segment_with_tenc(scheme, tkhd, &tenc)
}

fn init_segment_with_tenc(scheme: &[u8; 4], tkhd: &[u8], tenc: &[u8]) -> Vec<u8> {
    let sinf = mp4_box(
        b"sinf",
        &[
            &mp4_box(b"frma", &[b"avc1"]),
            &mp4_box(b"schm", &[&[0; 4], scheme, &[0, 1, 0, 0]]),
            &mp4_box(b"schi", &[&mp4_box(b"tenc", &[tenc])]),
        ],
    );
    let entry = mp4_box(b"encv", &[&[0u8; 78], &sinf]);
    let stsd = mp4_box(b"stsd", &[&[0, 0, 0, 0, 0, 0, 0, 1], &entry]);
    let stbl = mp4_box(b"stbl", &[&stsd]);
    let mdia = mp4_box(b"mdia", &[&mp4_box(b"minf", &[&stbl])]);
    let moov = mp4_box(b"moov", &[&mp4_box(b"trak", &[tkhd, &mdia])]);
    [mp4_box(b"ftyp", &[b"iso6\0\0\0\0iso6"]), moov].concat()
}

fn full_box_u32(tag: &[u8; 4], words: &[u32]) -> Vec<u8> {
    let data: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    mp4_box(tag, &[&data])
}

fn segment_from(tfhd: &[u8], trun: &[u8], senc: &[u8], mdat: &[u8]) -> Vec<u8> {
    let traf = mp4_box(b"traf", &[tfhd, trun, senc]);
    let moof = mp4_box(b"moof", &[&full_box_u32(b"mfhd", &[0, 1]), &traf]);
    [moof, mp4_box(b"mdat", &[mdat])].concat()
}

const SAMPLE: usize = 40;
const CLEAR: usize = 6;

fn sample_iv(i: usize, iv_size: usize) -> Vec<u8> {
    vec![0xA0 + i as u8; iv_size]
}

/// One moof+mdat whose samples are CENC (AES-CTR) encrypted, each with a
/// 6-byte clear prefix.  `plain.len()` must be a multiple of `SAMPLE`.
/// `sizes_in_trun == false` leaves the size to tfhd's default_sample_size.
fn cenc_segment(plain: &[u8], iv_size: usize, sizes_in_trun: bool) -> Vec<u8> {
    use ctr::cipher::{KeyIvInit, StreamCipher};
    let key = hex::decode(KEY_HEX).unwrap();
    let count = plain.len() / SAMPLE;
    let mut senc = vec![0, 0, 0, 2];
    senc.extend((count as u32).to_be_bytes());
    let mut mdat = Vec::new();
    for (i, sample) in plain.chunks(SAMPLE).enumerate() {
        let iv = sample_iv(i, iv_size);
        senc.extend_from_slice(&iv);
        senc.extend(1u16.to_be_bytes());
        senc.extend((CLEAR as u16).to_be_bytes());
        senc.extend(((SAMPLE - CLEAR) as u32).to_be_bytes());
        let mut full_iv = [0u8; 16];
        full_iv[..iv_size].copy_from_slice(&iv);
        let mut data = sample.to_vec();
        ctr::Ctr128BE::<aes::Aes128>::new_from_slices(&key, &full_iv)
            .unwrap()
            .apply_keystream(&mut data[CLEAR..]);
        mdat.extend(data);
    }
    let mut trun = vec![if sizes_in_trun { 0x201 } else { 0x001 }, count as u32, 0];
    let mut tfhd = vec![0, 1];
    if sizes_in_trun {
        trun.extend(vec![SAMPLE as u32; count]);
    } else {
        tfhd = vec![0x10, 1, SAMPLE as u32];
    }
    segment_from(
        &full_box_u32(b"tfhd", &tfhd),
        &full_box_u32(b"trun", &trun),
        &mp4_box(b"senc", &[&senc]),
        &mdat,
    )
}

/// Recognisable two-sample payload unique to `name`.
fn plaintext(name: &str) -> Vec<u8> {
    format!("plain:{name}:")
        .bytes()
        .cycle()
        .take(2 * SAMPLE)
        .collect()
}

/// Payload of the first top-level box `tag`.
fn top_level_box(data: &[u8], tag: &[u8; 4]) -> Option<Vec<u8>> {
    let mut pos = 0;
    while pos + 8 <= data.len() {
        let size = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        if size < 8 || pos + size > data.len() {
            return None;
        }
        if &data[pos + 4..pos + 8] == tag {
            return Some(data[pos + 8..pos + size].to_vec());
        }
        pos += size;
    }
    None
}

fn drm_query(origin: &Mock, init: &str, segment: &str, extra: &str) -> String {
    format!(
        "init_url={}&segment_url={}&mime_type=video%2Fmp4&key_id={KID_HEX}&key={KEY_HEX}{extra}",
        enc(&origin.url(init)),
        enc(&origin.url(segment)),
    )
}

/// Both buffered variants plus the streaming (byte range) variant.
const SEGMENT_MODES: &[&str] = &["&use_map=true", "&use_map=false", "&segment_range=0-"];

/// A response must arrive and the proxy must not panic while producing it.
/// For byte-range requests the body is streamed, so only headers are required.
async fn probe(proxy: &Proxy, target: &str) -> Result<u16, String> {
    let before = proxy.panics().len();
    let result = fetch(client().get(proxy.url(target))).await;
    if let Some(panic) = proxy.panics().get(before) {
        return Err(format!("proxy {panic}"));
    }
    if !proxy.is_alive() {
        return Err("proxy process died".to_string());
    }
    let answer = result.map_err(|e| format!("no HTTP response: {e:?}"))?;
    match answer.body {
        Err(e) if e.is_timeout() || !target.contains("segment_range=") => {
            Err(format!("body incomplete: {e:?}"))
        }
        _ => Ok(answer.status),
    }
}

// ===========================================================================
// 1 — HLS children inherit expiry and IP restriction
// ===========================================================================

const HLS: &str = "/proxy/hls/manifest.m3u8";

#[tokio::test(flavor = "multi_thread")]
async fn review1_hls_children_inherit_restrictions_and_are_stable() {
    let origin = hls_origin();
    let proxy = Proxy::start(PASSWORD).await;
    let mut failures = Vec::new();
    let mut iptv_media = track_media("video");
    iptv_media.push(body_of("iptv-1.ts"));
    iptv_media.sort();

    for (path, media, link_count) in [
        ("/master.m3u8", master_media(), 3 + 3 * 4),
        ("/iptv.m3u8", iptv_media, 2 + 4),
    ] {
        for (expiration, ip) in [
            (Some(3600), Some("127.0.0.1")),
            (Some(3600), None),
            (None, Some("127.0.0.1")),
            (None, None),
        ] {
            let link = generate_link(
                &proxy,
                HLS,
                &origin.url(path),
                serde_json::json!({}),
                expiration,
                ip,
            )
            .await;
            let exp = open_token(&link).unwrap().exp;
            for start in [link.clone(), query_style(&proxy, HLS, &link)] {
                let first = walk(&proxy, &start, &mut failures).await;
                assert_eq!(first.links.len(), link_count, "{:#?}", first.links);
                assert_eq!(first.media, media, "{path}: wrong content");
                check_children(&first, exp, ip, &mut failures);
                let second = walk(&proxy, &start, &mut failures).await;
                if second.links != first.links {
                    failures.push(format!("{path}: child URLs change between two fetches"));
                }
                if ip.is_some() {
                    check_refused_elsewhere(&start, &first.links, &mut failures).await;
                }
            }
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn review1_hls_children_expire_with_the_original_link() {
    let origin = hls_origin();
    let proxy = Proxy::start(PASSWORD).await;
    let mut failures = Vec::new();
    let link = generate_link(
        &proxy,
        HLS,
        &origin.url("/master.m3u8"),
        serde_json::json!({}),
        Some(8),
        None,
    )
    .await;
    let played = walk(&proxy, &link, &mut failures).await;
    assert_eq!(played.media, master_media());
    check_refused_after_expiry(&link, &played.links, &mut failures).await;
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn review1_extractor_redirect_and_its_hls_children_inherit_restrictions() {
    let origin = hls_origin();
    let proxy = Proxy::start(PASSWORD).await;
    let mut failures = Vec::new();
    let link = generate_link(
        &proxy,
        "/extractor/video",
        &origin.url("/watch"),
        serde_json::json!({"host": "LiveTV", "redirect_stream": "true"}),
        Some(8),
        Some("127.0.0.1"),
    )
    .await;
    let exp = open_token(&link).unwrap().exp;

    let mut locations = Vec::new();
    for _ in 0..2 {
        let answer = fetch(client().get(&link)).await.unwrap();
        assert_eq!(answer.status, 302, "extractor did not redirect");
        locations.push(answer.headers["location"].to_str().unwrap().to_string());
    }
    let mut played = walk(&proxy, &locations[0], &mut failures).await;
    assert_eq!(
        played.media,
        master_media(),
        "wrong content behind the redirect"
    );
    played.links.insert(0, locations[0].clone());
    check_children(&played, exp, Some("127.0.0.1"), &mut failures);
    if locations[0] != locations[1] {
        failures.push("redirect target changes between two requests".to_string());
    }
    check_refused_elsewhere(&link, &played.links, &mut failures).await;
    check_refused_after_expiry(&link, &played.links, &mut failures).await;
    assert_no_failures(failures);
}

fn plain_hls_url(proxy: &Proxy, origin: &Mock, auth: &str) -> String {
    let mut url = format!("{HLS}?d={}{auth}", enc(&origin.url("/master.m3u8")));
    for (name, value) in link_headers().as_object().unwrap() {
        url.push_str(&format!("&h_{name}={}", enc(value.as_str().unwrap())));
    }
    proxy.url(&url)
}

#[tokio::test(flavor = "multi_thread")]
async fn guard1_hls_links_stay_plain_without_a_server_password() {
    let origin = hls_origin();
    let proxy = Proxy::start("").await;
    let mut failures = Vec::new();
    let played = walk(&proxy, &plain_hls_url(&proxy, &origin, ""), &mut failures).await;
    assert_no_failures(failures);
    assert_eq!(played.media, master_media());
    assert_eq!(played.links.len(), 15);
    for link in &played.links {
        assert_eq!(token_of(link), None, "token in no-password mode: {link}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn review1_child_urls_are_stable_for_direct_access_too() {
    let origin = hls_origin();
    let mut failures = Vec::new();
    for password in ["", PASSWORD] {
        let proxy = Proxy::start(password).await;
        let auth = if password.is_empty() {
            String::new()
        } else {
            format!("&api_password={}", enc(password))
        };
        let url = plain_hls_url(&proxy, &origin, &auth);
        let first = walk(&proxy, &url, &mut failures).await;
        let second = walk(&proxy, &url, &mut failures).await;
        assert_eq!(first.media, master_media());
        if first.links != second.links {
            failures.push(format!(
                "password {password:?}: child URLs change between two fetches, e.g.\n    {}\n    {}",
                first.links[0], second.links[0]
            ));
        }
        if !password.is_empty() {
            check_children(&first, None, None, &mut failures);
        }
    }
    assert_no_failures(failures);
}

// ===========================================================================
// 2 — playlist builder children
// ===========================================================================

/// Channel list whose entries each need the headers announced before them.
fn channel_origin() -> Mock {
    Mock::start(|hit| {
        let host = hit.header("host").unwrap();
        let name = hit.path().trim_start_matches('/');
        let has = |header: &str, value: &str| hit.header(header) == Some(value);
        let allowed = match name {
            "list.m3u" => {
                return ok(format!(
                    "#EXTM3U\n\
                     #EXTINF:-1 group-title=\"A\",Hls\n\
                     #EXTVLCOPT:http-user-agent=Player/1\n\
                     #EXTVLCOPT:http-header=X-Vlc: vlc\n\
                     http://{host}/channel.m3u8\n\
                     #EXTINF:-1 group-title=\"A\",Dash\n\
                     #EXTHTTP:{{\"Cookie\":\"id=1; b=2\",\"Referer\":\"{REFERER}\"}}\n\
                     http://{host}/vod.mpd\n\
                     #EXTINF:-1 group-title=\"A\",Stream\n\
                     #EXTVLCOPT:http-user-agent=Player/2\n\
                     http://{host}/stream.ts\n\
                     #EXTINF:-1 group-title=\"A\",No headers\n\
                     http://{host}/plain.ts\n"
                ));
            }
            "stream.ts" => has("user-agent", "Player/2"),
            "plain.ts" => {
                hit.header("cookie").is_none()
                    && hit.header("x-vlc").is_none()
                    && !hit
                        .header("user-agent")
                        .unwrap_or("")
                        .starts_with("Player/")
            }
            n if n.starts_with("channel") => has("user-agent", "Player/1") && has("x-vlc", "vlc"),
            _ => has("cookie", "id=1; b=2") && has("referer", REFERER),
        };
        if allowed {
            media_file(name)
        } else {
            forbidden()
        }
    })
}

fn channel_media() -> Vec<String> {
    let mut all = track_media("channel");
    all.extend(bodies(&[
        "dash-init.mp4",
        "dash-1.m4s",
        "dash-2.m4s",
        "stream.ts",
        "plain.ts",
    ]));
    all.sort();
    all
}

const BUILDER: &str = "/playlist/builder";

/// Same assertions for every way of calling the builder.
async fn check_builder(
    proxy: &Proxy,
    start: &str,
    exp: Option<u64>,
    ip: Option<&str>,
    failures: &mut Vec<String>,
) -> Vec<String> {
    let mut found = Vec::new();
    let first = walk(proxy, start, &mut found).await;
    if first.media != channel_media() {
        found.push(format!("wrong content: {:?}", first.media));
    }
    check_children(&first, exp, ip, &mut found);
    let second = walk(proxy, start, &mut Vec::new()).await;
    if second.links != first.links {
        found.push("child URLs change between two fetches".to_string());
    }
    failures.extend(found.into_iter().map(|f| format!("[{start:.60}…] {f}")));
    first.links
}

#[tokio::test(flavor = "multi_thread")]
async fn review2_playlist_builder_through_token_link() {
    let origin = channel_origin();
    let proxy = Proxy::start(PASSWORD).await;
    let list = origin.url("/list.m3u");
    let mut failures = Vec::new();
    // The list may be the destination of the link or its `url` parameter.
    for (destination, params) in [
        (list.as_str(), serde_json::json!({})),
        ("", serde_json::json!({"url": list})),
    ] {
        for (expiration, ip) in [(Some(3600), Some("127.0.0.1")), (None, None)] {
            let link =
                generate_link(&proxy, BUILDER, destination, params.clone(), expiration, ip).await;
            let exp = open_token(&link).unwrap().exp;
            for start in [link.clone(), query_style(&proxy, BUILDER, &link)] {
                let links = check_builder(&proxy, &start, exp, ip, &mut failures).await;
                if ip.is_some() {
                    check_refused_elsewhere(&start, &links, &mut failures).await;
                }
            }
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn review2_playlist_builder_children_expire_with_the_link() {
    let origin = channel_origin();
    let proxy = Proxy::start(PASSWORD).await;
    let mut failures = Vec::new();
    let link = generate_link(
        &proxy,
        BUILDER,
        &origin.url("/list.m3u"),
        serde_json::json!({}),
        Some(8),
        None,
    )
    .await;
    let exp = open_token(&link).unwrap().exp;
    let links = check_builder(&proxy, &link, exp, None, &mut failures).await;
    check_refused_after_expiry(&link, &links, &mut failures).await;
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn review2_playlist_builder_with_password_does_not_embed_it() {
    let origin = channel_origin();
    let proxy = Proxy::start(PASSWORD).await;
    let mut failures = Vec::new();
    let start = proxy.url(&format!(
        "{BUILDER}?url={}&api_password={}",
        enc(&origin.url("/list.m3u")),
        enc(PASSWORD)
    ));
    check_builder(&proxy, &start, None, None, &mut failures).await;
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn guard2_playlist_builder_links_stay_plain_without_a_server_password() {
    let origin = channel_origin();
    let proxy = Proxy::start("").await;
    let mut failures = Vec::new();
    let start = proxy.url(&format!("{BUILDER}?url={}", enc(&origin.url("/list.m3u"))));
    let played = walk(&proxy, &start, &mut failures).await;
    assert_no_failures(failures);
    assert_eq!(played.media, channel_media());
    for link in &played.links {
        assert_eq!(token_of(link), None, "token in no-password mode: {link}");
    }
}

// ===========================================================================
// 3 — memory and stack use of the MP4 decrypter
// ===========================================================================

const GROWTH_LIMIT_MIB: u64 = 150;

/// cbcs init whose samples use one constant IV, so senc has no per-sample data.
fn constant_iv_init() -> Vec<u8> {
    let mut tenc = vec![1, 0, 0, 0, 0, 0x19, 1, 0];
    tenc.extend(hex::decode(KID_HEX).unwrap());
    tenc.push(16);
    tenc.extend([7; 16]);
    init_segment_with_tenc(b"cbcs", &tkhd(), &tenc)
}

/// Send one request and watch the proxy's memory meanwhile.  If it grows past
/// the limit it is killed right away, to protect the machine.
async fn expect_small_growth(proxy: &Arc<Proxy>, target: &str) -> Result<(), String> {
    // Also opens the connection used below, so that time counts for the proxy.
    get(&proxy.url("/health")).await?;
    let baseline = proxy
        .rss_mib()
        .ok_or("cannot read the proxy's memory use")?;
    let done = Arc::new(AtomicBool::new(false));
    let growth = Arc::new(AtomicU64::new(0));
    let watchdog = {
        let (proxy, done, growth) = (proxy.clone(), done.clone(), growth.clone());
        std::thread::spawn(move || loop {
            let last_round = done.load(Ordering::SeqCst);
            let now = proxy.rss_mib().unwrap_or(0).saturating_sub(baseline);
            growth.fetch_max(now, Ordering::SeqCst);
            if now > GROWTH_LIMIT_MIB {
                return proxy.kill();
            }
            if last_round {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        })
    };
    let result = probe(proxy, target).await;
    done.store(true, Ordering::SeqCst);
    watchdog.join().unwrap();

    let growth = growth.load(Ordering::SeqCst);
    if growth > GROWTH_LIMIT_MIB {
        return Err(format!("memory grew by more than {growth} MiB"));
    }
    result?;
    match get(&proxy.url("/health")).await {
        Ok((200, _)) => Ok(()),
        other => Err(format!("server unhealthy afterwards: {other:?}")),
    }
}

/// Run all segments through the proxy, replacing it whenever it broke.
async fn check_segments(init: Vec<u8>, segments: Vec<(String, Vec<u8>)>) {
    let files: Vec<Vec<u8>> = segments.iter().map(|s| s.1.clone()).collect();
    let origin = Mock::start(move |hit| match hit.path().strip_prefix("/s/") {
        Some(i) => ok(files[i.parse::<usize>().unwrap()].clone()),
        None => ok(init.clone()),
    });
    let mut failures = Vec::new();
    let mut proxy = Arc::new(Proxy::start("").await);
    for (i, (name, _)) in segments.iter().enumerate() {
        for mode in ["&use_map=true", "&segment_range=0-"] {
            let query = drm_query(&origin, "/init", &format!("/s/{i}"), mode);
            let target = format!("/proxy/mpd/segment.mp4?{query}");
            if let Err(e) = expect_small_growth(&proxy, &target).await {
                failures.push(format!("{name}{mode}: {e}"));
                proxy.kill();
                proxy = Arc::new(Proxy::start("").await);
            }
        }
    }
    assert_no_failures(failures);
}

/// traf with a senc claiming u32::MAX samples.
fn greedy_traf(default_size: u32, trun: &[u32]) -> Vec<u8> {
    mp4_box(
        b"traf",
        &[
            &full_box_u32(b"tfhd", &[0x10, 1, default_size]),
            &full_box_u32(b"trun", trun),
            &full_box_u32(b"senc", &[0, u32::MAX]),
        ],
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn review3_many_trafs_with_absurd_sample_counts_stay_cheap() {
    let mut segments = Vec::new();
    for count in [80, 200] {
        for (name, traf, mdat) in [
            ("one real sample", greedy_traf(0, &[0x201, 1, 0, 64]), 64),
            ("no sizes anywhere", greedy_traf(0, &[0, u32::MAX]), 64),
            // One-byte samples: every traf could claim the whole mdat.
            (
                "one-byte samples",
                greedy_traf(1, &[0, u32::MAX]),
                64 * 1024,
            ),
        ] {
            let moof = mp4_box(
                b"moof",
                &[&full_box_u32(b"mfhd", &[0, 1]), &traf.repeat(count)],
            );
            let segment = [moof, mp4_box(b"mdat", &[&vec![0x55; mdat]])].concat();
            segments.push((format!("{count} trafs, {name}"), segment));
        }
    }
    check_segments(constant_iv_init(), segments).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn review3_many_fragments_with_absurd_sample_counts_stay_cheap() {
    let moof = mp4_box(
        b"moof",
        &[
            &full_box_u32(b"mfhd", &[0, 1]),
            &greedy_traf(0, &[0x201, 1, 0, 64]),
        ],
    );
    let pair = [moof, mp4_box(b"mdat", &[&[0x55; 64]])].concat();
    let segments = [2, 1000]
        .map(|n| (format!("{n} moof/mdat pairs"), pair.repeat(n)))
        .to_vec();
    check_segments(constant_iv_init(), segments).await;
}

/// `levels` boxes inside each other, tags taken from `tags` in turn.
fn nested(tags: &[&[u8; 4]], levels: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for level in 0..levels {
        out.extend(((8 * (levels - level)) as u32).to_be_bytes());
        out.extend(tags[level % tags.len()]);
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn guard3_deeply_nested_boxes_do_not_crash() {
    let chains: &[&[&[u8; 4]]] = &[
        &[b"moov"],
        &[b"moof"],
        &[b"moof", b"traf"],
        &[b"moov", b"trak", b"mdia", b"minf", b"stbl"],
        &[b"moov", b"sinf", b"schi"],
        &[b"mdat"],
    ];
    let segments: Vec<(String, Vec<u8>)> = chains
        .iter()
        .map(|tags| {
            let first = String::from_utf8_lossy(tags[tags.len() - 1]);
            (format!("5000 levels of {first}"), nested(tags, 5000))
        })
        .collect();
    check_segments(init_segment_with(b"cenc", 8, &tkhd()), segments.clone()).await;

    // The same bytes as init segment.
    let files: Vec<Vec<u8>> = segments.into_iter().map(|s| s.1).collect();
    let count = files.len();
    let origin = Mock::start(move |hit| {
        let index = hit.path().trim_start_matches("/i/").parse::<usize>();
        ok(files[index.unwrap()].clone())
    });
    let proxy = Proxy::start("").await;
    for i in 0..count {
        let query = drm_query(&origin, &format!("/i/{i}"), &format!("/i/{i}"), "");
        let result = probe(&proxy, &format!("/proxy/mpd/init.mp4?{query}")).await;
        assert!(result.is_ok(), "nested init {i}: {result:?}");
    }
}

/// All mdat payloads of a segment, in order.
fn mdats(data: &[u8]) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    let mut rest = data;
    while let Some(payload) = top_level_box(rest, b"mdat") {
        let end = find(rest, &[&b"mdat"[..], &payload[..]].concat()).unwrap() + 4 + payload.len();
        found.push(payload);
        rest = &rest[end..];
    }
    found
}

/// The (single) traf and mdat payload of a segment built by `cenc_segment`.
fn traf_and_mdat(segment: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let moof = top_level_box(segment, b"moof").unwrap();
    let traf = top_level_box(&moof, b"traf").unwrap();
    (
        mp4_box(b"traf", &[&traf]),
        top_level_box(segment, b"mdat").unwrap(),
    )
}

/// One fragment with several trafs, each on its own track and mdat range.
fn multi_traf_segment(plain: &[Vec<u8>]) -> Vec<u8> {
    let (mut trafs, mut data) = (Vec::new(), Vec::new());
    for (i, samples) in plain.iter().enumerate() {
        let (mut traf, mdat) = traf_and_mdat(&cenc_segment(samples, 8, true));
        let track = find(&traf, b"tfhd").unwrap() + 8;
        traf[track..track + 4].copy_from_slice(&(i as u32 + 1).to_be_bytes());
        let offset = find(&traf, b"trun").unwrap() + 12;
        // Any common base does: only the distance between trafs matters here.
        traf[offset..offset + 4].copy_from_slice(&(5000 + data.len() as u32).to_be_bytes());
        trafs.extend(traf);
        data.extend(mdat);
    }
    let moof = mp4_box(b"moof", &[&full_box_u32(b"mfhd", &[0, 1]), &trafs]);
    [moof, mp4_box(b"mdat", &[&data])].concat()
}

async fn check_decryption(init: Vec<u8>, segment: Vec<u8>, expected: &[Vec<u8>]) {
    let origin = Mock::start(move |hit| match hit.path() {
        "/init" => ok(init.clone()),
        _ => ok(segment.clone()),
    });
    let proxy = Proxy::start("").await;
    let mut failures = Vec::new();
    for mode in SEGMENT_MODES {
        let query = drm_query(&origin, "/init", "/segment", mode);
        match get(&proxy.url(&format!("/proxy/mpd/segment.mp4?{query}"))).await {
            Ok((200, body)) if mdats(&body) == expected => {}
            Ok((status, body)) => {
                let got: Vec<String> = mdats(&body)
                    .iter()
                    .map(|m| String::from_utf8_lossy(m).into_owned())
                    .collect();
                failures.push(format!("{mode}: status {status}, media data {got:?}"));
            }
            Err(e) => failures.push(format!("{mode}: {e}")),
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn guard3_valid_multi_traf_segment_decrypts() {
    let plain: Vec<Vec<u8>> = ["one", "two", "three"].map(plaintext).to_vec();
    let expected = [plain.concat()];
    check_decryption(
        init_segment_with(b"cenc", 8, &tkhd()),
        multi_traf_segment(&plain),
        &expected,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn review3_valid_multi_fragment_segment_decrypts() {
    let plain: Vec<Vec<u8>> = ["one", "two", "three"].map(plaintext).to_vec();
    let segment = plain
        .iter()
        .flat_map(|p| cenc_segment(p, 8, true))
        .collect();
    check_decryption(init_segment_with(b"cenc", 8, &tkhd()), segment, &plain).await;
}

/// With a constant IV a legal senc holds nothing but its sample count, so the
/// count cannot be limited by the size of the box.
#[tokio::test(flavor = "multi_thread")]
async fn guard3_valid_constant_iv_segment_decrypts() {
    use cbc::cipher::{block_padding::NoPadding, BlockEncryptMut, KeyIvInit};
    let key = hex::decode(KEY_HEX).unwrap();
    let plain: Vec<u8> = b"0123456789abcdef and clear tail."
        .repeat(5)
        .into_iter()
        .collect();
    // Pattern 1:9 over 32-byte samples: only the first block is encrypted.
    let mdat: Vec<u8> = plain
        .chunks(32)
        .flat_map(|sample| {
            let mut sample = sample.to_vec();
            cbc::Encryptor::<aes::Aes128>::new_from_slices(&key, &[7; 16])
                .unwrap()
                .encrypt_padded_mut::<NoPadding>(&mut sample[..16], 16)
                .unwrap();
            sample
        })
        .collect();
    let segment = segment_from(
        &full_box_u32(b"tfhd", &[0x10, 1, 32]),
        &full_box_u32(b"trun", &[1, 5, 0]),
        &full_box_u32(b"senc", &[0, 5]),
        &mdat,
    );
    check_decryption(constant_iv_init(), segment, &[plain]).await;
}

// ===========================================================================
// 4 — byte-range playlists and prefetching
// ===========================================================================

fn media_bytes() -> Vec<u8> {
    (0..3000u32).map(|i| b'a' + (i % 26) as u8).collect()
}

fn byterange_playlist(target_duration: &str) -> String {
    format!(
        "#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-TARGETDURATION:{target_duration}\n\
         #EXT-X-MEDIA-SEQUENCE:0\n\
         #EXTINF:4.0,\n#EXT-X-BYTERANGE:1000@0\nmedia.ts\n\
         #EXTINF:4.0,\n#EXT-X-BYTERANGE:1000\nmedia.ts\n\
         #EXTINF:4.0,\n#EXT-X-BYTERANGE:1000@2000\nmedia.ts\n#EXT-X-ENDLIST\n"
    )
}

/// Requests for the media file without a Range header, watched for 2 s
/// (prefetching happens in the background) or until the first one shows up.
async fn full_downloads(origin: &Mock) -> usize {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let count = origin
            .hits()
            .iter()
            .filter(|h| h.path() == "/media.ts" && h.header("range").is_none())
            .count();
        if count > 0 || Instant::now() >= deadline {
            return count;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn review4_byterange_playlist_never_downloads_the_whole_file() {
    let mut failures = Vec::new();
    for (name, target_duration) in [
        ("standard playlist", "4"),
        // Rejected by the strict parser, handled line by line instead.
        ("sloppy playlist", "four"),
    ] {
        let origin = Mock::start(move |hit| match hit.path() {
            "/list.m3u8" => ok(byterange_playlist(target_duration)),
            _ => Reply::Full(200, "video/mp2t", media_bytes()),
        });
        let proxy = Proxy::start("").await;
        let url = proxy.url(&format!("{HLS}?d={}", enc(&origin.url("/list.m3u8"))));
        let (status, body) = get(&url).await.unwrap();
        let playlist = String::from_utf8(body).unwrap();
        assert_eq!(status, 200, "{playlist}");
        for tag in ["1000@0", "1000", "1000@2000"] {
            let tag = format!("#EXT-X-BYTERANGE:{tag}\n");
            assert!(playlist.contains(&tag), "{name} lost {tag}:\n{playlist}");
        }
        if full_downloads(&origin).await > 0 {
            failures.push(format!(
                "{name}: loading it downloaded the whole media file"
            ));
            continue;
        }
        // The player now asks for one range; that must not trigger it either.
        let link = playlist_links(&playlist).pop().unwrap();
        let request = client().get(&link).header("Range", "bytes=1000-1999");
        let part = fetch(request).await.unwrap();
        assert_eq!(part.status, 206, "{name}");
        assert_eq!(part.body.unwrap(), media_bytes()[1000..2000]);
        if full_downloads(&origin).await > 0 {
            failures.push(format!(
                "{name}: a ranged request downloaded the whole file"
            ));
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn guard4_ordinary_segments_are_still_prefetched() {
    let origin = Mock::start(|hit| {
        match hit.path() {
        "/list.m3u8" => ok("#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:4\n#EXTINF:4.0,\nmedia.ts\n#EXT-X-ENDLIST\n"),
        _ => Reply::Full(200, "video/mp2t", media_bytes()),
    }
    });
    let proxy = Proxy::start("").await;
    let url = proxy.url(&format!("{HLS}?d={}", enc(&origin.url("/list.m3u8"))));
    assert_eq!(get(&url).await.unwrap().0, 200);
    assert_eq!(
        full_downloads(&origin).await,
        1,
        "segment was not prefetched"
    );
}

// ===========================================================================
// 5 — Xtream credentials in the logs
// ===========================================================================

const XC_USER: &str = "xcuser7391";
const XC_PASS: &str = "xcpass5528";

fn xtream_panel() -> Mock {
    Mock::start(|hit| {
        let host = hit.header("host").unwrap();
        let live = format!("/live/{XC_USER}/{XC_PASS}");
        match hit.path() {
            "/get.php" => ok(format!(
                "#EXTM3U\n#EXTINF:-1 group-title=\"A\",One\nhttp://{host}{live}/1.ts\n"
            )),
            p if p.ends_with(".m3u8") => ok(format!(
                "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:4\n\
                 #EXTINF:4.0,\n{live}/missing.ts\n#EXTINF:4.0,\n{live}/1.ts\n#EXT-X-ENDLIST\n"
            )),
            p if p.ends_with(".php") => ok(r#"{"user_info":{"auth":1}}"#),
            // Prefetching this one fails, which is worth a log line.
            p if p.ends_with("missing.ts") => Reply::Full(404, "text/plain", Vec::new()),
            _ => ok("TS"),
        }
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn review5_logs_never_contain_xtream_credentials() {
    let panel = xtream_panel();
    let broken = Mock::start(|_| Reply::Full(500, "text/plain", b"boom".to_vec()));
    let mut failures = Vec::new();
    for password in ["", PASSWORD] {
        for (state, upstream) in [
            ("working", panel.addr.to_string()),
            ("failing", broken.addr.to_string()),
            ("unreachable", format!("127.0.0.1:{}", free_port())),
        ] {
            let proxy = Proxy::start(password).await;
            let mut packed = format!("http://{upstream}:{XC_USER}");
            if !password.is_empty() {
                packed.push_str(&format!(":{password}"));
            }
            let user = URL_SAFE_NO_PAD.encode(packed);
            let query = format!("username={user}&password={XC_PASS}");
            for target in [
                format!("/player_api.php?{query}"),
                format!("/player_api.php?{query}&action=get_live_streams"),
                format!("/panel_api.php?{query}"),
                format!("/xmltv.php?{query}"),
                format!("/get.php?{query}"),
                format!("/live/{user}/{XC_PASS}/1.ts"),
                format!("/live/{user}/{XC_PASS}/2.m3u8"),
                format!("/movie/{user}/{XC_PASS}/1.mp4"),
                format!("/series/{user}/{XC_PASS}/1/2/3.mp4"),
                format!("/timeshift/{user}/{XC_PASS}/60/2024-01-01/1.ts"),
                format!("/{user}/{XC_PASS}/1"),
            ] {
                let resp = send(client().get(proxy.url(&target))).await.unwrap();
                // Redirects to the HLS proxy carry the upstream URL along.
                if let Some(location) = resp.headers().get("location") {
                    let location = location.to_str().unwrap().to_string();
                    walk(&proxy, &location, &mut Vec::new()).await;
                }
            }

            assert!(
                proxy.logs().contains("Starting MediaFlow"),
                "SETUP: no log output captured"
            );
            // Access log and prefetch messages may trail the response a little.
            let deadline = Instant::now() + Duration::from_secs(1);
            let secrets = [XC_USER, XC_PASS, user.as_str()];
            let leaks = loop {
                let logs = proxy.logs();
                let leaks: Vec<String> = logs
                    .lines()
                    .filter(|line| find_leak(line, &secrets).is_some())
                    .map(|line| line.chars().take(260).collect())
                    .collect();
                if !leaks.is_empty() || Instant::now() >= deadline {
                    break leaks;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            if !leaks.is_empty() {
                failures.push(format!(
                    "password {password:?}, {state} upstream: {} log lines, e.g.\n      {}",
                    leaks.len(),
                    leaks.join("\n      ")
                ));
            }
        }
    }
    assert_no_failures(failures);
}
