//! Black-box acceptance tests for the phase 3 media work: DASH and DRM (C),
//! extractors (E2-E9), Telegram, Acestream and transcoding (F).  Written from
//! CONTRACT.md; every test is named after the contract item it covers, tests
//! starting with `guard_` pin behaviour that must not change.
//!
//! The real binary is driven against mock servers on loopback only.  The
//! Telegram tests run the proxy in WARP mode, where all of its traffic goes to
//! a SOCKS server of ours, so nothing can reach the real data centres.
//!
//! Run:  cargo test --test phase3_media [--features transcode]

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use mediaflow_proxy_light::auth::encryption::{EncryptionHandler, ProxyData};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PASSWORD: &str = "s3cret+Pw/42&x";
const KID_HEX: &str = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0";
const KEY_HEX: &str = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf";

// ===========================================================================
// Mock upstream
// ===========================================================================

#[derive(Debug, Clone)]
struct Hit {
    method: String,
    /// As sent: origin form, or absolute form when we act as an HTTP proxy.
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Hit {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn split(&self) -> (Option<&str>, &str) {
        match self.target.split_once("://") {
            Some((_, rest)) => {
                let (host, _) = rest.split_once('/').unwrap_or((rest, ""));
                (Some(host), &rest[host.len()..])
            }
            None => (None, &self.target),
        }
    }
    fn host(&self) -> String {
        let host = self.split().0.or(self.header("host"));
        host.unwrap_or("").to_string()
    }
    /// Path and query.
    fn full_path(&self) -> &str {
        self.split().1
    }
    fn path(&self) -> &str {
        self.full_path().split('?').next().unwrap()
    }
    fn param(&self, name: &str) -> Option<String> {
        param(self.full_path(), name)
    }
}

/// Decoded query parameter of a URL.
fn param(url: &str, name: &str) -> Option<String> {
    params(url).into_iter().find(|p| p.0 == name).map(|p| p.1)
}

fn params(url: &str) -> Vec<(String, String)> {
    let query = url.split_once('?').map_or("", |q| q.1);
    let decode = |s: &str| {
        let s = s.replace('+', " ");
        urlencoding::decode(&s).unwrap().into_owned()
    };
    query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (decode(k), decode(v)))
        .collect()
}

struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Body,
}

enum Body {
    /// Finite; honours `Range` when the status is 200.
    Bytes(Vec<u8>),
    /// `first` at once, then `chunk` again and again until the peer leaves.
    Endless(Vec<u8>, Vec<u8>, Duration),
    /// Close the connection without an answer.
    Hangup,
}

impl Reply {
    fn new(status: u16, content_type: &str, body: Body) -> Self {
        let headers = vec![("Content-Type", content_type.to_string())];
        Reply {
            status,
            headers,
            body,
        }
    }
}

fn ok(body: impl Into<Vec<u8>>) -> Reply {
    Reply::new(200, "application/octet-stream", Body::Bytes(body.into()))
}

fn status(code: u16) -> Reply {
    Reply::new(code, "text/plain", Body::Bytes(b"mock error".to_vec()))
}

fn redirect(location: &str) -> Reply {
    let mut reply = status(302);
    reply.headers.push(("Location", location.to_string()));
    reply
}

struct Mock {
    addr: SocketAddr,
    hits: Arc<Mutex<Vec<Hit>>>,
}

impl Mock {
    fn start(handler: impl Fn(&Hit) -> Reply + Send + Sync + 'static) -> Self {
        Self::start_with(handler, None)
    }

    /// `tunnel` is where CONNECT requests lead, whatever host they name.
    fn start_with(
        handler: impl Fn(&Hit) -> Reply + Send + Sync + 'static,
        tunnel: Option<SocketAddr>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(handler);
        let log = Arc::clone(&hits);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (handler, log) = (Arc::clone(&handler), Arc::clone(&log));
                std::thread::spawn(move || {
                    let _ = serve_connection(conn, &*handler, &log, tunnel);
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
    fn count(&self, path: &str) -> usize {
        self.hits().iter().filter(|h| h.path() == path).count()
    }
    fn paths(&self) -> Vec<String> {
        self.hits().iter().map(|h| h.path().to_string()).collect()
    }
}

fn serve_connection(
    mut conn: TcpStream,
    handler: &(dyn Fn(&Hit) -> Reply + Send + Sync),
    log: &Mutex<Vec<Hit>>,
    tunnel: Option<SocketAddr>,
) -> std::io::Result<()> {
    conn.set_nodelay(true)?;
    conn.set_read_timeout(Some(Duration::from_secs(90)))?;
    let mut buf = Vec::new();
    let fill = |buf: &mut Vec<u8>, conn: &mut TcpStream| {
        let mut tmp = [0u8; 4096];
        let n = conn.read(&mut tmp)?;
        buf.extend_from_slice(&tmp[..n]);
        Ok::<_, std::io::Error>(n)
    };
    loop {
        let end = loop {
            if let Some(p) = find(&buf, b"\r\n\r\n") {
                break p;
            }
            if fill(&mut buf, &mut conn)? == 0 {
                return Ok(());
            }
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        buf.drain(..end + 4);
        let mut lines = head.split("\r\n");
        let mut request_line = lines.next().unwrap_or("").split(' ');
        let mut hit = Hit {
            method: request_line.next().unwrap_or("").to_string(),
            target: request_line.next().unwrap_or("").to_string(),
            headers: lines
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                .collect(),
            body: Vec::new(),
        };
        let length = hit.header("content-length").and_then(|v| v.parse().ok());
        let length: usize = length.unwrap_or(0);
        while buf.len() < length && fill(&mut buf, &mut conn)? > 0 {}
        hit.body = buf.drain(..length.min(buf.len())).collect();
        log.lock().unwrap().push(hit.clone());

        if hit.method == "CONNECT" {
            let Some(tunnel) = tunnel else {
                return conn.write_all(b"HTTP/1.1 403 No\r\nContent-Length: 0\r\n\r\n");
            };
            let upstream = TcpStream::connect(tunnel)?;
            conn.write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
            return splice(conn, upstream);
        }

        let reply = handler(&hit);
        let mut head = format!("HTTP/1.1 {} Mock\r\n", reply.status);
        for (name, value) in &reply.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        match reply.body {
            Body::Hangup => return Ok(()),
            Body::Endless(first, chunk, every) => {
                head.push_str("Connection: close\r\n\r\n");
                conn.write_all(head.as_bytes())?;
                conn.write_all(&first)?;
                loop {
                    std::thread::sleep(every);
                    conn.write_all(&chunk)?;
                }
            }
            Body::Bytes(body) => {
                let total = body.len();
                let range = (reply.status == 200)
                    .then(|| hit.header("range").and_then(|r| parse_range(r, total)))
                    .flatten();
                let mut slice = &body[..];
                if let Some((a, b)) = range {
                    head = head.replacen("200", "206", 1);
                    head.push_str(&format!("Content-Range: bytes {a}-{b}/{total}\r\n"));
                    slice = &body[a..=b];
                }
                head.push_str(&format!(
                    "Accept-Ranges: bytes\r\nContent-Length: {}\r\n\r\n",
                    slice.len()
                ));
                let mut out = head.into_bytes();
                if hit.method != "HEAD" {
                    out.extend_from_slice(slice);
                }
                conn.write_all(&out)?;
            }
        }
    }
}

/// Copy bytes both ways until either side is done.
fn splice(a: TcpStream, b: TcpStream) -> std::io::Result<()> {
    let pump = |mut from: TcpStream, mut to: TcpStream| {
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.shutdown(std::net::Shutdown::Both);
        let _ = from.shutdown(std::net::Shutdown::Both);
    };
    let (a2, b2) = (a.try_clone()?, b.try_clone()?);
    std::thread::spawn(move || pump(a2, b2));
    pump(b, a);
    Ok(())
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
        let mut used = USED.get_or_init(Default::default).lock().unwrap();
        if used.insert(port) {
            return port;
        }
    }
}

type Env<'a> = &'a [(&'a str, String)];

impl Proxy {
    async fn start(env: Env<'_>) -> Self {
        match Self::try_start(env).await {
            Ok(proxy) => proxy,
            Err(log) => panic!("SETUP: proxy binary did not become healthy:\n{log}"),
        }
    }

    /// `Err` with the log output if the server refuses to start.
    async fn try_start(env: Env<'_>) -> Result<Self, String> {
        let mut log = String::new();
        for _ in 0..3 {
            let port = free_port();
            let dir = tempfile::tempdir().expect("tempdir");
            let file = |name: &str| std::fs::File::create(dir.path().join(name)).unwrap();
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_mediaflow-proxy-light"));
            for (name, _) in std::env::vars_os() {
                let n = name.to_string_lossy().to_uppercase();
                let other = ["CONFIG_PATH", "RUST_LOG", "RUST_BACKTRACE", "PORT"];
                if n.starts_with("APP__")
                    || n.ends_with("_PROXY")
                    || n == "FFMPEG_PATH"
                    || other.contains(&n.as_str())
                {
                    cmd.env_remove(&name);
                }
            }
            cmd.current_dir(dir.path())
                .env("APP__SERVER__HOST", "127.0.0.1")
                .env("APP__SERVER__PORT", port.to_string())
                .env("APP__SERVER__WORKERS", "2")
                .env("APP__AUTH__API_PASSWORD", "")
                .env("APP__FORWARD__PUBLIC_IP", "9.9.9.9")
                .env("APP__PROXY__CONNECT_TIMEOUT", "8")
                .envs(env.iter().map(|(k, v)| (k, v)))
                .stdin(Stdio::piped())
                .stdout(file("stdout"))
                .stderr(file("stderr"));
            let proxy = Self {
                child: Mutex::new(cmd.spawn().expect("spawn proxy binary")),
                addr: SocketAddr::from(([127, 0, 0, 1], port)),
                dir,
            };
            let deadline = Instant::now() + Duration::from_secs(25);
            while Instant::now() < deadline && proxy.is_alive() {
                let up = client().get(proxy.url("/health")).send().await;
                if up.is_ok_and(|r| r.status() == 200) && proxy.is_alive() {
                    return Ok(proxy);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            log = proxy.logs();
        }
        Err(log)
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
    fn pid(&self) -> String {
        self.child.lock().unwrap().id().to_string()
    }
    fn is_alive(&self) -> bool {
        matches!(self.child.lock().unwrap().try_wait(), Ok(None))
    }
    fn kill(&self) {
        let mut child = self.child.lock().unwrap();
        if matches!(child.try_wait(), Ok(None)) {
            // Helpers it started (ffmpeg, the fake WARP client) go as well.
            let pid = child.id().to_string();
            let _ = Command::new("pkill").args(["-9", "-P", &pid]).status();
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    /// Everything the process has printed so far.
    fn logs(&self) -> String {
        ["stdout", "stderr"]
            .map(|name| std::fs::read(self.dir.path().join(name)).unwrap_or_default())
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .concat()
    }
    fn panics(&self) -> Vec<String> {
        let logs = self.logs();
        let panics = logs.lines().filter(|l| l.contains("panicked at"));
        panics.map(str::to_string).collect()
    }
    /// Resident memory of the proxy process in MiB, if it can be determined.
    fn rss_mib(&self) -> Option<u64> {
        let out = Command::new("ps")
            .args(["-o", "rss=", "-p", &self.pid()])
            .output()
            .ok()?;
        let kib: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
        Some(kib / 1024)
    }
}

fn env(name: &'static str, value: impl ToString) -> (&'static str, String) {
    (name, value.to_string())
}

fn password() -> (&'static str, String) {
    env("APP__AUTH__API_PASSWORD", PASSWORD)
}

fn build_client(idle_connections: usize) -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .connect_timeout(Duration::from_secs(2))
        .pool_max_idle_per_host(idle_connections)
        // Well below the proxy's own keep-alive timeout.
        .pool_idle_timeout(Duration::from_secs(2))
        .build()
        .unwrap()
}

/// One HTTP client per test (connections belong to the test's runtime).
fn client() -> reqwest::Client {
    static CLIENTS: OnceLock<Mutex<HashMap<tokio::runtime::Id, reqwest::Client>>> = OnceLock::new();
    CLIENTS
        .get_or_init(Default::default)
        .lock()
        .unwrap()
        .entry(tokio::runtime::Handle::current().id())
        .or_insert_with(|| build_client(16))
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
    body: Vec<u8>,
}

impl Answer {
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

/// One request, never repeated once connected; the whole body is read.
async fn once(request: reqwest::RequestBuilder) -> Result<Answer, String> {
    let resp = send(request).await.map_err(|e| format!("{e:?}"))?;
    Ok(Answer {
        status: resp.status().as_u16(),
        headers: resp.headers().clone(),
        body: resp
            .bytes()
            .await
            .map_err(|e| format!("body incomplete: {e:?}"))?
            .to_vec(),
    })
}

/// Like `once`, but a 502 is retried twice: a handshake lost between proxy and
/// mock shows up as one, so only persistent ones are reported.
async fn get(url: &str) -> Result<Answer, String> {
    for _ in 0..2 {
        let answer = once(client().get(url)).await?;
        if answer.status != 502 {
            return Ok(answer);
        }
    }
    once(client().get(url)).await
}

/// Body of a successful answer as text.
async fn text(url: &str) -> Result<String, String> {
    let answer = get(url).await?;
    match answer.status {
        200 => Ok(answer.text()),
        s => Err(format!("status {s}: {}", answer.text())),
    }
}

fn enc(s: &str) -> String {
    urlencoding::encode(s).into_owned()
}

fn now() -> f64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    since.as_secs_f64()
}

/// `2024-01-31T12:34:56` (UTC, no zone) for a Unix time.
fn datetime(unix: f64) -> String {
    let secs = unix as i64;
    let (days, rest) = (secs / 86400, secs % 86400);
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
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

/// Contents of the encrypted token of a `/_token_{t}/…` link.
fn open_token(url: &str) -> Option<ProxyData> {
    let token = url.split_once("/_token_")?.1.split('/').next()?;
    let handler = EncryptionHandler::new(PASSWORD.as_bytes()).unwrap();
    handler.decrypt(token, Some("127.0.0.1")).ok()
}

/// An encrypted link made by the proxy itself.
async fn generate_link(proxy: &Proxy, endpoint: &str, destination: &str, query: &str) -> String {
    let query: HashMap<String, String> = params(&format!("?{query}")).into_iter().collect();
    let request = client()
        .post(proxy.url("/generate_url"))
        .json(&serde_json::json!({
            "mediaflow_proxy_url": proxy.url(""),
            "endpoint": endpoint,
            "destination_url": destination,
            "query_params": query,
            "expiration": 3600,
            "api_password": PASSWORD,
        }));
    let answer = once(request).await.expect("POST /generate_url");
    assert_eq!(answer.status, 200, "SETUP: {}", answer.text());
    let body: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
    let url = body["url"].as_str().expect("url in response").to_string();
    assert!(open_token(&url).is_some(), "SETUP: not encrypted: {url}");
    url
}

const GROWTH_LIMIT_MIB: u64 = 150;

/// Send one request and watch the proxy's memory meanwhile.  If it grows past
/// the limit it is killed right away, to protect the machine.
async fn expect_cheap(proxy: &Arc<Proxy>, target: &str) -> Result<(), String> {
    // Also opens the connection used below, so that time counts for the proxy.
    get(&proxy.url("/health")).await?;
    let baseline = proxy.rss_mib().ok_or("cannot read memory use")?;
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
    let request = client()
        .get(proxy.url(target))
        .timeout(Duration::from_secs(8));
    let result = once(request).await;
    done.store(true, Ordering::SeqCst);
    watchdog.join().unwrap();
    let growth = growth.load(Ordering::SeqCst);
    if growth > GROWTH_LIMIT_MIB {
        return Err(format!("memory grew by more than {growth} MiB"));
    }
    if let Some(panic) = proxy.panics().first() {
        return Err(panic.clone());
    }
    if let Err(e) = result {
        // A truncated byte-range stream is a legitimate reaction to garbage.
        let truncated = target.contains("segment_range=") && !e.contains("TimedOut");
        if !truncated {
            return Err(e);
        }
    }
    match get(&proxy.url("/health")).await {
        Ok(a) if a.status == 200 => Ok(()),
        _ => Err("server unhealthy afterwards".to_string()),
    }
}

// ===========================================================================
// C - DASH: helpers
// ===========================================================================

const MANIFEST: &str = "/proxy/mpd/manifest.m3u8";

fn mpd(attrs: &str, inner: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\" {attrs}>\n\
         {inner}\n</MPD>"
    )
}

fn video_rep(id: &str, inner: &str) -> String {
    format!(
        "<Representation id=\"{id}\" bandwidth=\"1000000\" width=\"1280\" height=\"720\" \
         codecs=\"avc1.64001f\">{inner}</Representation>"
    )
}

/// Video adaptation set with one representation `v`; `inner` precedes it.
fn video(inner: &str) -> String {
    format!(
        "<AdaptationSet id=\"1\" mimeType=\"video/mp4\">{inner}{}</AdaptationSet>",
        video_rep("v", "")
    )
}

/// 4-second segments `{name}-init.mp4`, `{name}-1.m4s`, `{name}-2.m4s` ...
fn numbered(name: &str) -> String {
    format!(
        "<SegmentTemplate initialization=\"{name}-init.mp4\" media=\"{name}-$Number$.m4s\" \
         startNumber=\"1\" timescale=\"1\" duration=\"4\"/>"
    )
}

const VOD_16: &str = r#"type="static" mediaPresentationDuration="PT16S""#;

/// Every file but the manifests answers with its own path (and query).
fn file(hit: &Hit) -> Reply {
    ok(format!("body of {}", hit.full_path()))
}

/// Origin with one manifest at `/dash/m.mpd` that may change over time.
fn dash_origin(manifest: impl Fn(&Hit) -> String + Send + Sync + 'static) -> Mock {
    Mock::start(move |hit| match hit.path() {
        "/dash/m.mpd" => ok(manifest(hit)),
        _ => file(hit),
    })
}

fn manifest_url(proxy: &Proxy, origin: &Mock, extra: &str) -> String {
    let d = enc(&origin.url("/dash/m.mpd"));
    proxy.url(&format!("{MANIFEST}?d={d}{extra}"))
}

/// Quoted or plain attribute of an HLS tag.
fn attr(line: &str, name: &str) -> Option<String> {
    let start = [format!(",{name}="), format!(":{name}=")]
        .iter()
        .find_map(|key| line.find(key.as_str()).map(|p| p + key.len()))?;
    let rest = &line[start..];
    Some(match rest.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next().unwrap().to_string(),
        None => rest.split(',').next().unwrap().to_string(),
    })
}

/// Number after `#TAG:`, if the tag is there.
fn tag(playlist: &str, name: &str) -> Option<f64> {
    let prefix = format!("#{name}:");
    let line = playlist.lines().find_map(|l| l.strip_prefix(&prefix))?;
    line.parse().ok()
}

/// (tag line, media playlist URL) of all variants of a master playlist.
fn variants(master: &str) -> Vec<(String, String)> {
    let lines: Vec<&str> = master.lines().collect();
    lines
        .windows(2)
        .filter(|w| w[0].starts_with("#EXT-X-STREAM-INF"))
        .map(|w| (w[0].to_string(), w[1].to_string()))
        .collect()
}

fn renditions(master: &str) -> Vec<(String, String)> {
    master
        .lines()
        .filter(|l| l.starts_with("#EXT-X-MEDIA:"))
        .filter_map(|l| Some((l.to_string(), attr(l, "URI")?)))
        .collect()
}

fn segments(playlist: &str) -> Vec<String> {
    let lines = playlist.lines().map(str::trim);
    lines
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

fn maps(playlist: &str) -> Vec<String> {
    playlist
        .lines()
        .filter(|l| l.starts_with("#EXT-X-MAP:"))
        .filter_map(|l| attr(l, "URI"))
        .collect()
}

/// Media playlist of the first variant, reached like a player does.
async fn media_playlist(manifest: &str) -> Result<String, String> {
    let master = text(manifest).await.map_err(|e| format!("master: {e}"))?;
    let variants = variants(&master);
    let (_, url) = variants
        .first()
        .ok_or(format!("no variant in:\n{master}"))?;
    text(url).await.map_err(|e| format!("media playlist: {e}"))
}

/// The upstream paths behind links, found out by fetching them.
async fn upstream_paths(links: &[String]) -> Vec<String> {
    let mut paths = Vec::new();
    for link in links {
        paths.push(match get(link).await {
            Ok(a) if a.status == 200 => match a.text().strip_prefix("body of ") {
                Some(path) => path.to_string(),
                None => format!("unexpected body {:?}", a.text()),
            },
            Ok(a) => format!("status {}: {}", a.status, a.text()),
            Err(e) => e,
        });
    }
    paths
}

/// Upstream paths of all segments of the first variant.
async fn played(manifest: &str) -> Result<Vec<String>, String> {
    let playlist = media_playlist(manifest).await?;
    Ok(upstream_paths(&segments(&playlist)).await)
}

/// Serve `manifest` and compare the paths of the segments that get listed.
async fn check_segments(proxy: &Proxy, manifest: String, expected: &[&str]) -> Result<(), String> {
    let origin = dash_origin(move |_| manifest.clone());
    let paths = played(&manifest_url(proxy, &origin, "")).await?;
    if paths == expected {
        return Ok(());
    }
    Err(format!("got {paths:?}, expected {expected:?}"))
}

/// Run `(name, manifest, expected segment paths)` cases.
async fn check_manifests(proxy: &Proxy, cases: Vec<(&str, String, Vec<&str>)>) {
    let mut failures = Vec::new();
    for (name, manifest, expected) in cases {
        if let Err(e) = check_segments(proxy, manifest, &expected).await {
            failures.push(format!("{name}: {e}"));
        }
    }
    assert_no_failures(failures);
}

// ===========================================================================
// C1 - C3: addressing
// ===========================================================================

/// Passes on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn guard_c_plain_vod_manifest_plays() {
    let origin = dash_origin(|_| {
        mpd(
            VOD_16,
            &format!("<Period>{}</Period>", video(&numbered("a"))),
        )
    });
    let proxy = Proxy::start(&[]).await;
    let master = text(&manifest_url(&proxy, &origin, "")).await.unwrap();
    let all = variants(&master);
    assert_eq!(all.len(), 1, "{master}");
    assert_eq!(attr(&all[0].0, "RESOLUTION").as_deref(), Some("1280x720"));
    assert_eq!(attr(&all[0].0, "BANDWIDTH").as_deref(), Some("1000000"));
    let playlist = text(&all[0].1).await.unwrap();
    assert_eq!(upstream_paths(&maps(&playlist)).await, ["/dash/a-init.mp4"]);
    assert_eq!(
        upstream_paths(&segments(&playlist)).await,
        [
            "/dash/a-1.m4s",
            "/dash/a-2.m4s",
            "/dash/a-3.m4s",
            "/dash/a-4.m4s"
        ]
    );
    assert_eq!(playlist.matches("#EXTINF:4.000,").count(), 4, "{playlist}");
    assert!(
        playlist.trim_end().ends_with("#EXT-X-ENDLIST"),
        "{playlist}"
    );
}

/// Manifest with the given BaseURL elements at the four levels.
fn based(levels: [&str; 4], template: &str, addressing: &str) -> String {
    let [root, period, set, rep] = levels.map(|urls| {
        let urls = urls.split_whitespace();
        urls.map(|u| format!("<BaseURL>{u}</BaseURL>"))
            .collect::<String>()
    });
    let rep = video_rep("v", &format!("{rep}{addressing}"));
    mpd(
        r#"type="static" mediaPresentationDuration="PT4S""#,
        &format!(
            "{root}<Period>{period}<AdaptationSet id=\"1\" mimeType=\"video/mp4\">\
             {set}{template}{rep}</AdaptationSet></Period>"
        ),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn c1_base_url_works_at_every_level_for_every_addressing_scheme() {
    let proxy = Proxy::start(&[]).await;
    let list = r#"<SegmentList timescale="1" duration="4"><Initialization sourceURL="l-init.mp4"/><SegmentURL media="l1.m4s"/></SegmentList>"#;
    let base = r#"<SegmentBase><Initialization range="0-3"/></SegmentBase>"#;
    let template = numbered("a");
    let mut failures = Vec::new();
    // (levels, expected directory seen from /new/dir/m.mpd)
    for (levels, dir) in [
        (["a/", "b/", "c/", "d/"], "/new/dir/a/b/c/d/"),
        (["a/", "", "", ""], "/new/dir/a/"),
        (["", "b/", "", ""], "/new/dir/b/"),
        (["", "", "c/", ""], "/new/dir/c/"),
        (["", "", "", "d/"], "/new/dir/d/"),
        (["a/", "/root/", "c/", ""], "/root/c/"),
        (["a/", "http://HOST/abs/", "../up/", ""], "/up/"),
        // URL resolution, not concatenation: `file` has no trailing slash.
        (["", "", "c/", "file"], "/new/dir/c/"),
        (["", "", "", ""], "/new/dir/"),
    ] {
        for (kind, set, rep, name) in [
            ("template", template.as_str(), "", "a-1.m4s"),
            ("list", "", list, "l1.m4s"),
            ("base", "", base, "all.mp4"),
        ] {
            let mut levels = levels.map(str::to_string);
            if kind == "base" {
                levels[3] = format!("{}{name}", levels[3].trim_start_matches("file"));
            }
            let manifest = based(levels.each_ref().map(String::as_str), set, rep);
            // The manifest moves, relative URLs belong to its new home.
            let origin = Mock::start(move |hit| match hit.path() {
                "/old/m.mpd" => redirect("/new/dir/m.mpd"),
                "/new/dir/m.mpd" => ok(manifest.replace("HOST", &hit.host())),
                _ => file(hit),
            });
            let url = proxy.url(&format!("{MANIFEST}?d={}", enc(&origin.url("/old/m.mpd"))));
            let expected = format!("{dir}{name}");
            let result = match media_playlist(&url).await {
                Ok(playlist) => {
                    let links = segments(&playlist);
                    for link in &links {
                        let _ = get(link).await;
                    }
                    let paths = origin.paths();
                    if links.len() == 1 && paths.contains(&expected) {
                        continue;
                    }
                    format!("{} segment(s), upstream saw {paths:?}", links.len())
                }
                Err(e) => e,
            };
            failures.push(format!(
                "{kind} {levels:?}: {expected} not requested, {result}"
            ));
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn c1_repeated_elements_are_accepted() {
    let proxy = Proxy::start(&[]).await;
    let channels = r#"<AudioChannelConfiguration schemeIdUri="urn:mpeg:dash:23003:3:audio_channel_configuration:2011" value="2"/>"#;
    let audio = format!(
        "<Period><AdaptationSet id=\"1\" mimeType=\"video/mp4\">{}{}</AdaptationSet>\
         <AdaptationSet id=\"2\" mimeType=\"audio/mp4\" lang=\"en\">{channels}{channels}{}\
         <Representation id=\"a\" bandwidth=\"64000\" codecs=\"mp4a.40.2\">{channels}{channels}\
         </Representation></AdaptationSet></Period>",
        numbered("a"),
        video_rep("v", ""),
        numbered("audio"),
    );
    check_manifests(
        &proxy,
        vec![
            (
                "repeated BaseURL in the MPD",
                based(["one/ two/", "", "", ""], &numbered("a"), ""),
                vec!["/dash/one/a-1.m4s"],
            ),
            (
                "repeated BaseURL in the representation",
                based(["", "", "", "one/ two/"], &numbered("a"), ""),
                vec!["/dash/one/a-1.m4s"],
            ),
            (
                "repeated AudioChannelConfiguration",
                mpd(r#"type="static" mediaPresentationDuration="PT4S""#, &audio),
                vec!["/dash/a-1.m4s"],
            ),
        ],
    )
    .await;
}

fn timeline(entries: &str) -> String {
    format!(
        "<Period>{}</Period>",
        video(&format!(
            "<SegmentTemplate initialization=\"init.mp4\" media=\"t$Time$.m4s\" timescale=\"1\">\
             <SegmentTimeline>{entries}</SegmentTimeline></SegmentTemplate>"
        ))
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn c2_time_zero_segment_is_requested() {
    let proxy = Proxy::start(&[]).await;
    let manifest = mpd(VOD_16, &timeline(r#"<S t="0" d="4" r="3"/>"#));
    let expected = [
        "/dash/t0.m4s",
        "/dash/t4.m4s",
        "/dash/t8.m4s",
        "/dash/t12.m4s",
    ];
    check_segments(&proxy, manifest, &expected).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn c2_time_works_in_duration_templates() {
    let proxy = Proxy::start(&[]).await;
    let template = r#"<SegmentTemplate initialization="i.mp4" media="t$Time$.m4s" startNumber="7" timescale="1000" duration="8000"/>"#;
    let manifest = mpd(VOD_16, &format!("<Period>{}</Period>", video(template)));
    let expected = ["/dash/t0.m4s", "/dash/t8000.m4s"];
    check_segments(&proxy, manifest, &expected).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn c2_negative_repeat_runs_to_the_next_entry_the_period_end_or_the_live_edge() {
    let proxy = Proxy::start(&[]).await;
    let until_next = r#"<S t="0" d="4" r="-1"/><S t="12" d="2" r="1"/>"#;
    let mut failures = Vec::new();
    let all = [
        "/dash/t0.m4s",
        "/dash/t4.m4s",
        "/dash/t8.m4s",
        "/dash/t12.m4s",
        "/dash/t14.m4s",
    ];
    for (name, entries, expected) in [
        ("until the next S@t", until_next, &all[..]),
        (
            "until the period end",
            r#"<S t="0" d="4" r="-1"/>"#,
            &all[..4],
        ),
        (
            "any negative number",
            r#"<S t="0" d="4" r="-7"/>"#,
            &all[..4],
        ),
    ] {
        if let Err(e) = check_segments(&proxy, mpd(VOD_16, &timeline(entries)), expected).await {
            failures.push(format!("{name}: {e}"));
        }
    }

    let start = now().floor() - 21.0;
    let live = mpd(
        &format!(
            "type=\"dynamic\" availabilityStartTime=\"{}Z\" minimumUpdatePeriod=\"PT1S\" \
             timeShiftBufferDepth=\"PT10M\"",
            datetime(start)
        ),
        &timeline(r#"<S t="0" d="4" r="-1"/>"#).replace("<Period>", "<Period start=\"PT0S\">"),
    );
    let origin = dash_origin(move |_| live.clone());
    let before = ((now() - start) / 4.0) as usize;
    match media_playlist(&manifest_url(&proxy, &origin, "")).await {
        Ok(playlist) => {
            let after = ((now() - start) / 4.0) as usize;
            let paths = upstream_paths(&segments(&playlist)).await;
            let expected = |n: usize| (0..n).map(|i| format!("/dash/t{}.m4s", 4 * i));
            if !(before..=after).any(|n| paths.iter().cloned().eq(expected(n))) {
                failures.push(format!(
                    "until the live edge: got {paths:?}, expected {before} to {after} segments"
                ));
            }
        }
        Err(e) => failures.push(format!("until the live edge: {e}")),
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn c2_all_identifiers_expand_with_and_without_width() {
    let proxy = Proxy::start(&[]).await;
    let mut failures = Vec::new();
    // Segment number 7, time 12, bandwidth 1000000, representation `v`.
    for (template, expected) in [
        (
            "$RepresentationID$/$Bandwidth$/$Number$/$Time$",
            "v/1000000/7/12",
        ),
        (
            "$Number%05d$-$Time%06d$-$Bandwidth%09d$",
            "00007-000012-001000000",
        ),
        ("$Number%03d$/$Number%05d$/$Number$", "007/00007/7"),
        ("$Bandwidth%03d$", "1000000"),
        ("a$$b$$$Number$", "a$b$7"),
        ("$Number%020d$", "00000000000000000007"),
        // Widths are capped at 20.
        ("$Number%0300d$", "00000000000000000007"),
        ("$Time%0999999999d$", "00000000000000000012"),
    ] {
        let set = video(&format!(
            "<SegmentTemplate initialization=\"init-{template}.mp4\" media=\"{template}.m4s\" \
             startNumber=\"7\" timescale=\"1\"><SegmentTimeline><S t=\"12\" d=\"4\"/>\
             </SegmentTimeline></SegmentTemplate>"
        ));
        let manifest = mpd(VOD_16, &format!("<Period>{set}</Period>"));
        let expected = format!("/dash/{expected}.m4s");
        let result = check_segments(&proxy, manifest, &[&expected]).await;
        if let Err(e) = result {
            let e: String = e.chars().take(200).collect();
            failures.push(format!("{template}: {e}"));
        }
    }
    // The init template knows the representation, too.
    let set = video(
        r#"<SegmentTemplate initialization="$RepresentationID$-$Bandwidth%09d$.mp4" media="$Number$.m4s" timescale="1" duration="4"/>"#,
    );
    let manifest = mpd(VOD_16, &format!("<Period>{set}</Period>"));
    let origin = dash_origin(move |_| manifest.clone());
    let playlist = media_playlist(&manifest_url(&proxy, &origin, "")).await;
    let init = upstream_paths(&maps(&playlist.unwrap())).await;
    if init != ["/dash/v-001000000.mp4"] {
        failures.push(format!("init segment: {init:?}"));
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn c3_periods_bound_their_segments_in_vod() {
    let proxy = Proxy::start(&[]).await;
    let (one, two) = (video(&numbered("p1")), video(&numbered("p2")));
    let expected = vec![
        "/dash/p1-1.m4s",
        "/dash/p1-2.m4s",
        "/dash/p2-1.m4s",
        "/dash/p2-2.m4s",
    ];
    let lines = |name: &str, t: u32| {
        video(&format!(
            "<SegmentTemplate initialization=\"{name}.mp4\" media=\"{name}-$Time$.m4s\" \
             timescale=\"1\" presentationTimeOffset=\"{t}\"><SegmentTimeline>\
             <S t=\"{t}\" d=\"4\" r=\"10\"/></SegmentTimeline></SegmentTemplate>"
        ))
    };
    check_manifests(
        &proxy,
        vec![
            (
                "durations, no start",
                mpd(
                    VOD_16,
                    &format!(
                        "<Period duration=\"PT8S\">{one}</Period>\
                         <Period duration=\"PT8S\">{two}</Period>"
                    ),
                ),
                expected.clone(),
            ),
            (
                "starts, no duration",
                mpd(
                    VOD_16,
                    &format!(
                        "<Period start=\"PT0S\">{one}</Period><Period start=\"PT8S\">{two}</Period>"
                    ),
                ),
                expected,
            ),
            (
                "timelines longer than their period",
                mpd(
                    VOD_16,
                    &format!(
                        "<Period duration=\"PT8S\">{}</Period><Period duration=\"PT8S\">{}</Period>",
                        lines("a", 0),
                        lines("b", 100)
                    ),
                ),
                vec!["/dash/a-0.m4s", "/dash/a-4.m4s", "/dash/b-100.m4s", "/dash/b-104.m4s"],
            ),
        ],
    )
    .await;
}

fn live_attrs(start: f64, update: &str) -> String {
    format!(
        "type=\"dynamic\" availabilityStartTime=\"{}Z\" minimumUpdatePeriod=\"{update}\" \
         timeShiftBufferDepth=\"PT10M\"",
        datetime(start)
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn c3_live_period_without_start_follows_the_previous_one() {
    let start = now().floor() - 61.0;
    let manifest = mpd(
        &live_attrs(start, "PT2S"),
        &format!(
            "<Period id=\"0\" start=\"PT0S\" duration=\"PT20S\">{}</Period><Period id=\"1\">{}</Period>",
            video(&numbered("p0")),
            video(&numbered("p1"))
        ),
    );
    let origin = dash_origin(move |_| manifest.clone());
    let proxy = Proxy::start(&[env("APP__MPD__LIVE_PLAYLIST_DEPTH", 40)]).await;
    let complete = || ((now() - start - 20.0) / 4.0) as usize;
    let before = complete();
    let paths = played(&manifest_url(&proxy, &origin, "")).await.unwrap();
    let after = complete();
    let expected = |n: usize| {
        let first = (1..=5).map(|i| format!("/dash/p0-{i}.m4s"));
        first.chain((1..=n).map(|i| format!("/dash/p1-{i}.m4s")))
    };
    assert!(
        (before..=after).any(|n| paths.iter().cloned().eq(expected(n))),
        "got {paths:?}\nexpected 5 segments of p0 and {before} to {after} of p1"
    );
}

// ===========================================================================
// C4: live
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn c4_live_lists_contain_available_segments_only() {
    let proxy = Proxy::start(&[env("APP__MPD__LIVE_PLAYLIST_DEPTH", 40)]).await;
    let mut failures = Vec::new();
    let entries = r#"<SegmentTemplate initialization="i.mp4" media="n-$Number$.m4s" startNumber="1" timescale="1"><SegmentTimeline><S t="0" d="4" r="30"/></SegmentTimeline></SegmentTemplate>"#;
    for (name, age, template) in [
        ("fixed duration", 9.0, numbered("n")),
        ("timeline", 9.0, entries.to_string()),
        ("fixed duration, starts in an hour", -3600.0, numbered("n")),
        ("timeline, starts in an hour", -3600.0, entries.to_string()),
    ] {
        let start = now().floor() - age;
        let manifest = mpd(
            &live_attrs(start, "PT2S"),
            &format!("<Period start=\"PT0S\">{}</Period>", video(&template)),
        );
        let origin = dash_origin(move |_| manifest.clone());
        let complete = || ((now() - start) / 4.0).max(0.0) as usize;
        let before = complete();
        let result = media_playlist(&manifest_url(&proxy, &origin, "")).await;
        let after = complete();
        let count = match &result {
            Ok(playlist) => segments(playlist).len(),
            // Refusing a stream that has not started is fine.
            Err(_) if age < 0.0 => 0,
            Err(e) => {
                failures.push(format!("{name}: {e}"));
                continue;
            }
        };
        if count < before || count > after {
            failures.push(format!(
                "{name}: {count} segments listed, {before} to {after} exist"
            ));
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn c4_live_manifest_is_cached_briefly() {
    let proxy = Proxy::start(&[]).await;
    let mut failures = Vec::new();
    for (update, wait) in [("PT10S", 2.3), ("PT1S", 1.3)] {
        let manifest = mpd(
            &live_attrs(now() - 100.0, update),
            &format!("<Period start=\"PT0S\">{}</Period>", video(&numbered("n"))),
        );
        let origin = dash_origin(move |_| manifest.clone());
        let url = manifest_url(&proxy, &origin, "");
        let started = Instant::now();
        for _ in 0..3 {
            text(&url).await.unwrap();
        }
        let hits = origin.count("/dash/m.mpd");
        if started.elapsed() < Duration::from_millis(900) && hits != 1 {
            failures.push(format!("{update}: {hits} fetches for 3 requests at once"));
        }
        tokio::time::sleep(Duration::from_secs_f64(wait)).await;
        let before = origin.count("/dash/m.mpd");
        text(&url).await.unwrap();
        if origin.count("/dash/m.mpd") == before {
            failures.push(format!("{update}: still served from cache after {wait} s"));
        }
    }
    assert_no_failures(failures);
}

/// Passes on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn guard_c4_vod_manifest_stays_cached() {
    let proxy = Proxy::start(&[]).await;
    let origin = dash_origin(|_| {
        mpd(
            VOD_16,
            &format!("<Period>{}</Period>", video(&numbered("a"))),
        )
    });
    let url = manifest_url(&proxy, &origin, "");
    text(&url).await.unwrap();
    tokio::time::sleep(Duration::from_millis(2300)).await;
    media_playlist(&url).await.unwrap();
    assert_eq!(origin.count("/dash/m.mpd"), 1, "VOD manifest was refetched");
}

#[tokio::test(flavor = "multi_thread")]
async fn c4_manifest_cache_is_not_shared_between_request_headers() {
    let proxy = Proxy::start(&[]).await;
    let origin = dash_origin(|hit| {
        let user = hit.header("authorization").unwrap_or("nobody");
        mpd(
            r#"type="static" mediaPresentationDuration="PT4S""#,
            &format!("<Period>{}</Period>", video(&numbered(user))),
        )
    });
    let mut failures = Vec::new();
    for (extra, user) in [
        ("&h_authorization=alice", "alice"),
        ("&h_authorization=bob", "bob"),
        ("", "nobody"),
        ("&h_authorization=alice", "alice"),
    ] {
        let paths = played(&manifest_url(&proxy, &origin, extra)).await.unwrap();
        if paths != [format!("/dash/{user}-1.m4s")] {
            failures.push(format!("{user} got {paths:?}"));
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn c4_availability_start_without_zone_is_utc() {
    // A local zone far from UTC makes the wrong interpretation visible.
    let proxy = Proxy::start(&[env("TZ", "America/New_York")]).await;
    let mut failures = Vec::new();
    for zone in ["", "Z", "+00:00"] {
        let start = now().floor() - 41.0;
        let manifest = mpd(
            &live_attrs(start, "PT2S").replace("Z\"", &format!("{zone}\"")),
            &format!("<Period start=\"PT0S\">{}</Period>", video(&numbered("n"))),
        );
        let origin = dash_origin(move |_| manifest.clone());
        let before = ((now() - start) / 4.0) as usize;
        let paths = played(&manifest_url(&proxy, &origin, "")).await.unwrap();
        let after = ((now() - start) / 4.0) as usize;
        let last = paths.last().cloned().unwrap_or_default();
        if !(before..=after).any(|n| last == format!("/dash/n-{n}.m4s")) {
            failures.push(format!(
                "zone {zone:?}: newest segment {last:?}, expected number {before} to {after}"
            ));
        }
    }
    assert_no_failures(failures);
}

/// Media playlists before and after the live manifest changes.
async fn before_and_after(first: String, second: String) -> (String, String) {
    let state = Arc::new(AtomicUsize::new(0));
    let current = Arc::clone(&state);
    let origin = dash_origin(move |_| match current.load(Ordering::SeqCst) {
        0 => first.clone(),
        _ => second.clone(),
    });
    let proxy = Proxy::start(&[env("APP__MPD__LIVE_PLAYLIST_DEPTH", 60)]).await;
    let url = manifest_url(&proxy, &origin, "");
    let old = media_playlist(&url).await.unwrap();
    state.store(1, Ordering::SeqCst);
    // Give the short manifest cache time to expire; be patient, because how
    // long that takes is the subject of another test.
    let deadline = Instant::now() + Duration::from_secs(35);
    loop {
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let new = media_playlist(&url).await.unwrap();
        if origin.count("/dash/m.mpd") > 1 {
            return (old, new);
        }
        assert!(Instant::now() < deadline, "manifest is never refetched");
    }
}

fn sequence(playlist: &str) -> f64 {
    let found = tag(playlist, "EXT-X-MEDIA-SEQUENCE");
    found.unwrap_or_else(|| panic!("no EXT-X-MEDIA-SEQUENCE in:\n{playlist}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn c4_media_sequence_never_goes_backwards_when_durations_change() {
    let manifest = |entries: &str| {
        mpd(
            &live_attrs(now() - 1000.0, "PT1S"),
            &timeline(entries)
                .replace("<Period>", "<Period start=\"PT0S\">")
                .replace("timescale=\"1\"", "timescale=\"1000\""),
        )
        .replace("PT10M", "PT1000S")
    };
    let (old, new) = before_and_after(
        manifest(r#"<S t="100000" d="2000" r="9"/>"#),
        manifest(r#"<S t="104000" d="2000" r="1"/><S d="8000" r="5"/>"#),
    )
    .await;
    let (old, new) = (sequence(&old), sequence(&new));
    assert!(new >= old, "EXT-X-MEDIA-SEQUENCE went from {old} to {new}");
}

#[tokio::test(flavor = "multi_thread")]
async fn c4_sequences_are_right_when_an_old_period_leaves_the_manifest() {
    let attrs = live_attrs(now().floor() - 60.0, "PT1S");
    let first = video(&numbered("p0").replace("startNumber=\"1\"", "startNumber=\"500\""));
    let first = format!("<Period id=\"0\" start=\"PT0S\" duration=\"PT40S\">{first}</Period>");
    let second = video(&numbered("p1"));
    let second = format!("<Period id=\"1\" start=\"PT40S\">{second}</Period>");
    let (old, new) = before_and_after(
        mpd(&attrs, &format!("{first}{second}")),
        mpd(&attrs, &second),
    )
    .await;
    let count = |p: &str| p.lines().filter(|l| *l == "#EXT-X-DISCONTINUITY").count();
    assert_eq!(
        (count(&old), count(&new)),
        (1, 0),
        "discontinuities while both periods, then one, are live\n{old}\n{new}"
    );

    let mut failures = Vec::new();
    let (before, after) = (sequence(&old), sequence(&new));
    if after < before {
        failures.push(format!(
            "EXT-X-MEDIA-SEQUENCE went from {before} to {after}"
        ));
    }
    let number = |p: &str| tag(p, "EXT-X-DISCONTINUITY-SEQUENCE").unwrap_or(0.0);
    let (before, after) = (number(&old), number(&new));
    if after != before + 1.0 {
        failures.push(format!(
            "one discontinuity left the list, but EXT-X-DISCONTINUITY-SEQUENCE went from \
             {before} to {after}"
        ));
    }
    assert_no_failures(failures);
}

// ===========================================================================
// C5, C6: inheritance and variants
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn c5_segment_template_attributes_inherit_one_by_one() {
    let proxy = Proxy::start(&[]).await;
    let levels = |period: &str, set: &str, rep: &str| {
        let wrap = |s: &str| match s {
            "" => String::new(),
            s if s.contains('<') => {
                let (attrs, child) = s.split_once('<').unwrap();
                format!("<SegmentTemplate {attrs}><{child}</SegmentTemplate>")
            }
            s => format!("<SegmentTemplate {s}/>"),
        };
        let rep = video_rep("v", &wrap(rep));
        mpd(
            VOD_16,
            &format!(
                "<Period>{}<AdaptationSet id=\"1\" mimeType=\"video/mp4\">{}{rep}\
                 </AdaptationSet></Period>",
                wrap(period),
                wrap(set)
            ),
        )
    };
    let both = vec!["/dash/s5.m4s", "/dash/s6.m4s"];
    check_manifests(
        &proxy,
        vec![
            (
                "one attribute group per level",
                levels(
                    r#"timescale="1000" duration="8000""#,
                    r#"initialization="i.mp4" startNumber="5""#,
                    r#"media="s$Number$.m4s""#,
                ),
                both.clone(),
            ),
            (
                "period only",
                levels(
                    r#"timescale="1000" duration="8000" initialization="i.mp4" startNumber="5" media="s$Number$.m4s""#,
                    "",
                    "",
                ),
                both.clone(),
            ),
            (
                "the lower level wins",
                levels(
                    r#"timescale="1000" duration="8000" initialization="i.mp4" startNumber="1" media="wrong$Number$.m4s""#,
                    r#"media="s$Number$.m4s" startNumber="3""#,
                    r#"startNumber="5""#,
                ),
                both.clone(),
            ),
            (
                "timeline from the set, media from the representation",
                levels(
                    r#"timescale="1000""#,
                    r#"initialization="i.mp4" startNumber="5"<SegmentTimeline><S t="0" d="8000" r="1"/></SegmentTimeline>"#,
                    r#"media="s$Number$.m4s""#,
                ),
                both,
            ),
        ],
    )
    .await;
}

fn rep(id: &str, bandwidth: u32, size: Option<(u32, u32)>) -> String {
    match size {
        Some((w, h)) => format!(
            "<Representation id=\"{id}\" bandwidth=\"{bandwidth}\" width=\"{w}\" height=\"{h}\" \
             codecs=\"avc1.64001f\"/>"
        ),
        None => {
            format!("<Representation id=\"{id}\" bandwidth=\"{bandwidth}\" codecs=\"mp4a.40.2\"/>")
        }
    }
}

fn set(id: u32, kind: &str, lang: &str, reps: &[String]) -> String {
    let lang = match lang {
        "" => String::new(),
        lang => format!(" lang=\"{lang}\""),
    };
    format!(
        "<AdaptationSet id=\"{id}\" mimeType=\"{kind}/mp4\"{lang}><SegmentTemplate \
         initialization=\"$RepresentationID$-init.mp4\" media=\"$RepresentationID$-$Number$.m4s\" \
         startNumber=\"1\" timescale=\"1\" duration=\"4\"/>{}</AdaptationSet>",
        reps.concat()
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn c6_variants_follow_the_best_match_in_every_period() {
    let (hd, sd) = (Some((1920, 1080)), Some((1280, 720)));
    let periods = [
        // Ids, order and exact bandwidths all differ between the periods.
        [
            set(
                1,
                "video",
                "",
                &[rep("v1080", 5_000_000, hd), rep("v720", 3_000_000, sd)],
            ),
            set(2, "audio", "en", &[rep("a-en", 128_000, None)]),
            set(3, "audio", "fr", &[rep("a-fr", 128_000, None)]),
        ],
        [
            set(10, "audio", "fr", &[rep("b-fr", 96_000, None)]),
            set(11, "audio", "en", &[rep("b-en", 96_000, None)]),
            set(
                12,
                "video",
                "",
                &[rep("b720", 2_800_000, sd), rep("b1080", 4_900_000, hd)],
            ),
        ],
        // No 1080p here: the best there is has to do.
        [
            set(20, "video", "", &[rep("c720", 2_500_000, sd)]),
            set(21, "audio", "en", &[rep("c-en", 96_000, None)]),
            set(22, "audio", "fr", &[rep("c-fr", 96_000, None)]),
        ],
    ];
    let periods: String = periods
        .iter()
        .map(|sets| format!("<Period duration=\"PT8S\">{}</Period>", sets.concat()))
        .collect();
    let manifest = mpd(
        r#"type="static" mediaPresentationDuration="PT24S""#,
        &periods,
    );
    let origin = dash_origin(move |_| manifest.clone());
    let proxy = Proxy::start(&[]).await;
    let master = text(&manifest_url(&proxy, &origin, "")).await.unwrap();

    let mut failures = Vec::new();
    let videos = variants(&master);
    let audios = renditions(&master);
    for (list, key, value, reps) in [
        (
            &videos,
            "RESOLUTION",
            "1920x1080",
            ["v1080", "b1080", "c720"],
        ),
        (&videos, "RESOLUTION", "1280x720", ["v720", "b720", "c720"]),
        (&audios, "LANGUAGE", "en", ["a-en", "b-en", "c-en"]),
        (&audios, "LANGUAGE", "fr", ["a-fr", "b-fr", "c-fr"]),
    ] {
        let Some((_, url)) = list
            .iter()
            .find(|(line, _)| attr(line, key).as_deref() == Some(value))
        else {
            failures.push(format!("no {value} in:\n{master}"));
            continue;
        };
        let expected: Vec<String> = reps
            .iter()
            .flat_map(|r| (1..=2).map(move |n| format!("/dash/{r}-{n}.m4s")))
            .collect();
        let playlist = text(url).await.unwrap();
        let paths = upstream_paths(&segments(&playlist)).await;
        if paths != expected {
            failures.push(format!("{value}: got {paths:?}, expected {expected:?}"));
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn c6_audio_only_manifest_gives_a_playable_master() {
    let manifest = mpd(
        VOD_16,
        &format!(
            "<Period>{}</Period>",
            set(1, "audio", "en", &[rep("radio", 128_000, None)])
        ),
    );
    let origin = dash_origin(move |_| manifest.clone());
    let proxy = Proxy::start(&[]).await;
    let paths = played(&manifest_url(&proxy, &origin, "")).await.unwrap();
    let expected = [1, 2, 3, 4].map(|n| format!("/dash/radio-{n}.m4s"));
    assert_eq!(paths, expected);
}

// ===========================================================================
// C7: single-file addressing
// ===========================================================================

/// ISO BMFF `sidx` with the given (size, duration) references.
fn sidx(version: u8, timescale: u32, references: &[(u32, u32)]) -> Vec<u8> {
    let mut data = vec![version, 0, 0, 0];
    data.extend(1u32.to_be_bytes());
    data.extend(timescale.to_be_bytes());
    data.extend(vec![0; if version == 0 { 8 } else { 16 }]);
    data.extend((references.len() as u32).to_be_bytes());
    for (size, duration) in references {
        data.extend(size.to_be_bytes());
        data.extend(duration.to_be_bytes());
        data.extend([0x90, 0, 0, 0]);
    }
    mp4_box(b"sidx", &[&data])
}

#[tokio::test(flavor = "multi_thread")]
async fn c7_missing_init_range_means_the_bytes_before_the_index() {
    let init = mp4_box(b"ftyp", &[&[b'i'; 92]]);
    let parts = [
        mp4_box(b"moof", &[&[b'1'; 72]]),
        mp4_box(b"moof", &[&[b'2'; 52]]),
    ];
    let index = sidx(0, 1, &[(80, 4), (60, 4)]);
    let range = format!("{}-{}", init.len(), init.len() + index.len() - 1);
    let media = [&init[..], &index, &parts[0], &parts[1]].concat();
    let manifest = based(
        ["", "", "", "all.mp4"],
        "",
        &format!("<SegmentBase indexRange=\"{range}\"/>"),
    );
    let origin = Mock::start(move |hit| match hit.path() {
        "/dash/m.mpd" => ok(manifest.clone()),
        _ => ok(media.clone()),
    });
    let proxy = Proxy::start(&[]).await;
    let playlist = media_playlist(&manifest_url(&proxy, &origin, ""))
        .await
        .unwrap();
    let mut bodies = Vec::new();
    for link in maps(&playlist).iter().chain(&segments(&playlist)) {
        bodies.push(get(link).await.unwrap().body);
    }
    let sizes: Vec<usize> = bodies.iter().map(Vec::len).collect();
    assert_eq!(sizes, [100, 80, 60], "init and segment sizes\n{playlist}");
    assert!(bodies == [&init[..], &parts[0], &parts[1]], "wrong bytes");
}

#[tokio::test(flavor = "multi_thread")]
async fn c7_segment_list_keeps_range_together_with_source_url() {
    let media: Vec<u8> = (0..250u8).collect();
    let bytes = media.clone();
    let manifest = based(
        ["", "", "", ""],
        "",
        r#"<SegmentList timescale="1" duration="2"><Initialization sourceURL="all.mp4" range="0-49"/><SegmentURL media="all.mp4" mediaRange="50-149"/><SegmentURL media="all.mp4" mediaRange="150-249"/></SegmentList>"#,
    );
    let origin = Mock::start(move |hit| match hit.path() {
        "/dash/m.mpd" => ok(manifest.clone()),
        "/dash/all.mp4" => ok(media.clone()),
        _ => status(404),
    });
    let proxy = Proxy::start(&[]).await;
    let playlist = media_playlist(&manifest_url(&proxy, &origin, ""))
        .await
        .unwrap();
    let mut bodies = Vec::new();
    for link in maps(&playlist).iter().chain(&segments(&playlist)) {
        bodies.push(get(link).await.unwrap().body);
    }
    let expected = [&bytes[..50], &bytes[50..150], &bytes[150..]];
    assert!(bodies == expected, "got {bodies:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn c7_segment_base_without_drm_is_streamed() {
    let first = vec![0x42u8; 100_000];
    let sent = first.clone();
    let manifest = based(
        ["", "", "", "all.mp4"],
        "",
        r#"<SegmentBase><Initialization range="0-99"/></SegmentBase>"#,
    );
    let origin = Mock::start(move |hit| match (hit.path(), hit.header("range")) {
        ("/dash/m.mpd", _) => ok(manifest.clone()),
        (_, Some("bytes=0-99")) => ok(vec![0x41; 100]),
        // A long file on a slow server: this request never finishes.
        _ => {
            let body = Body::Endless(sent.clone(), vec![0x43; 500], Duration::from_millis(100));
            let mut reply = Reply::new(206, "video/mp4", body);
            let range = "bytes 100-4999999999/5000000000".to_string();
            reply.headers.push(("Content-Range", range));
            reply
        }
    });
    let proxy = Proxy::start(&[]).await;
    let playlist = media_playlist(&manifest_url(&proxy, &origin, ""))
        .await
        .unwrap();
    let links = segments(&playlist);
    assert_eq!(links.len(), 1, "{playlist}");
    let received = tokio::time::timeout(Duration::from_secs(10), async {
        let mut resp = send(client().get(&links[0])).await.expect("request failed");
        assert_eq!(resp.status().as_u16() / 100, 2, "segment status");
        let mut body = Vec::new();
        while body.len() < first.len() {
            let chunk = resp.chunk().await.expect("stream broke");
            body.extend(chunk.expect("stream ended early"));
        }
        body
    })
    .await
    .expect("no data within 10 s although the server sent 100 kB: segment is buffered");
    assert!(received[..first.len()] == first, "wrong bytes");
}

// ===========================================================================
// C8: decryption.  Fixtures are encrypted here with the `aes` crate, so the
// expected plaintext does not depend on the product's decrypter.
// ===========================================================================

use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};

fn mp4_box(kind: &[u8; 4], parts: &[&[u8]]) -> Vec<u8> {
    let size: usize = 8 + parts.iter().map(|p| p.len()).sum::<usize>();
    let mut out = (size as u32).to_be_bytes().to_vec();
    out.extend_from_slice(kind);
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn full_box(kind: &[u8; 4], version: u8, flags: u32, parts: &[&[u8]]) -> Vec<u8> {
    let head = ((u32::from(version) << 24) | flags).to_be_bytes();
    mp4_box(kind, &[&head, &parts.concat()])
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn hex_key() -> [u8; 16] {
    hex::decode(KEY_HEX).unwrap().try_into().unwrap()
}

#[derive(Clone, Copy, PartialEq)]
enum Scheme {
    Cenc,
    Cens(usize, usize),
    Cbc1,
    Cbcs(usize, usize),
}

impl Scheme {
    fn fourcc(self) -> &'static [u8; 4] {
        match self {
            Scheme::Cenc => b"cenc",
            Scheme::Cens(..) => b"cens",
            Scheme::Cbc1 => b"cbc1",
            Scheme::Cbcs(..) => b"cbcs",
        }
    }
}

fn aes_block(cipher: &aes::Aes128, block: [u8; 16]) -> [u8; 16] {
    let mut block = GenericArray::from(block);
    cipher.encrypt_block(&mut block);
    block.into()
}

/// Encrypt one sample in place.  `ranges` are (clear, protected) byte counts;
/// none means the whole sample.
fn encrypt_sample(scheme: Scheme, iv: &[u8], sample: &mut [u8], ranges: &[(u16, u32)]) {
    let cipher = aes::Aes128::new(&GenericArray::from(hex_key()));
    let mut full_iv = [0u8; 16];
    full_iv[..iv.len()].copy_from_slice(iv);
    let ranges: Vec<(usize, usize)> = match ranges {
        [] => vec![(0, sample.len())],
        r => r.iter().map(|&(c, p)| (c.into(), p as usize)).collect(),
    };
    let mut counter = u128::from_be_bytes(full_iv);
    let mut keystream = [0u8; 16];
    let mut used = 16;
    let mut chain = full_iv;
    let mut offset = 0;
    for (clear, protected) in ranges {
        offset += clear;
        let range = &mut sample[offset..offset + protected];
        offset += protected;
        if let Scheme::Cbcs(..) = scheme {
            chain = full_iv;
        }
        for (i, block) in range.chunks_mut(16).enumerate() {
            let in_pattern = match scheme {
                Scheme::Cens(c, s) | Scheme::Cbcs(c, s) if c + s > 0 => i % (c + s) < c,
                _ => true,
            };
            let whole = block.len() == 16;
            match scheme {
                Scheme::Cenc | Scheme::Cens(..) => {
                    if !in_pattern || (!whole && scheme != Scheme::Cenc) {
                        continue;
                    }
                    for byte in block {
                        if used == 16 {
                            keystream = aes_block(&cipher, counter.to_be_bytes());
                            counter = counter.wrapping_add(1);
                            used = 0;
                        }
                        *byte ^= keystream[used];
                        used += 1;
                    }
                }
                Scheme::Cbc1 | Scheme::Cbcs(..) => {
                    if !in_pattern || !whole {
                        continue;
                    }
                    let input: [u8; 16] = std::array::from_fn(|i| block[i] ^ chain[i]);
                    chain = aes_block(&cipher, input);
                    block.copy_from_slice(&chain);
                }
            }
        }
    }
}

/// What the `tenc` box and the fragments of one encrypted track look like.
#[derive(Clone)]
struct Drm {
    scheme: Scheme,
    tenc_version: u8,
    /// Per-sample IV size; 0 means a constant IV from `tenc`.
    iv_size: u8,
    /// Sample sizes come from `trex` instead of `trun`.
    trex_sizes: bool,
}

impl Drm {
    fn new(scheme: Scheme) -> Self {
        let version = match scheme {
            Scheme::Cens(..) | Scheme::Cbcs(..) => 1,
            _ => 0,
        };
        let iv_size = if scheme == Scheme::Cbc1 { 16 } else { 8 };
        Drm {
            scheme,
            tenc_version: version,
            iv_size,
            trex_sizes: false,
        }
    }
    fn iv(&self, index: usize) -> Vec<u8> {
        match self.iv_size {
            0 => (0..16u8).map(|i| 0x30 + i).collect(),
            n => (0..n).map(|i| 0x50 + i + 17 * index as u8).collect(),
        }
    }
    fn tenc(&self) -> Vec<u8> {
        let pattern = match self.scheme {
            Scheme::Cens(c, s) | Scheme::Cbcs(c, s) => (c * 16 + s) as u8,
            _ => 0,
        };
        let mut data = vec![0, pattern, 1, self.iv_size];
        data.extend(hex::decode(KID_HEX).unwrap());
        if self.iv_size == 0 {
            data.push(16);
            data.extend(self.iv(0));
        }
        full_box(b"tenc", self.tenc_version, 0, &[&data])
    }
    fn sinf(&self, original: &[u8; 4]) -> Vec<u8> {
        let frma = mp4_box(b"frma", &[original]);
        let schm = full_box(b"schm", 0, 0, &[self.scheme.fourcc(), &words(&[0x10000])]);
        let schi = mp4_box(b"schi", &[&self.tenc()]);
        mp4_box(b"sinf", &[&frma, &schm, &schi])
    }
}

fn video_entry(kind: &[u8; 4], extra: &[u8]) -> Vec<u8> {
    let mut fixed = vec![0u8; 78];
    fixed[7] = 1; // data reference index
    fixed[24..28].copy_from_slice(&[0x05, 0x00, 0x02, 0xD0]); // 1280x720
    fixed[40..42].copy_from_slice(&[0, 1]); // frame count
    fixed[74..78].copy_from_slice(&[0, 24, 0xff, 0xff]);
    let avcc = mp4_box(b"avcC", &[&[1, 0x64, 0, 0x1f, 0xff, 0xe0, 0]]);
    mp4_box(kind, &[&fixed, &avcc, extra])
}

fn audio_entry(kind: &[u8; 4], extra: &[u8]) -> Vec<u8> {
    let mut fixed = vec![0u8; 28];
    fixed[7] = 1;
    fixed[17] = 2; // channels
    fixed[19] = 16; // sample size
    fixed[24..26].copy_from_slice(&48000u16.to_be_bytes());
    mp4_box(kind, &[&fixed, extra])
}

/// A clear non-AAC audio sample entry with a child box of its own.
fn ec3_entry() -> Vec<u8> {
    audio_entry(
        b"ec-3",
        &mp4_box(b"dec3", &[&[0x0c, 0x80, 0x20, 0x0f, 0x00]]),
    )
}

fn trak(id: u32, handler: &[u8; 4], entry: &[u8]) -> Vec<u8> {
    let tkhd = full_box(b"tkhd", 0, 3, &[&words(&[0, 0, id, 0, 0]), &[0; 60]]);
    let mdhd = full_box(b"mdhd", 0, 0, &[&words(&[0, 0, 1000, 0, 0x55c40000])]);
    let hdlr = full_box(b"hdlr", 0, 0, &[&words(&[0]), handler, &[0; 13]]);
    let stsd = full_box(b"stsd", 0, 0, &[&words(&[1]), entry]);
    let stbl = mp4_box(b"stbl", &[&stsd]);
    let minf = mp4_box(b"minf", &[&stbl]);
    mp4_box(b"trak", &[&tkhd, &mp4_box(b"mdia", &[&mdhd, &hdlr, &minf])])
}

/// `ftyp` + `moov`; `trex` gives (track, default sample size).
fn init_segment(traks: &[Vec<u8>], trex: &[(u32, u32)]) -> Vec<u8> {
    let ftyp = mp4_box(b"ftyp", &[b"iso6", &words(&[0]), b"iso6"]);
    let mvhd = full_box(b"mvhd", 0, 0, &[&words(&[0, 0, 1000, 0]), &[0; 80]]);
    let trex: Vec<u8> = trex
        .iter()
        .flat_map(|&(track, size)| full_box(b"trex", 0, 0, &[&words(&[track, 1, 1000, size, 0])]))
        .collect();
    let mvex = mp4_box(b"mvex", &[&trex]);
    let moov = mp4_box(b"moov", &[&mvhd, &traks.concat(), &mvex]);
    [ftyp, moov].concat()
}

fn video_init(drm: &Drm, default_size: u32) -> Vec<u8> {
    let entry = video_entry(b"encv", &drm.sinf(b"avc1"));
    init_segment(&[trak(1, b"vide", &entry)], &[(1, default_size)])
}

/// One sample of a test fragment.
#[derive(Clone)]
struct Sample {
    plain: Vec<u8>,
    ranges: Vec<(u16, u32)>,
}

fn sample(seed: u8, len: usize, ranges: &[(u16, u32)]) -> Sample {
    let plain = (0..len).map(|i| (i as u8).wrapping_mul(7) ^ seed).collect();
    Sample {
        plain,
        ranges: ranges.to_vec(),
    }
}

/// Track of a fragment: its sample runs (one `trun` each), encrypted or not.
struct Traf<'a> {
    track: u32,
    drm: Option<&'a Drm>,
    runs: Vec<Vec<Sample>>,
}

/// `moof` + `mdat`.
fn fragment(trafs: &[Traf]) -> Vec<u8> {
    let mut mdat = Vec::new();
    // For every run: where its data starts within `mdat`.
    let mut offsets = Vec::new();
    for traf in trafs {
        let mut index = 0;
        for run in &traf.runs {
            offsets.push(mdat.len());
            for s in run {
                let mut data = s.plain.clone();
                if let Some(drm) = traf.drm {
                    encrypt_sample(drm.scheme, &drm.iv(index), &mut data, &s.ranges);
                }
                mdat.extend(data);
                index += 1;
            }
        }
    }
    let moof = |base: usize| {
        let mut offset = offsets.iter();
        let mut body = full_box(b"mfhd", 0, 0, &[&words(&[1])]);
        for traf in trafs {
            let sizes_in_trex = traf.drm.is_some_and(|d| d.trex_sizes);
            let mut parts = full_box(b"tfhd", 0, 0x020000, &[&words(&[traf.track])]);
            parts.extend(full_box(b"tfdt", 0, 0, &[&words(&[0])]));
            for run in &traf.runs {
                let start = (base + offset.next().unwrap()) as u32;
                let mut data = words(&[run.len() as u32, start]);
                if !sizes_in_trex {
                    for s in run {
                        data.extend(words(&[s.plain.len() as u32]));
                    }
                }
                let flags = if sizes_in_trex { 0x001 } else { 0x201 };
                parts.extend(full_box(b"trun", 0, flags, &[&data]));
            }
            let samples: Vec<&Sample> = traf.runs.iter().flatten().collect();
            let subsamples = samples.iter().any(|s| !s.ranges.is_empty());
            if let Some(drm) = traf.drm.filter(|d| d.iv_size > 0 || subsamples) {
                let mut data = words(&[samples.len() as u32]);
                for (i, s) in samples.iter().enumerate() {
                    if drm.iv_size > 0 {
                        data.extend(drm.iv(i));
                    }
                    if subsamples {
                        data.extend((s.ranges.len() as u16).to_be_bytes());
                        for (clear, protected) in &s.ranges {
                            data.extend(clear.to_be_bytes());
                            data.extend(protected.to_be_bytes());
                        }
                    }
                }
                let flags = if subsamples { 2 } else { 0 };
                parts.extend(full_box(b"senc", 0, flags, &[&data]));
            }
            body.extend(mp4_box(b"traf", &[&parts]));
        }
        mp4_box(b"moof", &[&body])
    };
    let base = moof(0).len() + 8;
    [moof(base), mp4_box(b"mdat", &[&mdat])].concat()
}

/// (type, start, payload) of the boxes in `data`.
fn boxes(data: &[u8]) -> Vec<([u8; 4], usize, &[u8])> {
    let mut found = Vec::new();
    let mut at = 0;
    while at + 8 <= data.len() {
        let size = u32::from_be_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        if size < 8 || at + size > data.len() {
            break;
        }
        let kind = data[at + 4..at + 8].try_into().unwrap();
        found.push((kind, at, &data[at + 8..at + size]));
        at += size;
    }
    found
}

/// Samples of `track` as a player reads them: through `trun` offsets and sizes.
fn samples_of(media: &[u8], track: u32, default_size: u32) -> Result<Vec<Vec<u8>>, String> {
    let mut samples = Vec::new();
    let word = |d: &[u8], at: usize| -> Result<u32, String> {
        let bytes = d.get(at..at + 4).ok_or("short box")?;
        Ok(u32::from_be_bytes(bytes.try_into().unwrap()))
    };
    for (kind, moof_start, moof) in boxes(media) {
        if &kind != b"moof" {
            continue;
        }
        for (_, _, traf) in boxes(moof).into_iter().filter(|b| &b.0 == b"traf") {
            let children = boxes(traf);
            let tfhd = children.iter().find(|b| &b.0 == b"tfhd").ok_or("no tfhd")?;
            if word(tfhd.2, 4)? != track {
                continue;
            }
            let flags = word(tfhd.2, 0)? & 0xff_ffff;
            let mut size = default_size;
            if flags & 0x10 != 0 {
                let skip = [0x01, 0x02, 0x08].map(|f| (flags & f != 0) as usize);
                size = word(tfhd.2, 8 + skip[0] * 8 + skip[1] * 4 + skip[2] * 4)?;
            }
            let mut at = moof_start;
            for (_, _, trun) in children.iter().filter(|b| &b.0 == b"trun") {
                let flags = word(trun, 0)? & 0xff_ffff;
                let count = word(trun, 4)? as usize;
                let mut field = 8;
                if flags & 0x1 != 0 {
                    at = (moof_start as i64 + i64::from(word(trun, field)? as i32)) as usize;
                    field += 4;
                }
                field += 4 * (flags & 0x4 != 0) as usize;
                for _ in 0..count.min(1000) {
                    let mut this = size;
                    for bit in [0x100, 0x200, 0x400, 0x800] {
                        if flags & bit != 0 {
                            if bit == 0x200 {
                                this = word(trun, field)?;
                            }
                            field += 4;
                        }
                    }
                    let data = media.get(at..at + this as usize);
                    samples.push(data.ok_or("sample outside the file")?.to_vec());
                    at += this as usize;
                }
            }
        }
    }
    Ok(samples)
}

/// Origin serving `init.mp4` and `seg-1.m4s` as given.
fn drm_origin(init: Vec<u8>, media: Vec<u8>) -> Mock {
    let manifest = mpd(
        r#"type="static" mediaPresentationDuration="PT4S""#,
        &format!("<Period>{}</Period>", video(&numbered("seg"))),
    );
    Mock::start(move |hit| match hit.path() {
        "/dash/m.mpd" => ok(manifest.clone()),
        "/dash/seg-init.mp4" => ok(init.clone()),
        "/dash/seg-1.m4s" => ok(media.clone()),
        _ => status(404),
    })
}

fn keys() -> String {
    format!("&key_id={KID_HEX}&key={KEY_HEX}")
}

/// (init segment, media segment) as served to a player that has the keys.
async fn decrypt(proxy: &Proxy, init: &[u8], media: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let origin = drm_origin(init.to_vec(), media.to_vec());
    let playlist = media_playlist(&manifest_url(proxy, &origin, &keys())).await?;
    let mut bodies = Vec::new();
    for link in [maps(&playlist), segments(&playlist)] {
        let link = link.first().ok_or(format!("incomplete:\n{playlist}"))?;
        let answer = get(link).await?;
        if answer.status != 200 {
            return Err(format!("status {}: {}", answer.status, answer.text()));
        }
        bodies.push(answer.body);
    }
    let media = bodies.pop().unwrap();
    Ok((bodies.pop().unwrap(), media))
}

fn plain(runs: &[Vec<Sample>]) -> Vec<Vec<u8>> {
    runs.iter().flatten().map(|s| s.plain.clone()).collect()
}

fn mismatch(got: &[Vec<u8>], expected: &[Vec<u8>]) -> Option<String> {
    if got == expected {
        return None;
    }
    let bad: Vec<usize> = (0..expected.len())
        .filter(|&i| got.get(i) != Some(&expected[i]))
        .collect();
    Some(format!(
        "{} samples instead of {}, wrong samples: {bad:?}",
        got.len(),
        expected.len()
    ))
}

/// Decrypt one video track made of `fragments` and compare every sample.
async fn check_drm(drm: Drm, fragments: Vec<Vec<Vec<Sample>>>) {
    let default_size = fragments[0][0][0].plain.len() as u32;
    let default_size = if drm.trex_sizes { default_size } else { 0 };
    let init = video_init(&drm, default_size);
    let mut media = Vec::new();
    let mut expected = Vec::new();
    for runs in fragments {
        expected.extend(plain(&runs));
        media.extend(fragment(&[Traf {
            track: 1,
            drm: Some(&drm),
            runs,
        }]));
    }
    // The fixture must really be encrypted.
    let raw = samples_of(&media, 1, default_size).unwrap();
    assert!(raw.len() == expected.len() && raw != expected, "SETUP");
    let proxy = Proxy::start(&[]).await;
    let (_, out) = decrypt(&proxy, &init, &media).await.unwrap();
    let got = samples_of(&out, 1, default_size).unwrap();
    if let Some(problem) = mismatch(&got, &expected) {
        panic!("{problem}");
    }
}

/// Block-aligned protected ranges covering the whole sample, as packagers write them.
const SUBSAMPLES: [(u16, u32); 2] = [(5, 32), (11, 48)];

fn subsampled(seed: u8) -> Sample {
    sample(seed, 96, &SUBSAMPLES)
}

/// Guard: passes on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn guard_c8_cenc_decryption() {
    let runs = vec![vec![
        subsampled(1),
        subsampled(2),
        sample(3, 80, &[(0, 80)]),
    ]];
    check_drm(Drm::new(Scheme::Cenc), vec![runs]).await;
}

/// Guard: passes on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn guard_c8_cbcs_pattern_decryption() {
    let s = |seed| sample(seed, 400, &[(7, 343), (2, 48)]);
    check_drm(Drm::new(Scheme::Cbcs(1, 9)), vec![vec![vec![s(1), s(2)]]]).await;
}

/// Guard: the init segment served with keys announces clear AVC.
/// Passes on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn guard_c8_init_segment_is_declared_clear() {
    let drm = Drm::new(Scheme::Cenc);
    let media = fragment(&[Traf {
        track: 1,
        drm: Some(&drm),
        runs: vec![vec![subsampled(1)]],
    }]);
    let proxy = Proxy::start(&[]).await;
    let (init, _) = decrypt(&proxy, &video_init(&drm, 0), &media).await.unwrap();
    assert!(find(&init, b"avc1").is_some(), "no avc1 entry");
    assert!(find(&init, b"encv").is_none(), "still says encv");
}

/// Guard: passes on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn guard_c8_several_moof_mdat_pairs() {
    let pair = |seed| vec![vec![subsampled(seed), subsampled(seed + 1)]];
    check_drm(Drm::new(Scheme::Cenc), vec![pair(1), pair(5), pair(9)]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn c8_several_truns_per_traf() {
    let runs = vec![
        vec![subsampled(1), subsampled(2)],
        vec![subsampled(3)],
        vec![sample(4, 60, &[(4, 56)])],
    ];
    check_drm(Drm::new(Scheme::Cenc), vec![runs]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn c8_cbcs_0_0_encrypts_whole_samples() {
    let runs = vec![vec![sample(1, 160, &[]), sample(2, 83, &[])]];
    check_drm(Drm::new(Scheme::Cbcs(0, 0)), vec![runs]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn c8_constant_iv_without_senc() {
    let mut drm = Drm::new(Scheme::Cbcs(0, 0));
    drm.iv_size = 0;
    let runs = vec![vec![sample(1, 96, &[]), sample(2, 70, &[])]];
    check_drm(drm, vec![runs]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn c8_tenc_version_0_with_constant_iv() {
    let mut drm = Drm::new(Scheme::Cbcs(0, 0));
    (drm.iv_size, drm.tenc_version) = (0, 0);
    let s = |seed| sample(seed, 96, &[(16, 80)]);
    check_drm(drm, vec![vec![vec![s(1), s(2)]]]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn c8_cens_pattern() {
    let s = |seed| sample(seed, 500, &[(9, 400), (3, 88)]);
    check_drm(Drm::new(Scheme::Cens(1, 9)), vec![vec![vec![s(1), s(2)]]]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn c8_cbc1_chains_across_subsamples() {
    let s = |seed| sample(seed, 92, &[(5, 32), (7, 48)]);
    check_drm(Drm::new(Scheme::Cbc1), vec![vec![vec![s(1), s(2)]]]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn c8_cenc_keystream_continues_across_partial_blocks() {
    let s = |seed| sample(seed, 100, &[(3, 7), (2, 25), (1, 33), (4, 25)]);
    check_drm(Drm::new(Scheme::Cenc), vec![vec![vec![s(1), s(2)]]]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn c8_default_sample_sizes_come_from_trex() {
    let mut drm = Drm::new(Scheme::Cenc);
    drm.trex_sizes = true;
    let s = |seed| sample(seed, 75, &[]);
    check_drm(drm, vec![vec![vec![s(1), s(2), s(3)]]]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn c8_clear_tracks_stay_byte_identical() {
    let drm = Drm::new(Scheme::Cenc);
    let entry = video_entry(b"encv", &drm.sinf(b"avc1"));
    let init = init_segment(
        &[trak(1, b"vide", &entry), trak(2, b"soun", &ec3_entry())],
        &[(1, 0), (2, 0)],
    );
    let video = vec![vec![subsampled(1), subsampled(2)]];
    let audio = vec![vec![sample(9, 64, &[]), sample(10, 64, &[])]];
    let media = fragment(&[
        Traf {
            track: 1,
            drm: Some(&drm),
            runs: video.clone(),
        },
        Traf {
            track: 2,
            drm: None,
            runs: audio.clone(),
        },
    ]);
    let proxy = Proxy::start(&[]).await;
    let mut failures = Vec::new();
    match decrypt(&proxy, &init, &media).await {
        Ok((init, out)) => {
            if find(&init, &ec3_entry()).is_none() {
                failures.push("mixed file: the clear ec-3 sample entry changed".to_string());
            }
            for (track, runs) in [(1, &video), (2, &audio)] {
                match samples_of(&out, track, 0).map(|got| mismatch(&got, &plain(runs))) {
                    Ok(None) => {}
                    other => failures.push(format!("mixed file, track {track}: {other:?}")),
                }
            }
        }
        Err(e) => failures.push(format!("mixed file: {e}")),
    }
    // A track with nothing encrypted in it, played with keys.
    let init = init_segment(&[trak(2, b"soun", &ec3_entry())], &[(2, 0)]);
    let media = fragment(&[Traf {
        track: 2,
        drm: None,
        runs: audio,
    }]);
    match decrypt(&proxy, &init, &media).await {
        Ok((out_init, out_media)) => {
            if out_init != init {
                failures.push("clear audio: init segment changed".to_string());
            }
            if out_media != media {
                failures.push("clear audio: media segment changed".to_string());
            }
        }
        Err(e) => failures.push(format!("clear audio: {e}")),
    }
    assert_no_failures(failures);
}

/// Guard: passes on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn guard_c8_sidx_version_0_and_1() {
    let drm = Drm::new(Scheme::Cenc);
    let proxy = Proxy::start(&[]).await;
    let mut failures = Vec::new();
    for (version, gap) in [(0, 0), (1, 0), (1, 24)] {
        for encrypted in [false, true] {
            let track = |runs: &Vec<Vec<Sample>>| {
                fragment(&[Traf {
                    track: 1,
                    drm: encrypted.then_some(&drm),
                    runs: runs.clone(),
                }])
            };
            let runs = [
                vec![vec![subsampled(1)]],
                vec![vec![subsampled(2), subsampled(3)]],
            ];
            let parts = [track(&runs[0]), track(&runs[1])];
            let init = video_init(&drm, 0);
            let mut index = sidx(
                version,
                1,
                &[(parts[0].len() as u32, 2), (parts[1].len() as u32, 2)],
            );
            // `first_offset`: distance from the index to the first fragment.
            let gap_box = if gap == 0 {
                Vec::new()
            } else {
                mp4_box(b"free", &[&vec![0; gap - 8]])
            };
            let field = if version == 0 { 24 } else { 28 };
            let width = if version == 0 { 4 } else { 8 };
            index[field..field + width].copy_from_slice(&(gap as u64).to_be_bytes()[8 - width..]);
            let ranges = (init.len(), init.len() + index.len() - 1);
            let file = [&init[..], &index, &gap_box, &parts[0], &parts[1]].concat();
            let manifest = based(
                ["", "", "", "all.mp4"],
                "",
                &format!(
                    "<SegmentBase indexRange=\"{}-{}\"><Initialization range=\"0-{}\"/>\
                     </SegmentBase>",
                    ranges.0,
                    ranges.1,
                    ranges.0 - 1
                ),
            );
            let origin = Mock::start(move |hit| match hit.path() {
                "/dash/m.mpd" => ok(manifest.clone()),
                _ => ok(file.clone()),
            });
            let extra = if encrypted { keys() } else { String::new() };
            let name = format!("sidx v{version}, first_offset {gap}, encrypted {encrypted}");
            let playlist = match media_playlist(&manifest_url(&proxy, &origin, &extra)).await {
                Ok(playlist) => playlist,
                Err(e) => {
                    failures.push(format!("{name}: {e}"));
                    continue;
                }
            };
            let links = segments(&playlist);
            if links.len() != 2 {
                failures.push(format!("{name}: {} segments, expected 2", links.len()));
                continue;
            }
            for (i, link) in links.iter().enumerate() {
                let good = match get(link).await {
                    // With use_map the init segment is delivered separately.
                    Ok(a) if a.status == 200 => {
                        samples_of(&a.body, 1, 0).is_ok_and(|s| s == plain(&runs[i]))
                    }
                    _ => false,
                };
                if !good {
                    failures.push(format!("{name}: segment {i} is wrong"));
                }
            }
        }
    }
    assert_no_failures(failures);
}

// ===========================================================================
// C9: hostile input
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn c9_tiny_hostile_manifests_are_cheap() {
    let huge_repeat = timeline(r#"<S t="0" d="1" r="4000000000"/>"#);
    let huge_duration = format!("<Period>{}</Period>", video(&numbered("a")));
    let endless_live = timeline(r#"<S t="0" d="1" r="-1"/>"#);
    let mut failures = Vec::new();
    for (name, manifest) in [
        ("S@r of four billion", mpd(VOD_16, &huge_repeat)),
        (
            "a presentation of 100000 years",
            mpd(
                r#"type="static" mediaPresentationDuration="P100000Y""#,
                &huge_duration,
            ),
        ),
        (
            "live edge since 1970 with tiny segments",
            mpd(&live_attrs(0.0, "PT2S"), &endless_live),
        ),
        (
            "gigantic S@d and S@t",
            mpd(
                VOD_16,
                &timeline(r#"<S t="18446744073709551000" d="18446744073709551000" r="5"/>"#),
            ),
        ),
    ] {
        let origin = dash_origin(move |_| manifest.clone());
        let proxy = Arc::new(Proxy::start(&[]).await);
        let d = enc(&origin.url("/dash/m.mpd"));
        // The single variant's playlist, without going through the master.
        let target = format!("/proxy/mpd/playlist.m3u8?d={d}&profile_id=1_v_1000000");
        if let Err(e) = expect_cheap(&proxy, &target).await {
            failures.push(format!("{name}: {e}"));
        }
    }
    assert_no_failures(failures);
}

/// Memory stays flat while the request is answered, and the answer is a small
/// error.
async fn refused_cheaply(proxy: &Arc<Proxy>, url: &str) -> Result<(), String> {
    let target = url.strip_prefix(&proxy.url("")).ok_or("foreign link")?;
    expect_cheap(proxy, target).await?;
    let answer = get(url).await?;
    if answer.status >= 400 && answer.body.len() < 64 * 1024 {
        return Ok(());
    }
    Err(format!(
        "status {}, {} bytes",
        answer.status,
        answer.body.len()
    ))
}

/// A static presentation of `count` 4-second segments below `base`.
fn long_base(base: &str, count: usize) -> String {
    mpd(
        &format!(
            r#"type="static" mediaPresentationDuration="PT{}S""#,
            count * 4
        ),
        &format!(
            "<BaseURL>{base}/</BaseURL><Period>{}</Period>",
            video(&numbered("a"))
        ),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn c9_url_expansion_is_bounded() {
    let id = "i".repeat(40_000);
    let tokens = format!(
        "<Period><AdaptationSet id=\"1\" mimeType=\"video/mp4\"><SegmentTemplate \
         initialization=\"{}\" media=\"s$Number$.m4s\" duration=\"4\"/>{}</AdaptationSet></Period>",
        "$RepresentationID$".repeat(5_000),
        video_rep(&id, "")
    );
    // 65,535 fragments, each repeating the file's URL.
    let index = sidx(0, 1, &vec![(10, 2); 65_535]);
    let fragments = based(
        ["", "", "", &format!("{}.mp4", "f".repeat(7_000))],
        "",
        &format!(
            "<SegmentBase indexRange=\"0-{}\"/>",
            index.len().saturating_sub(1)
        ),
    );
    // Inherited attributes, copied into every one of many representations.
    let inherited = |attributes: &str| {
        let set = format!("<AdaptationSet mimeType=\"video/mp4\" {attributes}>");
        let many = "<Representation/>".repeat(3_000);
        mpd(
            VOD_16,
            &format!(
                "<Period>{set}{}{many}</AdaptationSet></Period>",
                numbered("a")
            ),
        )
    };
    let long = "a".repeat(50_000);
    let mut failures = Vec::new();
    for (name, manifest) in [
        ("a long inherited @id", inherited(&format!("id=\"{long}\""))),
        (
            "long inherited @codecs",
            inherited(&format!("codecs=\"{long}\"")),
        ),
        ("a long @id many times", mpd(VOD_16, &tokens)),
        ("a long BaseURL", long_base(&"b".repeat(20_000), 3_000)),
        (
            "URLs that are each acceptable",
            long_base(&"c".repeat(7_000), 5_000),
        ),
        ("a long URL per SIDX fragment", fragments),
    ] {
        let index = index.clone();
        let origin = Mock::start(move |hit| match hit.path() {
            "/dash/m.mpd" => ok(manifest.clone()),
            _ => ok(index.clone()),
        });
        let proxy = Arc::new(Proxy::start(&[]).await);
        let master = manifest_url(&proxy, &origin, "");
        let target = master.strip_prefix(&proxy.url("")).expect("SETUP");
        if let Err(e) = expect_cheap(&proxy, target).await {
            failures.push(format!("{name}, master: {e}"));
            continue;
        }
        let answer = get(&master).await.unwrap();
        let link = variants(&answer.text()).first().map(|v| v.1.clone());
        // Refusing the master already is as good.
        let url = link.unwrap_or(master);
        if let Err(e) = refused_cheaply(&proxy, &url).await {
            failures.push(format!("{name}: {e}"));
        }
    }
    assert_no_failures(failures);
}

/// Guard: passes on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn guard_c9_long_signed_urls_keep_working() {
    let manifest = long_base(&"s".repeat(3_000), 5_000);
    let origin = dash_origin(move |_| manifest.clone());
    let proxy = Proxy::start(&[]).await;
    let playlist = media_playlist(&manifest_url(&proxy, &origin, ""))
        .await
        .unwrap();
    assert_eq!(segments(&playlist).len(), 5_000);
}

#[tokio::test(flavor = "multi_thread")]
async fn c9_live_timelines_with_many_long_entries_are_cheap() {
    let entries = r#"<S t="0" d="1" r="99999999"/>"#.repeat(20_000);
    let manifest = mpd(&live_attrs(0.0, "PT2S"), &timeline(&entries));
    let origin = dash_origin(move |_| manifest.clone());
    let proxy = Arc::new(Proxy::start(&[]).await);
    let d = enc(&origin.url("/dash/m.mpd"));
    let target = format!("/proxy/mpd/playlist.m3u8?d={d}&profile_id=1_v_1000000");
    expect_cheap(&proxy, &target).await.unwrap();
}

/// A live manifest of one period, numbered from `first`.
fn live_from(start: f64, first: u32) -> String {
    let template = numbered("n").replace("startNumber=\"1\"", &format!("startNumber=\"{first}\""));
    mpd(
        &live_attrs(start, "PT0S"),
        &format!("<Period start=\"PT0S\">{}</Period>", video(&template)),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn c4_variant_links_keep_the_requested_address() {
    let manifest = live_from(now() - 100.0, 1);
    let moved = Arc::new(AtomicBool::new(false));
    let now_moved = Arc::clone(&moved);
    // The signed target of the entry address expires and is replaced.
    let origin = Mock::start(move |hit| {
        let moved = now_moved.load(Ordering::SeqCst);
        match hit.path() {
            "/dash/m.mpd" if moved => redirect("/dash/t2.mpd"),
            "/dash/m.mpd" => redirect("/dash/t1.mpd"),
            "/dash/t1.mpd" if moved => status(403),
            "/dash/t1.mpd" | "/dash/t2.mpd" => ok(manifest.clone()),
            _ => file(hit),
        }
    });
    let proxy = Proxy::start(&[]).await;
    let master = text(&manifest_url(&proxy, &origin, "")).await.unwrap();
    let link = variants(&master)[0].1.clone();
    assert_eq!(param(&link, "d"), Some(origin.url("/dash/m.mpd")));
    text(&link).await.unwrap();
    moved.store(true, Ordering::SeqCst);
    let playlist = text(&link).await.unwrap();
    assert_eq!(
        upstream_paths(&segments(&playlist)[..1]).await[0].get(..6),
        Some("/dash/"),
        "{playlist}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn c4_sequences_survive_a_new_redirect_target_on_every_fetch() {
    let attrs = live_attrs(now().floor() - 60.0, "PT0S");
    let first = video(&numbered("p0").replace("startNumber=\"1\"", "startNumber=\"500\""));
    let first = format!("<Period id=\"0\" start=\"PT0S\" duration=\"PT40S\">{first}</Period>");
    let second = video(&numbered("p1"));
    let second = format!("<Period id=\"1\" start=\"PT40S\">{second}</Period>");
    let both = mpd(&attrs, &format!("{first}{second}"));
    let one = mpd(&attrs, &second);
    let fetches = AtomicUsize::new(0);
    let origin = Mock::start(move |hit| match hit.path() {
        "/dash/m.mpd" => {
            let n = fetches.fetch_add(1, Ordering::SeqCst);
            redirect(&format!("/dash/t.mpd?token={n}"))
        }
        // The master and the first playlist still see both periods.
        "/dash/t.mpd" if matches!(hit.param("token").as_deref(), Some("0" | "1")) => {
            ok(both.clone())
        }
        "/dash/t.mpd" => ok(one.clone()),
        _ => file(hit),
    });
    let proxy = Proxy::start(&[env("APP__MPD__LIVE_PLAYLIST_DEPTH", 60)]).await;
    let master = text(&manifest_url(&proxy, &origin, "")).await.unwrap();
    let link = variants(&master)[0].1.clone();
    let old = text(&link).await.unwrap();
    let new = text(&link).await.unwrap();
    assert!(sequence(&new) >= sequence(&old), "{old}\n{new}");
    let number = |p: &str| tag(p, "EXT-X-DISCONTINUITY-SEQUENCE").unwrap_or(0.0);
    assert_eq!(number(&new), number(&old) + 1.0, "{old}\n{new}");
}

#[tokio::test(flavor = "multi_thread")]
async fn c4_sequences_are_not_shared_between_request_headers() {
    let start = now().floor() - 100.0;
    let (alice, bob) = (live_from(start, 5_000), live_from(start, 100));
    let origin = dash_origin(move |hit| match hit.header("authorization") {
        Some("alice") => alice.clone(),
        _ => bob.clone(),
    });
    let proxy = Proxy::start(&[]).await;
    let mut seen = Vec::new();
    for user in ["alice", "bob", "alice"] {
        let url = manifest_url(&proxy, &origin, &format!("&h_authorization={user}"));
        seen.push(sequence(&media_playlist(&url).await.unwrap()));
    }
    assert!(seen[0] >= 5_000.0 && seen[2] >= seen[0], "{seen:?}");
    assert!(seen[1] < 5_000.0, "{seen:?}");
}

/// Guard: passes on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn guard_c9_tiny_hostile_segments_are_cheap() {
    let drm = Drm::new(Scheme::Cenc);
    let good = fragment(&[Traf {
        track: 1,
        drm: Some(&drm),
        runs: vec![vec![subsampled(1)]],
    }]);
    // Overwrite the sample count of one box.
    let hostile = |kind: &[u8], offset: usize, value: u32| {
        let mut media = good.clone();
        let at = find(&media, kind).expect("SETUP") + offset;
        media[at..at + 4].copy_from_slice(&value.to_be_bytes());
        media
    };
    let mut failures = Vec::new();
    for (name, default_size, media) in [
        ("trun count", 0, hostile(b"trun", 8, u32::MAX)),
        ("senc count", 0, hostile(b"senc", 8, u32::MAX)),
        (
            "senc count with trex sizes",
            1,
            hostile(b"senc", 8, 100_000_000),
        ),
        ("trun count without fields", 0, {
            let mut media = hostile(b"trun", 8, 0x7fff_ffff);
            let at = find(&media, b"trun").unwrap() + 4;
            media[at..at + 4].copy_from_slice(&1u32.to_be_bytes());
            media
        }),
    ] {
        let origin = drm_origin(video_init(&drm, default_size), media);
        let proxy = Arc::new(Proxy::start(&[]).await);
        let playlist = media_playlist(&manifest_url(&proxy, &origin, &keys())).await;
        let links = segments(&playlist.unwrap());
        let target = links[0].strip_prefix(&proxy.url("")).expect("SETUP");
        if let Err(e) = expect_cheap(&proxy, target).await {
            failures.push(format!("{name}: {e}"));
        }
    }
    assert_no_failures(failures);
}

// ===========================================================================
// C10 - C14
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn c10_remux_to_ts_keeps_fmp4_output_and_warns_once() {
    let remux_warnings = |logs: String| {
        logs.lines()
            .filter(|l| l.contains("WARN") && l.to_lowercase().contains("remux"))
            .count()
    };
    let mut failures = Vec::new();
    for (name, setting, extra, warnings) in [
        ("config on", "true", "", 1),
        ("query on", "false", "&remux_to_ts=true", 0),
        ("off", "false", "", 0),
    ] {
        let proxy = Proxy::start(&[env("APP__MPD__REMUX_TO_TS", setting)]).await;
        let at_start = remux_warnings(proxy.logs());
        if at_start != warnings {
            failures.push(format!(
                "{name}: {at_start} WARN at start, expected {warnings}"
            ));
        }
        let origin = dash_origin(|_| {
            mpd(
                VOD_16,
                &format!("<Period>{}</Period>", video(&numbered("a"))),
            )
        });
        let playlist = media_playlist(&manifest_url(&proxy, &origin, extra))
            .await
            .unwrap();
        let (links, init) = (segments(&playlist), maps(&playlist));
        if init.len() != 1 {
            failures.push(format!("{name}: no EXT-X-MAP"));
        }
        let path = links[0].split('?').next().unwrap();
        if !(path.ends_with(".m4s") || path.ends_with(".mp4")) {
            failures.push(format!("{name}: segment link {path}"));
        }
        let answer = get(&links[0]).await.unwrap();
        if answer.header("content-type") != "video/mp4" || answer.text() != "body of /dash/a-1.m4s"
        {
            failures.push(format!(
                "{name}: segment is {:?} {:?}",
                answer.header("content-type"),
                answer.text()
            ));
        }
        // The warning is not repeated per request (the query switch may add one).
        let later = remux_warnings(proxy.logs());
        if name == "config on" && later != 1 {
            failures.push(format!("{name}: {later} WARN lines after some requests"));
        }
    }
    assert_no_failures(failures);
}

/// Segment paths of the media playlist, and the playlist itself.
async fn vod_with(proxy: &Proxy, extra: &str) -> (Vec<String>, String) {
    let origin = dash_origin(|_| {
        mpd(
            VOD_16,
            &format!("<Period>{}</Period>", video(&numbered("a"))),
        )
    });
    let playlist = media_playlist(&manifest_url(proxy, &origin, extra))
        .await
        .unwrap();
    (upstream_paths(&segments(&playlist)).await, playlist)
}

#[tokio::test(flavor = "multi_thread")]
async fn c11_skip_works_from_the_manifest_url() {
    let proxy = Proxy::start(&[]).await;
    let mut failures = Vec::new();
    for (skip, expected) in [
        ("0-4", vec![2, 3, 4]),
        ("4-8", vec![1, 3, 4]),
        ("0-4,12-16", vec![2, 3]),
        ("100-200", vec![1, 2, 3, 4]),
        ("garbage", vec![1, 2, 3, 4]),
    ] {
        let (paths, playlist) = vod_with(&proxy, &format!("&skip={skip}")).await;
        let expected: Vec<String> = expected
            .iter()
            .map(|n| format!("/dash/a-{n}.m4s"))
            .collect();
        if paths != expected {
            failures.push(format!("skip={skip}: {paths:?}"));
        }
        if skip == "4-8" && !playlist.contains("#EXT-X-DISCONTINUITY") {
            failures.push("skip=4-8: no discontinuity where segments are missing".to_string());
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn c11_start_offset_works_from_the_manifest_url() {
    let proxy = Proxy::start(&[]).await;
    let (_, playlist) = vod_with(&proxy, "&start_offset=-8").await;
    assert_eq!(playlist.matches("#EXT-X-START:").count(), 1, "{playlist}");
    assert!(playlist.contains("TIME-OFFSET=-8"), "{playlist}");
    let (_, playlist) = vod_with(&proxy, "").await;
    assert!(!playlist.contains("#EXT-X-START"), "{playlist}");
}

#[tokio::test(flavor = "multi_thread")]
async fn c11_response_header_options_reach_the_children() {
    for password_set in [false, true] {
        let env = if password_set {
            vec![password()]
        } else {
            vec![]
        };
        let proxy = Proxy::start(&env).await;
        let auth = if password_set {
            format!("&api_password={}", enc(PASSWORD))
        } else {
            String::new()
        };
        let (_, playlist) = vod_with(&proxy, &format!("&r_x-extra=yes{auth}")).await;
        for link in [&maps(&playlist)[0], &segments(&playlist)[0]] {
            let answer = get(link).await.unwrap();
            assert_eq!(answer.status, 200);
            assert_eq!(
                answer.header("x-extra"),
                "yes",
                "password {password_set}: {link}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn c11_base64_destination_is_accepted() {
    let proxy = Proxy::start(&[]).await;
    let origin = dash_origin(|_| {
        mpd(
            VOD_16,
            &format!("<Period>{}</Period>", video(&numbered("a"))),
        )
    });
    let url = origin.url("/dash/m.mpd");
    for d in [STANDARD.encode(&url), URL_SAFE_NO_PAD.encode(&url)] {
        let paths = played(&proxy.url(&format!("{MANIFEST}?d={}", enc(&d)))).await;
        assert_eq!(paths.unwrap()[0], "/dash/a-1.m4s", "d={d}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn c11_child_urls_are_byte_identical_for_identical_requests() {
    let headers = "&h_referer=a&h_x-one=1&h_x-two=2&h_x-three=3&h_x-four=4";
    for password_set in [false, true] {
        let env = if password_set {
            vec![password()]
        } else {
            vec![]
        };
        let proxy = Proxy::start(&env).await;
        let origin = dash_origin(|_| {
            mpd(
                VOD_16,
                &format!("<Period>{}</Period>", video(&numbered("a"))),
            )
        });
        let auth = if password_set {
            format!("&api_password={}", enc(PASSWORD))
        } else {
            String::new()
        };
        let url = manifest_url(&proxy, &origin, &format!("{headers}{auth}"));
        let mut seen = HashSet::new();
        for _ in 0..6 {
            let master = text(&url).await.unwrap();
            let playlist = text(&variants(&master)[0].1).await.unwrap();
            seen.insert(format!("{master}\n{playlist}"));
        }
        assert_eq!(seen.len(), 1, "password {password_set}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn c11_ids_are_encoded_in_child_urls() {
    let proxy = Proxy::start(&[]).await;
    let mut failures = Vec::new();
    for id in ["v 1", "a&amp;b=c", "x#y", "p%41+q"] {
        let template = numbered("a");
        let set = format!(
            "<AdaptationSet id=\"1\" mimeType=\"video/mp4\">{template}{}</AdaptationSet>",
            video_rep(id, "")
        );
        let manifest = mpd(VOD_16, &format!("<Period>{set}</Period>"));
        if let Err(e) = check_segments(
            &proxy,
            manifest,
            &[
                "/dash/a-1.m4s",
                "/dash/a-2.m4s",
                "/dash/a-3.m4s",
                "/dash/a-4.m4s",
            ],
        )
        .await
        {
            failures.push(format!("{id}: {e}"));
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn c12_init_is_not_fetched_when_not_needed() {
    let proxy = Proxy::start(&[]).await;
    let origin = dash_origin(|_| {
        mpd(
            VOD_16,
            &format!("<Period>{}</Period>", video(&numbered("a"))),
        )
    });
    let playlist = media_playlist(&manifest_url(&proxy, &origin, ""))
        .await
        .unwrap();
    upstream_paths(&segments(&playlist)).await;
    assert_eq!(origin.count("/dash/a-init.mp4"), 0, "{:?}", origin.paths());
}

#[tokio::test(flavor = "multi_thread")]
async fn c12_init_is_fetched_once_per_url_and_headers_until_it_expires() {
    let drm = Drm::new(Scheme::Cenc);
    let media = fragment(&[Traf {
        track: 1,
        drm: Some(&drm),
        runs: vec![vec![subsampled(1)]],
    }]);
    let init = video_init(&drm, 0);
    let manifest = mpd(
        VOD_16,
        &format!("<Period>{}</Period>", video(&numbered("seg"))),
    );
    let origin = Mock::start(move |hit| match hit.path() {
        "/dash/m.mpd" => ok(manifest.clone()),
        "/dash/seg-init.mp4" => ok(init.clone()),
        _ => ok(media.clone()),
    });
    let proxy = Proxy::start(&[env("APP__MPD__LIVE_INIT_CACHE_TTL", 3)]).await;
    let play = |user: &str| {
        let extra = format!("{}&h_authorization={user}", keys());
        let url = manifest_url(&proxy, &origin, &extra);
        async move {
            let playlist = media_playlist(&url).await.unwrap();
            let links = [maps(&playlist), segments(&playlist)].concat();
            for link in &links {
                assert_eq!(get(link).await.unwrap().status, 200);
            }
        }
    };
    let fetches = || origin.count("/dash/seg-init.mp4");
    let mut failures = Vec::new();
    let started = Instant::now();
    play("alice").await;
    if fetches() != 1 && started.elapsed() < Duration::from_secs(2) {
        failures.push(format!("{} init fetches for MAP and 4 segments", fetches()));
    }
    let before = fetches();
    play("bob").await;
    if fetches() == before {
        failures.push("another user's headers reused the cached init".to_string());
    }
    let owners: HashSet<String> = origin
        .hits()
        .iter()
        .filter(|h| h.path() == "/dash/seg-init.mp4")
        .filter_map(|h| h.header("authorization").map(str::to_string))
        .collect();
    if owners.len() != 2 {
        failures.push(format!("init fetched with headers of {owners:?}"));
    }
    // The only way to observe expiry is to let the configured time pass.
    tokio::time::sleep(Duration::from_millis(3300)).await;
    let before = fetches();
    play("alice").await;
    if fetches() == before {
        failures.push("init still cached after its TTL".to_string());
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn c13_unknown_profile_is_404() {
    let proxy = Proxy::start(&[]).await;
    let origin = dash_origin(|_| {
        mpd(
            VOD_16,
            &format!("<Period>{}</Period>", video(&numbered("a"))),
        )
    });
    let d = enc(&origin.url("/dash/m.mpd"));
    let url = proxy.url(&format!("/proxy/mpd/playlist.m3u8?d={d}&profile_id=nope"));
    assert_eq!(get(&url).await.unwrap().status, 404);
}

/// The manifest route answers 502 on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn c13_missing_destination_is_400() {
    let proxy = Proxy::start(&[]).await;
    for path in [MANIFEST, "/proxy/mpd/playlist.m3u8?profile_id=1"] {
        assert_eq!(get(&proxy.url(path)).await.unwrap().status, 400, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn c13_bad_keys_are_400() {
    let drm = Drm::new(Scheme::Cenc);
    let media = fragment(&[Traf {
        track: 1,
        drm: Some(&drm),
        runs: vec![vec![subsampled(1)]],
    }]);
    let origin = drm_origin(video_init(&drm, 0), media);
    let proxy = Proxy::start(&[]).await;
    let mut failures = Vec::new();
    for (name, extra) in [
        (
            "key not hex",
            format!("&key_id={KID_HEX}&key={}", "zz".repeat(16)),
        ),
        (
            "key_id not hex",
            format!("&key_id={}&key={KEY_HEX}", "zz".repeat(16)),
        ),
        ("key too short", format!("&key_id={KID_HEX}&key=c0c1")),
        ("key without key_id", format!("&key={KEY_HEX}")),
    ] {
        // Whichever step looks at the keys first has to say 400.
        let mut url = manifest_url(&proxy, &origin, &extra);
        let mut answered = get(&url).await.unwrap();
        for step in 0..2 {
            if answered.status != 200 {
                break;
            }
            let body = answered.text();
            url = match step {
                0 => variants(&body).first().map(|v| v.1.clone()),
                _ => segments(&body).first().cloned(),
            }
            .unwrap_or(url);
            answered = get(&url).await.unwrap();
        }
        if answered.status != 400 {
            failures.push(format!("{name}: status {}", answered.status));
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn c14_live_depth_honours_the_setting() {
    let mut failures = Vec::new();
    for depth in [4, 25] {
        let proxy = Proxy::start(&[env("APP__MPD__LIVE_PLAYLIST_DEPTH", depth)]).await;
        let manifest = mpd(
            &live_attrs(now() - 1000.0, "PT2S"),
            &format!("<Period start=\"PT0S\">{}</Period>", video(&numbered("n"))),
        );
        let origin = dash_origin(move |_| manifest.clone());
        let playlist = media_playlist(&manifest_url(&proxy, &origin, ""))
            .await
            .unwrap();
        let count = segments(&playlist).len();
        if count != depth {
            failures.push(format!("depth {depth}: {count} segments"));
        }
    }
    assert_no_failures(failures);
}

// ===========================================================================
// E1: Xtream paths
// ===========================================================================

/// The `username` under which a player addresses `panel`.
fn xc_user(panel: &str) -> String {
    mediaflow_proxy_light::xtream::auth::encode_username_token(panel, "bob", None)
}

#[tokio::test(flavor = "multi_thread")]
async fn e1_every_stream_path_form_reaches_the_panel() {
    let panel = Mock::start(|hit| ok(format!("body of {}", hit.full_path())));
    let proxy = Proxy::start(&[]).await;
    let user = xc_user(&panel.url(""));
    let mut failures = Vec::new();
    // (path, upstream path); `U` stands for the username.
    for (path, expected) in [
        ("/live/U/pw/7.ts", "/live/bob/pw/7.ts"),
        ("/live/U/pw/7", "/live/bob/pw/7"),
        ("/movie/U/pw/8.mp4", "/movie/bob/pw/8.mp4"),
        ("/movie/U/pw/8", "/movie/bob/pw/8"),
        ("/series/U/pw/9.mkv", "/series/bob/pw/9.mkv"),
        ("/series/U/pw/9", "/series/bob/pw/9"),
        ("/U/pw/10.ts", "/bob/pw/10.ts"),
        ("/U/pw/10", "/bob/pw/10"),
        (
            "/timeshift/U/pw/60/2024-01-01:10-00/11.ts",
            "/timeshift/bob/pw/60/2024-01-01:10-00/11.ts",
        ),
        (
            "/timeshift/U/pw/60/2024-01-01:10-00/11.m4v",
            "/timeshift/bob/pw/60/2024-01-01:10-00/11.m4v",
        ),
    ] {
        let url = proxy.url(&path.replace('U', &user));
        for method in ["GET", "HEAD"] {
            let before = panel.hits().len();
            let request = match method {
                "GET" => client().get(&url),
                _ => client().head(&url),
            };
            let answer = once(request).await.unwrap();
            let seen = panel.hits()[before..].iter().any(|h| h.path() == expected);
            let body_ok = method == "HEAD" || answer.text() == format!("body of {expected}");
            if answer.status != 200 || !seen || !body_ok {
                failures.push(format!(
                    "{method} {path}: status {} {:?}",
                    answer.status,
                    answer.text()
                ));
            }
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn e1_stalker_timeshift_query_reaches_the_panel() {
    let panel = Mock::start(|hit| ok(format!("body of {}", hit.path())));
    let proxy = Proxy::start(&[]).await;
    let url = proxy.url(&format!(
        "/streaming/timeshift.php?username={}&password=pw&stream=12&start=2024-01-01:10-00&duration=60",
        xc_user(&panel.url(""))
    ));
    let answer = get(&url).await.unwrap();
    assert_eq!(answer.status, 200, "{}", answer.text());
    let hit = panel.hits().pop().expect("panel not asked");
    assert_eq!(hit.path(), "/streaming/timeshift.php");
    for (name, value) in [
        ("username", "bob"),
        ("password", "pw"),
        ("stream", "12"),
        ("start", "2024-01-01:10-00"),
        ("duration", "60"),
    ] {
        assert_eq!(hit.param(name).as_deref(), Some(value), "{}", hit.target);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn e1_hls_links_given_by_the_panel_reach_the_panel() {
    let panel = Mock::start(|hit| match hit.path() {
        "/player_api.php" => ok(format!(
            r#"{{"url":"http://{}/hls/tok123/77.m3u8"}}"#,
            hit.host()
        )),
        "/hls/tok123/77.m3u8" => ok("#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXTINF:4,\ns.ts\n"),
        _ => status(404),
    });
    let proxy = Proxy::start(&[]).await;
    let url = proxy.url(&format!(
        "/player_api.php?username={}&password=pw",
        xc_user(&panel.url(""))
    ));
    let api: serde_json::Value = serde_json::from_str(&text(&url).await.unwrap()).unwrap();
    let mut link = api["url"].as_str().expect("url").to_string();
    assert!(link.starts_with(&proxy.url("/")), "not rewritten: {link}");
    let mut answer = get(&link).await.unwrap();
    for _ in 0..3 {
        if answer.status / 100 != 3 {
            break;
        }
        link = answer.header("location").to_string();
        answer = get(&link).await.unwrap();
    }
    assert_eq!(answer.status, 200, "{link}: {}", answer.text());
    assert!(
        panel.count("/hls/tok123/77.m3u8") > 0,
        "{:?}",
        panel.paths()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn e1_upstream_statuses_follow_a7() {
    let panel = Mock::start(|hit| {
        let code: u16 = hit.path().rsplit('/').next().unwrap()[..3].parse().unwrap();
        let mut reply = status(code);
        match code {
            429 => reply.headers.push(("Retry-After", "17".to_string())),
            416 => reply
                .headers
                .push(("Content-Range", "bytes */10".to_string())),
            _ => {}
        }
        reply
    });
    let proxy = Proxy::start(&[]).await;
    let user = xc_user(&panel.url(""));
    let mut failures = Vec::new();
    for (upstream, expected) in [
        (404, 404),
        (410, 410),
        (403, 403),
        (429, 429),
        (416, 416),
        (401, 502),
        (407, 502),
        (500, 502),
    ] {
        let url = proxy.url(&format!("/movie/{user}/pw/{upstream}.mp4"));
        let answer = once(client().get(&url)).await.unwrap();
        let header = match upstream {
            429 => answer.header("retry-after") == "17",
            416 => answer.header("content-range") == "bytes */10",
            _ => true,
        };
        if answer.status != expected || !header {
            failures.push(format!(
                "upstream {upstream}: status {}, expected {expected}, headers ok: {header}",
                answer.status
            ));
        }
    }
    assert_no_failures(failures);
}

/// Guard: ranges and HEAD on a path that works today.
/// Passes on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn guard_e1_range_and_head_are_passed_through() {
    let panel = Mock::start(|_| ok(b"0123456789".to_vec()));
    let proxy = Proxy::start(&[]).await;
    let url = proxy.url(&format!("/live/{}/pw/7.ts", xc_user(&panel.url(""))));
    let answer = once(client().get(&url).header("range", "bytes=2-4"))
        .await
        .unwrap();
    assert_eq!((answer.status, answer.text().as_str()), (206, "234"));
    assert_eq!(answer.header("content-range"), "bytes 2-4/10");
    let answer = once(client().head(&url)).await.unwrap();
    assert_eq!(answer.header("content-length"), "10");
    assert!(answer.body.is_empty());
}

// ===========================================================================
// E2 - E9: extractors
// ===========================================================================

/// All traffic for any host goes to `proxy` (a mock), certificates unchecked.
/// The environment variables make sure nothing can leave the machine.
fn routed(proxy: &Mock) -> Vec<(&'static str, String)> {
    let url = proxy.url("");
    let routes = serde_json::json!({
        "all://*": {"proxy": true, "proxy_url": url, "verify_ssl": false}
    });
    vec![
        env("APP__PROXY__TRANSPORT_ROUTES", routes),
        env("HTTP_PROXY", &url),
        env("HTTPS_PROXY", &url),
        env("NO_PROXY", "127.0.0.1,localhost"),
    ]
}

/// A mock web that answers by path, whatever the host.
fn web(pages: impl Fn(&Hit) -> Option<String> + Send + Sync + 'static) -> Mock {
    Mock::start(move |hit| pages(hit).map_or_else(|| status(404), ok))
}

async fn extract(proxy: &Proxy, host: &str, page: &str, extra: &str) -> Result<Answer, String> {
    let path = format!("/extractor/video?host={host}&d={}{extra}", enc(page));
    once(client().get(proxy.url(&path))).await
}

/// `destination_url` of a successful extraction.
async fn destination(proxy: &Proxy, host: &str, page: &str, extra: &str) -> Result<String, String> {
    let answer = extract(proxy, host, page, extra).await?;
    if answer.status != 200 {
        return Err(format!("status {}: {}", answer.status, answer.text()));
    }
    let body: serde_json::Value =
        serde_json::from_slice(&answer.body).map_err(|e| e.to_string())?;
    body["destination_url"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| answer.text())
}

fn filemoon_reply(key: &[u8; 32], iv: &[u8; 12], url: &str) -> String {
    use aes_gcm::aead::Aead;
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).unwrap();
    let mut pad = String::new();
    let payload = loop {
        let plain = serde_json::json!({
            "pad": pad,
            "sources": [{"mime_type": "application/vnd.apple.mpegurl", "url": url}],
        });
        let sealed = cipher
            .encrypt(iv.into(), plain.to_string().as_bytes())
            .unwrap();
        let text = URL_SAFE_NO_PAD.encode(sealed);
        if text.contains('-') && text.contains('_') {
            break text;
        }
        pad.push('?');
    };
    serde_json::json!({"playback": {
        "key_parts": [URL_SAFE_NO_PAD.encode(&key[..16]), URL_SAFE_NO_PAD.encode(&key[16..])],
        "iv": URL_SAFE_NO_PAD.encode(iv),
        "payload": payload,
    }})
    .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn e2_filemoon_decodes_url_safe_base64() {
    // 0xfb 0xef 0xff encode to the characters `-` and `_`.
    let key: [u8; 32] = std::array::from_fn(|i| [0xfb, 0xef, 0xff, 0x3e][i % 4]);
    let iv: [u8; 12] = std::array::from_fn(|i| [0xfb, 0xef, 0xff][i % 3]);
    assert!(URL_SAFE_NO_PAD.encode(iv).contains(['-', '_']), "SETUP");
    let reply = filemoon_reply(&key, &iv, "https://cdn.test/f.m3u8");
    let mock = web(move |hit| (hit.path() == "/api/videos/abc").then(|| reply.clone()));
    let proxy = Proxy::start(&routed(&mock)).await;
    let url = destination(&proxy, "FileMoon", "http://filemoon.test/e/abc", "").await;
    assert_eq!(url.as_deref(), Ok("https://cdn.test/f.m3u8"));
}

/// Extraction of each page must end in an error answer, not take anything down.
async fn errors_not_panics(cases: Vec<(&str, &str, String, String)>) {
    let pages: HashMap<String, String> = cases
        .iter()
        .map(|(_, _, path, body)| (path.clone(), body.clone()))
        .collect();
    let mock = web(move |hit| pages.get(hit.path()).cloned());
    let proxy = Proxy::start(&[]).await;
    let mut failures = Vec::new();
    for (name, host, path, body) in &cases {
        // Pages can refer to each other with `ORIGIN`; serve them resolved.
        let _ = body;
        match extract(&proxy, host, &mock.url(path), "").await {
            Ok(a) if a.status >= 400 => {}
            Ok(a) => failures.push(format!("{name}: status {}", a.status)),
            Err(e) => failures.push(format!("{name}: no answer: {e}")),
        }
    }
    let panics = proxy.panics();
    if !panics.is_empty() {
        failures.push(format!("panics: {panics:?}"));
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn e2_maxstream_returns_an_error_on_unexpected_pages() {
    // A first page pointing to a player page with the given symbol table.
    let player = |symbols: &str| format!("<script>}}('x',62,4,'{symbols}'.split('|')))</script>");
    let pages: Vec<(&str, String)> = vec![
        (
            "words in an unexpected order",
            player("sources|hls|urlset|abc"),
        ),
        ("sources before hls", player("urlset|sources|hls|abc")),
        ("nothing to unpack", "<html></html>".to_string()),
    ];
    let mock = Mock::start(move |hit| {
        let index: usize = hit.path().rsplit('/').next().unwrap().parse().unwrap_or(0);
        if hit.path().starts_with("/start/") {
            let next = format!("http://{}/player/{index}", hit.host());
            return ok(format!("<meta content=\"0; url={next}\">"));
        }
        ok(pages[index].1.clone())
    });
    let proxy = Proxy::start(&[]).await;
    let mut failures = Vec::new();
    for index in 0..3 {
        match extract(
            &proxy,
            "Maxstream",
            &mock.url(&format!("/start/{index}")),
            "",
        )
        .await
        {
            Ok(a) if a.status >= 400 => {}
            Ok(a) => failures.push(format!("page {index}: status {}", a.status)),
            Err(e) => failures.push(format!("page {index}: no answer: {e}")),
        }
    }
    let panics = proxy.panics();
    if !panics.is_empty() {
        failures.push(format!("panics: {panics:?}"));
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn e2_vidmoly_returns_an_error_on_unexpected_pages() {
    // Not an http URL, and a two-byte character across byte 120.
    let long = format!("x{}", "é".repeat(100));
    errors_not_panics(vec![
        (
            "long non-ASCII stream value",
            "Vidmoly",
            "/embed-abc.html".to_string(),
            format!("sources: [{{file: '{long}'}}]"),
        ),
        (
            "empty page",
            "Vidmoly",
            "/embed-def.html".to_string(),
            String::new(),
        ),
    ])
    .await;
}

fn hls_page(source: &str) -> String {
    format!("<script>player({{ source: '{source}' }})</script>")
}

#[tokio::test(flavor = "multi_thread")]
async fn e3_livetv_dash_redirects_to_the_mpd_endpoint() {
    let manifest = mpd(
        VOD_16,
        &format!("<Period>{}</Period>", video(&numbered("a"))),
    );
    let mock = Mock::start(move |hit| match hit.path() {
        "/page" => ok(format!(
            "<a href=\"http://{}/dash/m.mpd\">x</a>",
            hit.host()
        )),
        "/dash/m.mpd" => ok(manifest.clone()),
        _ => file(hit),
    });
    let proxy = Proxy::start(&[]).await;
    let answer = extract(
        &proxy,
        "LiveTV",
        &mock.url("/page"),
        "&redirect_stream=true",
    )
    .await
    .unwrap();
    let location = answer.header("location").to_string();
    assert!(location.contains("/proxy/mpd/manifest"), "{location}");
    let master = text(&location).await.unwrap();
    assert_eq!(variants(&master).len(), 1, "{master}");
}

/// HTTPS sites: a CONNECT proxy whose tunnels end in a TLS terminator (with a
/// throwaway certificate) in front of an ordinary mock.
struct TlsWeb {
    gate: Mock,
    origin: Mock,
    terminator: Child,
    _dir: tempfile::TempDir,
}

impl Drop for TlsWeb {
    fn drop(&mut self) {
        let _ = self.terminator.kill();
        let _ = self.terminator.wait();
    }
}

const TLS_TERMINATOR: &str = r#"
import os, select, socket, ssl, sys, threading, time
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
def handle(client):
    try:
        tls = ctx.wrap_socket(client, server_side=True)
        up = socket.create_connection(("127.0.0.1", int(sys.argv[3])))
        while True:
            ready = [tls] if tls.pending() else select.select([tls, up], [], [], 60)[0]
            if not ready:
                break
            for source in ready:
                data = source.recv(65536)
                if not data:
                    return
                (up if source is tls else tls).sendall(data)
    except Exception:
        pass
    finally:
        client.close()
def orphaned():
    parent = os.getppid()
    while os.getppid() == parent:
        time.sleep(0.2)
    os._exit(0)
threading.Thread(target=orphaned, daemon=True).start()
server = socket.create_server(("127.0.0.1", 0))
print(server.getsockname()[1], flush=True)
while True:
    conn = server.accept()[0]
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
"#;

impl TlsWeb {
    fn start(handler: impl Fn(&Hit) -> Reply + Send + Sync + 'static) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = (dir.path().join("cert"), dir.path().join("key"));
        let openssl = Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            ])
            .args(["-subj", "/CN=mock.test", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .output()
            .expect("SETUP: openssl");
        assert!(openssl.status.success(), "SETUP: openssl failed");
        let origin = Mock::start(handler);
        let mut terminator = Command::new("python3")
            .args(["-I", "-c", TLS_TERMINATOR])
            .arg(&cert)
            .arg(&key)
            .arg(origin.addr.port().to_string())
            .stdout(Stdio::piped())
            .spawn()
            .expect("SETUP: python3");
        let mut line = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(terminator.stdout.take().unwrap()),
            &mut line,
        )
        .unwrap();
        let port: u16 = line.trim().parse().expect("SETUP: terminator port");
        let gate = Mock::start_with(
            |_| status(502),
            Some(SocketAddr::from(([127, 0, 0, 1], port))),
        );
        TlsWeb {
            gate,
            origin,
            terminator,
            _dir: dir,
        }
    }
}

/// On the unfixed code this stops at the certificate check (E6), before the item itself.
#[tokio::test(flavor = "multi_thread")]
async fn e3_vidfast_honours_season_and_episode() {
    let tls = TlsWeb::start(|hit| {
        let path = hit.path();
        ok(if path.starts_with("/prorcp/") {
            r#"file: "https://{v1}/m.m3u8""#.to_string()
        } else if path.starts_with("/rcp/") {
            "src: '/prorcp/p1'".to_string()
        } else {
            r#"<div data-hash="h1"></div>"#.to_string()
        })
    });
    let proxy = Proxy::start(&routed(&tls.gate)).await;
    let mut runs = Vec::new();
    for page in ["movie/1399", "tv/1399/2/5", "tv/1399/3/7"] {
        let before = tls.origin.hits().len();
        let page = format!("https://vidfast.pro/{page}");
        destination(&proxy, "VidFast", &page, "").await.unwrap();
        let requests: Vec<String> = tls.origin.hits()[before..]
            .iter()
            .map(|h| format!("{}{}", h.host(), h.full_path()))
            .collect();
        runs.push(requests);
    }
    assert!(
        runs[1] != runs[2] && runs[0] != runs[1],
        "season and episode make no difference: {runs:?}"
    );
}

/// (name, extractor, page path, page body, expected destination); `ORIGIN` and
/// `AUTHORITY` in bodies and expectations stand for the mock.
type Case = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

fn packed(body: &str) -> String {
    format!("eval(function(p,a,c,k,e,d){{return p}}('{body}',36,1,'var'.split('|'),0,{{}}))")
}

#[tokio::test(flavor = "multi_thread")]
async fn e4_relative_urls_are_resolved_against_the_page() {
    let cases: Vec<Case> = vec![
        (
            "supervideo, protocol-relative",
            "Supervideo",
            "/dir/sv1",
            r#"<script>file:"//cdn.test/v/a.m3u8"</script>"#,
            "http://cdn.test/v/a.m3u8",
        ),
        (
            "supervideo, relative",
            "Supervideo",
            "/dir/sv2",
            r#"<script>file:"b.m3u8"</script>"#,
            "ORIGIN/dir/b.m3u8",
        ),
        (
            "mixdrop, protocol-relative",
            "Mixdrop",
            "/dir/md",
            r#"MDCore.wurl="//cdn.test/v.mp4""#,
            "http://cdn.test/v.mp4",
        ),
        (
            "livetv, relative",
            "LiveTV",
            "/dir/tv",
            "source: 'live/c.m3u8'",
            "ORIGIN/dir/live/c.m3u8",
        ),
        (
            "vidmoly, root-relative",
            "Vidmoly",
            "/dir/embed-abc.html",
            "sources: [{file: '/hls/d.m3u8'}]",
            "ORIGIN/hls/d.m3u8",
        ),
        (
            "filelions, relative",
            "FileLions",
            "/dir/fl",
            r#"var l = {"hls2": "/stream/e.m3u8"};"#,
            "ORIGIN/stream/e.m3u8",
        ),
        (
            "turbovidplay, relative playlist",
            "TurboVidPlay",
            "/dir/tp",
            "urlPlay = 'list.txt'",
            "https://cdn.test/turbo.m3u8",
        ),
        (
            "streamwish, protocol-relative iframe",
            "StreamWish",
            "/dir/sw",
            r#"<iframe src="//AUTHORITY/inner/sw"></iframe>"#,
            "https://cdn.test/sw.m3u8",
        ),
        (
            "sportsonline, protocol-relative iframe",
            "Sportsonline",
            "/dir/so1",
            r#"<iframe src="//AUTHORITY/inner/so"></iframe>"#,
            "https://cdn.test/so.m3u8",
        ),
        (
            "sportsonline, relative iframe",
            "Sportsonline",
            "/dir/so2",
            r#"<iframe src="so-inner"></iframe>"#,
            "https://cdn.test/so2.m3u8",
        ),
    ];
    let pages: HashMap<String, String> = cases
        .iter()
        .map(|c| (c.2.to_string(), c.3.to_string()))
        .chain([
            (
                "/dir/list.txt".to_string(),
                "https://cdn.test/turbo.m3u8".to_string(),
            ),
            (
                "/inner/sw".to_string(),
                "\"https://cdn.test/sw.m3u8\"".to_string(),
            ),
            (
                "/inner/so".to_string(),
                "var src=\"https://cdn.test/so.m3u8\"".to_string(),
            ),
            (
                "/dir/so-inner".to_string(),
                "var src=\"https://cdn.test/so2.m3u8\"".to_string(),
            ),
        ])
        .collect();
    let mock = web(move |hit| {
        let body = pages.get(hit.path())?;
        Some(body.replace("AUTHORITY", &hit.host()))
    });
    let proxy = Proxy::start(&[]).await;
    let mut failures = Vec::new();
    for (name, host, path, _, expected) in cases {
        let expected = expected.replace("ORIGIN", &mock.url(""));
        match destination(&proxy, host, &mock.url(path), "").await {
            Ok(url) if url == expected => {}
            other => failures.push(format!("{name}: {other:?}, expected {expected}")),
        }
    }
    assert_no_failures(failures);
}

/// Pages for one successful extraction with each of several extractors.
fn sites() -> (Mock, Vec<(&'static str, &'static str)>) {
    use base64::engine::general_purpose::STANDARD as B64;
    let mock = Mock::start(|hit| {
        let origin = format!("http://{}", hit.host());
        ok(match hit.path() {
            "/turbo" => "urlPlay = '/turbo-list'".to_string(),
            "/turbo-list" => "https://cdn.test/t.m3u8".to_string(),
            "/max" => format!("<meta content=\"0; url={origin}/max-hop\">"),
            "/max-hop" => format!("<meta content=\"0; url={origin}/max-player\">"),
            "/max-player" => r#"sources: [{src: "https://cdn.test/m.m3u8"}]"#.to_string(),
            "/super" => r#"<script>file:"https://cdn.test/s.m3u8"</script>"#.to_string(),
            "/gup" => {
                let payload = B64.encode(r#"x|{"videoUrl":"https://cdn.test/g.m3u8"}"#);
                format!("decodePayload('{payload}')")
            }
            "/mix" => r#"MDCore.wurl="https://cdn.test/v.mp4""#.to_string(),
            "/live" => hls_page("https://cdn.test/l.m3u8"),
            "/vidoza" => r#"{file:"https://cdn.test/v.mp4", res:"720"}"#.to_string(),
            "/wish" => "\"https://cdn.test/w.m3u8\"".to_string(),
            _ => return status(404),
        })
    });
    let list = vec![
        ("TurboVidPlay", "/turbo"),
        ("Maxstream", "/max"),
        ("Supervideo", "/super"),
        ("Gupload", "/gup"),
        ("Mixdrop", "/mix"),
        ("LiveTV", "/live"),
        ("Vidoza", "/vidoza"),
        ("StreamWish", "/wish"),
    ];
    (mock, list)
}

#[tokio::test(flavor = "multi_thread")]
async fn e5_h_headers_are_used_for_every_fetch() {
    let (mock, list) = sites();
    let proxy = Proxy::start(&[]).await;
    let mut failures = Vec::new();
    for (host, path) in list {
        let before = mock.hits().len();
        let result = destination(&proxy, host, &mock.url(path), "&h_x-test=1").await;
        if let Err(e) = result {
            failures.push(format!("{host}: {e}"));
        }
        let without: Vec<String> = mock.hits()[before..]
            .iter()
            .filter(|h| h.header("x-test") != Some("1"))
            .map(|h| h.path().to_string())
            .collect();
        if !without.is_empty() {
            failures.push(format!("{host}: header missing on {without:?}"));
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn e5_h_names_are_case_insensitive() {
    let (mock, list) = sites();
    let proxy = Proxy::start(&[]).await;
    let mut failures = Vec::new();
    // Extractors that do not insist on a User-Agent of their own.
    let own_agent = ["Gupload", "Vidoza"];
    for (host, path) in list.iter().filter(|s| !own_agent.contains(&s.0)) {
        // Repeated: with two spellings of a name the winner can be random.
        for _ in 0..4 {
            let before = mock.hits().len();
            let extra = "&h_User-Agent=custom-agent&H_X-Upper=2";
            let _ = destination(&proxy, host, &mock.url(path), extra).await;
            let hits = mock.hits();
            let wrong = hits[before..].iter().find(|h| {
                h.header("user-agent") != Some("custom-agent") || h.header("x-upper") != Some("2")
            });
            if let Some(h) = wrong {
                failures.push(format!(
                    "{host} {}: user-agent {:?}, x-upper {:?}",
                    h.path(),
                    h.header("user-agent"),
                    h.header("x-upper")
                ));
                break;
            }
        }
    }
    let before = mock.hits().len();
    let extra = "&h_Referer=http%3A%2F%2Fref.example%2F";
    let _ = destination(&proxy, "StreamWish", &mock.url("/wish"), extra).await;
    let referer = mock.hits()[before..]
        .first()
        .and_then(|h| h.header("referer").map(str::to_string));
    if referer.as_deref() != Some("http://ref.example/") {
        failures.push(format!("StreamWish h_Referer: sent {referer:?}"));
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn e5_extra_params_json_is_expanded() {
    let list = r#"file:[{"title":"Season 1","folder":[{"file":"https://cdn.test/s1e1.m3u8"}]},{"title":"Season 2","folder":[{"file":"https://cdn.test/s2e1.m3u8"},{"file":"https://cdn.test/s2e2.m3u8"},{"file":"https://cdn.test/s2e3.m3u8"}]}]"#;
    let encoded = base64::engine::general_purpose::STANDARD.encode(list);
    let mock = web(move |_| Some(format!("<script>eval(atob('{encoded}'))</script>")));
    let proxy = Proxy::start(&routed(&mock)).await;
    let page = "http://city.test/tv/1";
    let extra = format!("&extra_params={}", enc(r#"{"season":2,"episode":3}"#));
    let picked = destination(&proxy, "City", page, &extra).await;
    assert_eq!(picked.as_deref(), Ok("https://cdn.test/s2e3.m3u8"));
    let strings = format!("&extra_params={}", enc(r#"{"season":"2","episode":"2"}"#));
    let picked = destination(&proxy, "City", page, &strings).await;
    assert_eq!(picked.as_deref(), Ok("https://cdn.test/s2e2.m3u8"));
    // Broken JSON must not bring the request down.
    let broken = extract(&proxy, "City", page, "&extra_params=%7Bnope").await;
    assert!(broken.is_ok_and(|a| a.status == 200 || a.status == 400));
    assert!(proxy.panics().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn e5_stream_options_reach_the_redirect() {
    let mock = Mock::start(|hit| match hit.path() {
        "/page" => ok(format!(
            "{{file:\"http://{}/cdn/v.mp4\", res:\"720\"}}",
            hit.host()
        )),
        "/cdn/v.mp4" => ok("video"),
        _ => status(404),
    });
    let proxy = Proxy::start(&[]).await;
    let options = "&redirect_stream=true&max_res=true&no_proxy=true&x_headers=etag&r_x-extra=yes";
    let answer = extract(&proxy, "Vidoza", &mock.url("/page"), options)
        .await
        .unwrap();
    let location = answer.header("location").to_string();
    let mut failures = Vec::new();
    for (name, value) in [
        ("max_res", "true"),
        ("no_proxy", "true"),
        ("x_headers", "etag"),
        ("r_x-extra", "yes"),
    ] {
        if param(&location, name).as_deref() != Some(value) {
            failures.push(format!("{name}={value} missing from {location}"));
        }
    }
    let video = get(&location).await.unwrap();
    if video.text() != "video" || video.header("x-extra") != "yes" {
        failures.push(format!(
            "following: status {}, x-extra {:?}",
            video.status,
            video.header("x-extra")
        ));
    }
    assert_no_failures(failures);
}

fn route(url: &str) -> serde_json::Value {
    serde_json::json!({"proxy": true, "proxy_url": url})
}

#[tokio::test(flavor = "multi_thread")]
async fn e6_each_requested_host_uses_its_own_route() {
    let first =
        web(|hit| (hit.host() == "a.test").then(|| "urlPlay = 'http://b.test/list'".to_string()));
    let second = web(|hit| (hit.host() == "b.test").then(|| "https://cdn.test/b.m3u8".to_string()));
    let routes = serde_json::json!({
        "all://a.test": route(&first.url("")),
        "all://b.test": route(&second.url("")),
    });
    let proxy = Proxy::start(&[env("APP__PROXY__TRANSPORT_ROUTES", routes)]).await;
    let url = destination(&proxy, "TurboVidPlay", "http://a.test/page", "").await;
    assert_eq!(url.as_deref(), Ok("https://cdn.test/b.m3u8"));
    assert!(first.hits().iter().all(|h| h.host() == "a.test"));
    assert!(second.hits().iter().any(|h| h.host() == "b.test"));
}

#[tokio::test(flavor = "multi_thread")]
async fn e6_a_route_can_switch_certificate_checks_off() {
    let tls = TlsWeb::start(|_| ok(r#"{file:"https://cdn.test/v.mp4", res:"720"}"#));
    let proxy = Proxy::start(&routed(&tls.gate)).await;
    let url = destination(&proxy, "Vidoza", "https://selfsigned.test/page", "").await;
    assert_eq!(url.as_deref(), Ok("https://cdn.test/v.mp4"));
}

/// Guard (and check of the TLS fixture): `/proxy/stream` already honours it.
/// Passes on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn guard_e6_stream_route_can_switch_certificate_checks_off() {
    let tls = TlsWeb::start(|_| ok("secret video"));
    let proxy = Proxy::start(&routed(&tls.gate)).await;
    let url = format!("/proxy/stream?d={}", enc("https://selfsigned.test/v.mp4"));
    let answer = get(&proxy.url(&url)).await.unwrap();
    assert_eq!(
        (answer.status, answer.text().as_str()),
        (200, "secret video")
    );
}

/// Guard: certificates are checked unless a route says otherwise.
/// Passes on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn guard_e6_certificates_are_checked_by_default() {
    let tls = TlsWeb::start(|_| ok(r#"{file:"https://cdn.test/v.mp4", res:"720"}"#));
    let routes = serde_json::json!({"all://*": route(&tls.gate.url(""))});
    let proxy = Proxy::start(&[env("APP__PROXY__TRANSPORT_ROUTES", routes)]).await;
    let url = destination(&proxy, "Vidoza", "https://selfsigned.test/page", "").await;
    assert!(url.is_err(), "{url:?}");
    assert!(tls.origin.hits().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn e6_an_unusable_proxy_url_never_connects_directly() {
    let mut failures = Vec::new();
    for bad in ["http://[broken", "ftp://127.0.0.1:1", "not a url"] {
        let mock = web(|_| Some(r#"{file:"https://cdn.test/v.mp4", res:"720"}"#.to_string()));
        let routes = serde_json::json!({"all://*": route(bad)});
        let settings = [env("APP__PROXY__TRANSPORT_ROUTES", routes)];
        // Refusing to start is as good as an error answer.
        let Ok(proxy) = Proxy::try_start(&settings).await else {
            continue;
        };
        let url = destination(&proxy, "Vidoza", &mock.url("/page"), "").await;
        if url.is_ok() || !mock.hits().is_empty() {
            failures.push(format!(
                "{bad}: {url:?}, {} direct requests",
                mock.hits().len()
            ));
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn e7_byparr_skips_the_proxy_routes_and_has_a_fallback() {
    let mut failures = Vec::new();
    for (name, code, body) in [
        ("HTTP 500", 500, ""),
        ("status error", 200, r#"{"status":"error","message":"no"}"#),
        ("not JSON", 200, "<html>"),
        ("not running", 0, ""),
    ] {
        let byparr = Mock::start(move |_| {
            let mut reply = ok(body);
            reply.status = code;
            reply
        });
        let outbound = web(|_| Some("nothing here".to_string()));
        let mut settings = routed(&outbound);
        let address = if code == 0 {
            format!("http://127.0.0.1:{}", free_port())
        } else {
            byparr.url("")
        };
        settings.push(env("APP__EXTRACTOR__BYPARR_URL", address));
        let proxy = Proxy::start(&settings).await;
        let _ = extract(&proxy, "Doodstream", "http://dood.test/e/abc", "").await;
        if code != 0 && byparr.count("/v1") != 1 {
            failures.push(format!("{name}: Byparr got {} calls", byparr.count("/v1")));
        }
        if outbound.paths().iter().any(|p| p == "/v1") {
            failures.push(format!("{name}: Byparr was called through the proxy route"));
        }
        if outbound.count("/e/abc") == 0 {
            failures.push(format!("{name}: no fallback, saw {:?}", outbound.paths()));
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn e8_unknown_host_is_400() {
    let proxy = Proxy::start(&[]).await;
    for host in ["Nope", ""] {
        let answer = extract(&proxy, host, "http://127.0.0.1:1/x", "").await;
        assert_eq!(answer.unwrap().status, 400, "host={host}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn e8_base64_destination_is_accepted() {
    let mock = web(|_| Some(hls_page("https://cdn.test/l.m3u8")));
    let proxy = Proxy::start(&[]).await;
    let page = mock.url("/page?a=1&b=2");
    for d in [STANDARD.encode(&page), URL_SAFE_NO_PAD.encode(&page)] {
        let url = destination(&proxy, "LiveTV", &d, "").await;
        assert_eq!(url.as_deref(), Ok("https://cdn.test/l.m3u8"), "d={d}");
    }
    assert_eq!(mock.hits()[0].full_path(), "/page?a=1&b=2");
}

#[tokio::test(flavor = "multi_thread")]
async fn e8_redirect_is_302() {
    let mock = web(|_| Some(hls_page("https://cdn.test/l.m3u8")));
    let proxy = Proxy::start(&[]).await;
    let answer = extract(&proxy, "LiveTV", &mock.url("/p"), "&redirect_stream=true").await;
    assert_eq!(answer.unwrap().status, 302);
}

#[tokio::test(flavor = "multi_thread")]
async fn e8_redirect_url_is_identical_for_identical_requests() {
    let mock = web(|_| Some(hls_page("https://cdn.test/l.m3u8")));
    for password_set in [false, true] {
        let settings = if password_set {
            vec![password()]
        } else {
            vec![]
        };
        let proxy = Proxy::start(&settings).await;
        let mut extra =
            "&redirect_stream=true&h_x-one=1&h_x-two=2&h_x-three=3&h_x-four=4".to_string();
        if password_set {
            extra.push_str(&format!("&api_password={}", enc(PASSWORD)));
        }
        let mut seen = HashSet::new();
        for _ in 0..6 {
            let answer = extract(&proxy, "LiveTV", &mock.url("/p"), &extra)
                .await
                .unwrap();
            assert!(!answer.header("location").is_empty(), "{}", answer.text());
            seen.insert(answer.header("location").to_string());
        }
        assert_eq!(seen.len(), 1, "password {password_set}: {seen:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn e8_logs_name_hosts_only() {
    let mock = web(|hit| {
        hit.path()
            .starts_with("/hidden-path")
            .then(|| hls_page("https://cdn.test/secret-stream.m3u8?sig=secret-sig"))
    });
    let proxy = Proxy::start(&[]).await;
    for path in [
        "/hidden-path?token=secret-token",
        "/missing-secret?token=secret-token",
    ] {
        for extra in ["", "&redirect_stream=true"] {
            let _ = extract(&proxy, "LiveTV", &mock.url(path), extra).await;
        }
    }
    let leaks: Vec<String> = proxy
        .logs()
        .lines()
        // The access log is item A10's business.
        .filter(|l| !l.contains("middleware::logger"))
        .filter(|l| l.contains("secret") || l.contains("hidden-path"))
        .map(str::to_string)
        .collect();
    assert!(leaks.is_empty(), "{leaks:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn e9_item11_sportsonline_unpacks_nested_calls() {
    let block = packed(r#"0 a=f(g(1));0 src="https://cdn.test/n.m3u8";"#);
    let mock = web(move |hit| {
        Some(match hit.path() {
            "/inner" => format!("<script>{block}</script>"),
            _ => format!("<iframe src=\"http://{}/inner\"></iframe>", hit.host()),
        })
    });
    let proxy = Proxy::start(&[]).await;
    let url = destination(&proxy, "Sportsonline", &mock.url("/page"), "").await;
    assert_eq!(url.as_deref(), Ok("https://cdn.test/n.m3u8"));
}

#[tokio::test(flavor = "multi_thread")]
async fn e9_item21_mixdrop_club_keeps_ids_starting_with_2() {
    let mock = web(|_| Some(r#"MDCore.wurl="https://cdn.test/v.mp4""#.to_string()));
    let proxy = Proxy::start(&routed(&mock)).await;
    for (page, expected) in [("e/2abc", "/e/2abc"), ("e/xyz/2", "/e/xyz")] {
        let page = format!("http://mixdrop.club/{page}");
        destination(&proxy, "Mixdrop", &page, "").await.unwrap();
        let hit = mock.hits().pop().unwrap();
        assert_eq!((hit.host().as_str(), hit.path()), ("mixdrop.ps", expected));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn e9_item22_unpacked_string_table_values_stay_quoted() {
    let block = packed(r#"0 _x=["?","https://cdn.test/q.m3u8"];player({sources:[{file:_x[1]}]});"#);
    let mock = web(move |_| Some(format!("<script>{block}</script>")));
    let proxy = Proxy::start(&[]).await;
    let url = destination(&proxy, "FileLions", &mock.url("/page"), "").await;
    assert_eq!(url.as_deref(), Ok("https://cdn.test/q.m3u8"));
}

/// Run F16Px against an API answering `reply`.
async fn f16px(reply: String) -> Result<String, String> {
    let tls = TlsWeb::start(move |hit| match hit.path() {
        "/api/videos/abc123/embed/playback" => ok(reply.clone()),
        _ => status(404),
    });
    let proxy = Proxy::start(&routed(&tls.gate)).await;
    destination(&proxy, "F16Px", "https://f16.test/e/abc123", "").await
}

/// On the unfixed code this stops at the certificate check (E6), before the item itself.
#[tokio::test(flavor = "multi_thread")]
async fn e9_item23_f16px_picks_the_best_label() {
    for labels in [
        r#""360p","1080p","720p""#,
        r#""360",1080,"720""#,
        r#""1080p","360p","240p""#,
    ] {
        let sources: Vec<String> = labels
            .split(',')
            .map(|l| {
                let n: String = l.chars().filter(char::is_ascii_digit).collect();
                format!(r#"{{"label":{l},"url":"https://cdn.test/{n}.m3u8"}}"#)
            })
            .collect();
        let url = f16px(format!(r#"{{"sources":[{}]}}"#, sources.join(","))).await;
        assert_eq!(url.as_deref(), Ok("https://cdn.test/1080.m3u8"), "{labels}");
    }
}

/// On the unfixed code this stops at the certificate check (E6), before the item itself.
#[tokio::test(flavor = "multi_thread")]
async fn e9_item24_f16px_falls_back_to_the_second_payload() {
    use aes_gcm::aead::Aead;
    let (key, iv) = ([7u8; 32], [9u8; 12]);
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key).unwrap();
    let plain = r#"{"sources":[{"label":"720","url":"https://cdn.test/2.m3u8"}]}"#;
    let sealed = cipher.encrypt(&iv.into(), plain.as_bytes()).unwrap();
    let second = serde_json::json!({
        "iv2": URL_SAFE_NO_PAD.encode(iv),
        "payload2": URL_SAFE_NO_PAD.encode(sealed),
        "decrypt_keys": {"k": URL_SAFE_NO_PAD.encode(key)},
    });
    let mut broken = second.clone();
    broken["iv"] = "!!".into();
    broken["key_parts"] = serde_json::json!(["!!"]);
    broken["payload"] = "!!".into();
    for (name, playback) in [
        ("primary fields missing", second),
        ("primary undecodable", broken),
    ] {
        let url = f16px(serde_json::json!({ "playback": playback }).to_string()).await;
        assert_eq!(url.as_deref(), Ok("https://cdn.test/2.m3u8"), "{name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn e9_item27_turbovidplay_keeps_the_query_of_the_stream() {
    let mock = web(|hit| {
        Some(match hit.path() {
            "/list" => "#EXTM3U\nhttps://cdn.test/a.m3u8?token=abc&e=1\n".to_string(),
            _ => "urlPlay = '/list'".to_string(),
        })
    });
    let proxy = Proxy::start(&[]).await;
    let url = destination(&proxy, "TurboVidPlay", &mock.url("/page"), "").await;
    assert_eq!(url.as_deref(), Ok("https://cdn.test/a.m3u8?token=abc&e=1"));
}

#[tokio::test(flavor = "multi_thread")]
async fn e9_item28_city_does_not_take_the_subtitle_for_the_stream() {
    let script = r#"new Playerjs({file:'https://cdn.test/movie.m3u8', subtitle:[{"file":"https://cdn.test/en.vtt"}]})"#;
    let encoded = base64::engine::general_purpose::STANDARD.encode(script);
    let mock = web(move |_| Some(format!("<script>eval(atob('{encoded}'))</script>")));
    let proxy = Proxy::start(&routed(&mock)).await;
    let url = destination(&proxy, "City", "http://city.test/movie/1", "").await;
    assert_eq!(url.as_deref(), Ok("https://cdn.test/movie.m3u8"));
}

// ===========================================================================
// F1, F4: public parsing and login endpoints
// ===========================================================================

#[cfg(feature = "telegram")]
#[test]
fn f1_forum_links_use_the_last_number() {
    use mediaflow_proxy_light::telegram::media_ref::{parse_telegram_url, TelegramMediaRef};
    for url in [
        "https://t.me/c/1234567890/7/99",
        "https://t.me/forumname/7/99",
        "https://t.me/c/1234567890/99",
        "https://t.me/forumname/99?single",
    ] {
        match parse_telegram_url(url) {
            Some(TelegramMediaRef::Message { message_id, .. }) => {
                assert_eq!(message_id, 99, "{url}");
            }
            other => panic!("{url}: {other:?}"),
        }
    }
}

#[cfg(feature = "telegram")]
#[test]
fn f1_ipv6_session_string_is_never_misread() {
    use mediaflow_proxy_light::telegram::session::parse_telethon_session;
    // dc, 16 bytes of address, port, 256 bytes of key.
    let ip: std::net::Ipv6Addr = "2001:67c:4e8:f002::a".parse().unwrap();
    let key = [0x5a_u8; 256];
    let data = [&[2u8][..], &ip.octets(), &443u16.to_be_bytes(), &key].concat();
    if let Some((dc, addr, got)) =
        parse_telethon_session(&format!("1{}", URL_SAFE_NO_PAD.encode(data)))
    {
        assert_eq!((dc, addr), (2, SocketAddr::from((ip, 443))));
        assert_eq!(got, key);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn f4_cancel_accepts_session_id_in_the_query_or_the_body() {
    let proxy = Proxy::start(&[]).await;
    let base = proxy.url("/proxy/telegram/session/cancel");
    let mut failures = Vec::new();
    for (name, request) in [
        ("query", client().post(format!("{base}?session_id=nope"))),
        (
            "body",
            client()
                .post(&base)
                .header("content-type", "application/json")
                .body(r#"{"session_id":"nope"}"#),
        ),
    ] {
        let answer = once(request).await.unwrap();
        if answer.status != 200 {
            failures.push(format!("{name}: {} {}", answer.status, answer.text()));
        }
    }
    let neither = once(client().post(&base)).await.unwrap();
    if neither.status / 100 != 4 {
        failures.push(format!("no session_id: {}", neither.status));
    }
    assert_no_failures(failures);
}

// ===========================================================================
// F1, F2, F3, F8 against a local stand-in for a Telegram data centre
//
// WARP mode sends every Telegram connection through the SOCKS port of `usque`.
// The fake `usque` forwards all of them to a `World` in this process, which
// speaks MTProto with a known auth key.  Nothing can reach Telegram.
// ===========================================================================

#[cfg(all(unix, feature = "telegram"))]
mod telegram_dc {
    use super::*;
    use aes::cipher::BlockDecrypt;
    use grammers_tl_types as tl;
    use sha2::{Digest, Sha256};
    use tl::{Identifiable, Serializable};

    fn auth_key() -> [u8; 256] {
        std::array::from_fn(|i| (i as u8).wrapping_mul(7))
    }

    fn file_bytes() -> Vec<u8> {
        (0..1000u32).map(|i| (i % 251) as u8).collect()
    }

    const DOCUMENT: i64 = 5555;
    const CHANNELS: [i64; 3] = [1_234_567_890, 2_000_000_000, 5];

    #[derive(Default)]
    struct State {
        /// (method, channel id or 0, message id or 0)
        calls: Mutex<Vec<(&'static str, i64, i32)>>,
        dropped: AtomicUsize,
    }

    enum Action {
        Result(Vec<u8>),
        Error(i32, &'static str),
        Hang,
        Silent,
    }

    fn sha(parts: &[&[u8]]) -> [u8; 32] {
        let mut hash = Sha256::new();
        parts.iter().for_each(|p| hash.update(p));
        hash.finalize().into()
    }

    /// MTProto 2.0 AES-IGE; `x` is 0 towards the server and 8 from it.
    fn ige(x: usize, msg_key: &[u8], data: &[u8], encrypt: bool) -> Vec<u8> {
        let auth = auth_key();
        let a = sha(&[msg_key, &auth[x..x + 36]]);
        let b = sha(&[&auth[40 + x..76 + x], msg_key]);
        let key: Vec<u8> = [&a[..8], &b[8..24], &a[24..]].concat();
        let iv: Vec<u8> = [&b[..8], &a[8..24], &b[24..]].concat();
        let cipher = aes::Aes256::new_from_slice(&key).unwrap();
        let (mut prev_cipher, mut prev_plain) = (iv[..16].to_vec(), iv[16..].to_vec());
        let mut out = Vec::new();
        for block in data.chunks_exact(16) {
            let (before, after) = if encrypt {
                (&prev_cipher, &prev_plain)
            } else {
                (&prev_plain, &prev_cipher)
            };
            let mut work =
                GenericArray::from(std::array::from_fn::<u8, 16, _>(|i| block[i] ^ before[i]));
            if encrypt {
                cipher.encrypt_block(&mut work);
            } else {
                cipher.decrypt_block(&mut work);
            }
            let result: Vec<u8> = (0..16).map(|i| work[i] ^ after[i]).collect();
            if encrypt {
                (prev_cipher, prev_plain) = (result.clone(), block.to_vec());
            } else {
                (prev_cipher, prev_plain) = (block.to_vec(), result.clone());
            }
            out.extend(result);
        }
        out
    }

    fn crc32(data: &[u8]) -> u32 {
        !data.iter().fold(!0u32, |mut crc, &byte| {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
            }
            crc
        })
    }

    fn le32(data: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
    }

    fn le64(data: &[u8], at: usize) -> i64 {
        i64::from_le_bytes(data[at..at + 8].try_into().unwrap())
    }

    fn channel(id: i64) -> tl::enums::Chat {
        tl::enums::Chat::Channel(tl::types::Channel {
            creator: false,
            left: false,
            broadcast: true,
            verified: false,
            megagroup: false,
            restricted: false,
            signatures: false,
            min: false,
            scam: false,
            has_link: false,
            has_geo: false,
            slowmode_enabled: false,
            call_active: false,
            call_not_empty: false,
            fake: false,
            gigagroup: false,
            noforwards: false,
            join_to_send: false,
            join_request: false,
            forum: false,
            stories_hidden: false,
            stories_hidden_min: false,
            stories_unavailable: false,
            signature_profiles: false,
            id,
            access_hash: Some(99),
            title: "c".into(),
            username: None,
            photo: tl::enums::ChatPhoto::Empty,
            date: 0,
            restriction_reason: None,
            admin_rights: None,
            banned_rights: None,
            default_banned_rights: None,
            participants_count: None,
            usernames: None,
            stories_max_id: None,
            color: None,
            profile_color: None,
            emoji_status: None,
            level: None,
            subscription_until_date: None,
        })
    }

    fn message(id: i32, channel_id: i64) -> tl::enums::Message {
        let attributes = vec![
            tl::types::DocumentAttributeVideo {
                round_message: false,
                supports_streaming: true,
                nosound: false,
                duration: 5400.0,
                w: 1920,
                h: 1080,
                preload_prefix_size: None,
                video_start_ts: None,
            }
            .into(),
            tl::types::DocumentAttributeFilename {
                file_name: "movie.mkv".into(),
            }
            .into(),
        ];
        let document = tl::types::Document {
            id: DOCUMENT,
            access_hash: 77,
            file_reference: vec![1, 2, 3],
            date: 0,
            mime_type: "video/x-matroska".into(),
            size: 1000,
            thumbs: None,
            video_thumbs: None,
            dc_id: 2,
            attributes,
        };
        tl::enums::Message::Message(tl::types::Message {
            out: false,
            mentioned: false,
            media_unread: false,
            silent: false,
            post: true,
            from_scheduled: false,
            legacy: false,
            edit_hide: false,
            pinned: false,
            noforwards: false,
            invert_media: false,
            offline: false,
            id,
            from_id: None,
            from_boosts_applied: None,
            peer_id: tl::types::PeerChannel { channel_id }.into(),
            saved_peer_id: None,
            fwd_from: None,
            via_bot_id: None,
            via_business_bot_id: None,
            reply_to: None,
            date: 0,
            message: String::new(),
            media: Some(tl::enums::MessageMedia::Document(
                tl::types::MessageMediaDocument {
                    nopremium: false,
                    spoiler: false,
                    video: false,
                    round: false,
                    voice: false,
                    document: Some(document.into()),
                    alt_document: None,
                    ttl_seconds: None,
                },
            )),
            reply_markup: None,
            entities: None,
            views: None,
            forwards: None,
            replies: None,
            edit_date: None,
            post_author: None,
            grouped_id: None,
            reactions: None,
            restriction_reason: None,
            ttl_period: None,
            quick_reply_shortcut_id: None,
            effect: None,
            factcheck: None,
        })
    }

    fn config() -> Vec<u8> {
        tl::enums::Config::Config(tl::types::Config {
            default_p2p_contacts: false,
            preload_featured_stickers: false,
            revoke_pm_inbox: false,
            blocked_mode: false,
            force_try_ipv6: false,
            date: 0,
            expires: i32::MAX,
            test_mode: false,
            this_dc: 2,
            dc_options: Vec::new(),
            dc_txt_domain_name: String::new(),
            chat_size_max: 200,
            megagroup_size_max: 200,
            forwarded_count_max: 100,
            online_update_period_ms: 1000,
            offline_blur_timeout_ms: 1000,
            offline_idle_timeout_ms: 1000,
            online_cloud_timeout_ms: 1000,
            notify_cloud_delay_ms: 1000,
            notify_default_delay_ms: 1000,
            push_chat_period_ms: 1000,
            push_chat_limit: 1,
            edit_time_limit: 1,
            revoke_time_limit: 1,
            revoke_pm_time_limit: 1,
            rating_e_decay: 1,
            stickers_recent_limit: 1,
            channels_read_media_period: 1,
            tmp_sessions: None,
            call_receive_timeout_ms: 1000,
            call_ring_timeout_ms: 1000,
            call_connect_timeout_ms: 1000,
            call_packet_timeout_ms: 1000,
            me_url_prefix: String::new(),
            autoupdate_url_prefix: None,
            gif_search_username: None,
            venue_search_username: None,
            img_search_username: None,
            static_maps_provider: None,
            caption_length_max: 100,
            message_length_max: 100,
            webfile_dc_id: 4,
            suggested_lang_code: None,
            lang_pack_version: None,
            base_lang_pack_version: None,
            reactions_default: None,
            autologin_token: None,
        })
        .to_bytes()
    }

    /// Answer to a message lookup; the message id selects the behaviour.
    fn lookup(state: &State, channel_id: i64, id: i32) -> Action {
        match id {
            420 => Action::Error(420, "FLOOD_WAIT_100"),
            403 => Action::Error(400, "CHANNEL_PRIVATE"),
            500 => Action::Hang,
            501 if state.dropped.fetch_add(1, Ordering::SeqCst) == 0 => Action::Hang,
            600 => Action::Silent,
            _ => {
                let found = if id == 404 {
                    tl::enums::Message::Empty(tl::types::MessageEmpty { id, peer_id: None })
                } else {
                    message(id, channel_id)
                };
                Action::Result(if channel_id == 0 {
                    tl::enums::messages::Messages::Messages(tl::types::messages::Messages {
                        messages: vec![found],
                        chats: Vec::new(),
                        users: Vec::new(),
                    })
                    .to_bytes()
                } else {
                    tl::enums::messages::Messages::ChannelMessages(
                        tl::types::messages::ChannelMessages {
                            inexact: false,
                            pts: 1,
                            count: 1,
                            offset_id_offset: None,
                            messages: vec![found],
                            topics: Vec::new(),
                            chats: vec![channel(channel_id)],
                            users: Vec::new(),
                        },
                    )
                    .to_bytes()
                })
            }
        }
    }

    fn call(state: &State, body: &[u8]) -> Option<Action> {
        use tl::functions as f;
        let method = le32(body, 0);
        let note = |name, channel, id| state.calls.lock().unwrap().push((name, channel, id));
        Some(if method == 0xda9b_0d0d {
            Action::Result(config())
        } else if method == f::channels::GetMessages::CONSTRUCTOR_ID {
            let (channel_id, id) = (le64(body, 8), le32(body, 36) as i32);
            note("channels.getMessages", channel_id, id);
            lookup(state, channel_id, id)
        } else if method == f::messages::GetMessages::CONSTRUCTOR_ID {
            let id = le32(body, 16) as i32;
            note("messages.getMessages", 0, id);
            lookup(state, 0, id)
        } else if method == f::channels::GetChannels::CONSTRUCTOR_ID {
            let chats = vec![channel(le64(body, 16))];
            Action::Result(
                tl::enums::messages::Chats::Chats(tl::types::messages::Chats { chats }).to_bytes(),
            )
        } else if method == f::messages::GetDialogs::CONSTRUCTOR_ID {
            Action::Result(
                tl::enums::messages::Dialogs::Dialogs(tl::types::messages::Dialogs {
                    dialogs: Vec::new(),
                    messages: Vec::new(),
                    chats: CHANNELS.iter().map(|&id| channel(id)).collect(),
                    users: Vec::new(),
                })
                .to_bytes(),
            )
        } else if method == f::messages::GetHistory::CONSTRUCTOR_ID
            || method == f::messages::Search::CONSTRUCTOR_ID
        {
            Action::Result(
                tl::enums::messages::Messages::Messages(tl::types::messages::Messages {
                    messages: vec![message(42, CHANNELS[0])],
                    chats: Vec::new(),
                    users: Vec::new(),
                })
                .to_bytes(),
            )
        } else if method == f::contacts::ResolveUsername::CONSTRUCTOR_ID {
            note("contacts.resolveUsername", 0, 0);
            if body.windows(7).any(|w| w == b"missing") {
                Action::Error(400, "USERNAME_NOT_OCCUPIED")
            } else {
                Action::Result(
                    tl::enums::contacts::ResolvedPeer::Peer(tl::types::contacts::ResolvedPeer {
                        peer: tl::types::PeerChannel {
                            channel_id: CHANNELS[0],
                        }
                        .into(),
                        chats: vec![channel(CHANNELS[0])],
                        users: Vec::new(),
                    })
                    .to_bytes(),
                )
            }
        } else if method == f::upload::GetFile::CONSTRUCTOR_ID {
            let offset = le64(body, body.len() - 12) as usize;
            let limit = le32(body, body.len() - 4) as usize;
            let data = file_bytes();
            let from = offset.min(data.len());
            let to = from.saturating_add(limit).min(data.len());
            Action::Result(
                tl::enums::upload::File::File(tl::types::upload::File {
                    r#type: tl::enums::storage::FileType::FilePartial,
                    mtime: 0,
                    bytes: data[from..to].to_vec(),
                })
                .to_bytes(),
            )
        } else if method == f::updates::GetState::CONSTRUCTOR_ID {
            Action::Result(
                tl::enums::updates::State::State(tl::types::updates::State {
                    pts: 1,
                    qts: 0,
                    date: 0,
                    seq: 0,
                    unread_count: 0,
                })
                .to_bytes(),
            )
        } else {
            return None;
        })
    }

    struct Session {
        stream: TcpStream,
        session_id: i64,
        sent: u32,
        frames: u32,
    }

    impl Session {
        fn send(&mut self, body: &[u8]) -> std::io::Result<()> {
            self.sent += 1;
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let msg_id = (now.as_secs() << 32) + u64::from(self.sent) * 4 + 1;
            let mut plain = Vec::new();
            plain.extend(0i64.to_le_bytes());
            plain.extend(self.session_id.to_le_bytes());
            plain.extend(msg_id.to_le_bytes());
            plain.extend((self.sent * 2 - 1).to_le_bytes());
            plain.extend((body.len() as u32).to_le_bytes());
            plain.extend_from_slice(body);
            let pad = 12 + (16 - (plain.len() + 12) % 16) % 16;
            plain.resize(plain.len() + pad, 0);
            let msg_key = sha(&[&auth_key()[96..128], &plain])[8..24].to_vec();
            let mut payload = KEY_ID.with(std::cell::Cell::get).to_vec();
            payload.extend(&msg_key);
            payload.extend(ige(8, &msg_key, &plain, true));
            let mut frame = (payload.len() as u32 + 12).to_le_bytes().to_vec();
            frame.extend(self.frames.to_le_bytes());
            frame.extend(payload);
            let crc = crc32(&frame);
            frame.extend(crc.to_le_bytes());
            self.frames += 1;
            self.stream.write_all(&frame)
        }

        /// Handle one message from the client; `false` closes the connection.
        fn handle(&mut self, state: &State, msg_id: i64, body: &[u8]) -> bool {
            match le32(body, 0) {
                0x73f1_f8dc => {
                    let mut at = 8;
                    for _ in 0..le32(body, 4) {
                        let inner_id = le64(body, at);
                        let len = le32(body, at + 12) as usize;
                        if !self.handle(state, inner_id, &body[at + 16..at + 16 + len]) {
                            return false;
                        }
                        at += 16 + len;
                    }
                    true
                }
                // ping, ping_delay_disconnect
                0x7abe_77ec | 0xf342_7b8c => {
                    let mut pong = 0x3477_73c5u32.to_le_bytes().to_vec();
                    pong.extend(msg_id.to_le_bytes());
                    pong.extend_from_slice(&body[4..12]);
                    self.send(&pong).is_ok()
                }
                _ => {
                    let action = match call(state, body) {
                        Some(action) => action,
                        None => return true,
                    };
                    let result = match action {
                        Action::Hang => return false,
                        Action::Silent => return true,
                        Action::Result(bytes) => bytes,
                        Action::Error(code, text) => {
                            let mut error = 0x2144_ca19u32.to_le_bytes().to_vec();
                            error.extend(code.to_le_bytes());
                            error.extend(text.to_string().to_bytes());
                            error
                        }
                    };
                    let mut reply = 0xf35c_6d01u32.to_le_bytes().to_vec();
                    reply.extend(msg_id.to_le_bytes());
                    reply.extend(result);
                    self.send(&reply).is_ok()
                }
            }
        }
    }

    fn serve(mut stream: TcpStream, state: Arc<State>) {
        let mut start = [0u8; 4];
        if stream.read_exact(&mut start).is_err() || start[0] == 0x16 {
            return;
        }
        if &start == b"POST" {
            // Only Byparr is ever sent a POST through the tunnel here.
            state.calls.lock().unwrap().push(("http POST", 0, 0));
            return;
        }
        if &start == b"GET " {
            let mut rest = [0u8; 4096];
            let _ = stream.read(&mut rest);
            let body = "ip=203.0.113.9\nwarp=on\ncolo=TST\n";
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            return;
        }
        let mut session = Session {
            stream,
            session_id: 0,
            sent: 0,
            frames: 0,
        };
        let mut length = start;
        loop {
            let total = u32::from_le_bytes(length) as usize;
            if !(12..1 << 20).contains(&total) {
                return;
            }
            let mut frame = vec![0; total - 4];
            if session.stream.read_exact(&mut frame).is_err() {
                return;
            }
            let payload = &frame[4..frame.len() - 4];
            let msg_key = &payload[8..24];
            let plain = ige(0, msg_key, &payload[24..], false);
            session.session_id = le64(&plain, 8);
            let msg_id = le64(&plain, 16);
            let len = le32(&plain, 28) as usize;
            // Answers carry the key id the client used.
            KEY_ID.with(|id| id.set(payload[..8].try_into().unwrap()));
            if !session.handle(&state, msg_id, &plain[32..32 + len]) {
                return;
            }
            if session.stream.read_exact(&mut length).is_err() {
                return;
            }
        }
    }

    thread_local! {
        static KEY_ID: std::cell::Cell<[u8; 8]> = const { std::cell::Cell::new([0; 8]) };
    }

    const USQUE: &str = r#"#!/usr/bin/env python3
import os, socket, sys, threading, time
WORLD = @PORT@
IDENTITY = @IDENTITY@
args = sys.argv[1:]
config = args[args.index("-c") + 1]
if "register" in args:
    with open(config, "w") as f:
        f.write(IDENTITY)
    sys.exit(0)
def orphaned():
    parent = os.getppid()
    while os.getppid() == parent:
        time.sleep(0.2)
    os._exit(0)
def exact(s, n):
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data
def pump(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    for s in (a, b):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
def handle(client):
    try:
        exact(client, exact(client, 2)[1])
        client.sendall(b"\x05\x00")
        atyp = exact(client, 4)[3]
        exact(client, {1: 4, 4: 16}[atyp] if atyp != 3 else exact(client, 1)[0])
        exact(client, 2)
        for attempt in range(10):
            try:
                up = socket.create_connection(("127.0.0.1", WORLD), timeout=1)
                break
            except OSError:
                pass
        up.settimeout(None)
        client.sendall(b"\x05\x00\x00\x01" + bytes(6))
        threading.Thread(target=pump, args=(up, client), daemon=True).start()
        pump(client, up)
    except Exception:
        client.close()
threading.Thread(target=orphaned, daemon=True).start()
server = socket.create_server(("127.0.0.1", int(args[args.index("-p") + 1])))
while True:
    conn = server.accept()[0]
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
"#;

    struct Telegram {
        proxy: Proxy,
        state: Arc<State>,
        _dir: tempfile::TempDir,
    }

    impl Telegram {
        async fn start() -> Self {
            Self::start_with(&[]).await
        }

        async fn start_with(extra: &[(&'static str, String)]) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let state = Arc::new(State::default());
            let shared = Arc::clone(&state);
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let state = Arc::clone(&shared);
                    std::thread::spawn(move || serve(stream, state));
                }
            });
            let identity = serde_json::json!({
                "private_key": "ZmFrZS1wcml2YXRlLWtleS1mYWtlLXByaXZhdGUta2V5",
                "endpoint_v4": "162.159.198.1",
                "endpoint_v6": "2606:4700:103::1",
                "endpoint_h2_v4": "162.159.198.2",
                "endpoint_h2_v6": "2606:4700:103::2",
                "endpoint_pub_key": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE6mUNDbp16fo85VyyC+I4Gn511xcH\nAp8kebN5o3CANp9a1A05ICBH2wDfbvHPYan0Drzs6J12TTI7uveRkCR0bA==\n-----END PUBLIC KEY-----\n",
                "id": "00000000-0000-4000-8000-000000000001",
                "access_token": "ZmFrZS1hY2Nlc3MtdG9rZW4=",
                "ipv4": "172.16.0.2",
                "ipv6": "2606:4700:110:8a36:df92:102a:9602:fa18",
            });
            let dir = tempfile::tempdir().unwrap();
            let binary = dir.path().join("usque");
            let script = USQUE.replace("@PORT@", &port.to_string()).replace(
                "@IDENTITY@",
                &serde_json::json!(identity.to_string()).to_string(),
            );
            std::fs::write(&binary, script).unwrap();
            std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
            let session = [&[2u8, 127, 0, 0, 1, 0, 9][..], &auth_key()].concat();
            let mut settings = vec![
                password(),
                env("APP__WARP__ENABLED", true),
                env("APP__WARP__BINARY", binary.display()),
                env("APP__WARP__STATE_DIR", dir.path().join("state").display()),
                env("APP__WARP__PROBE_URL", "http://probe.warp.invalid/trace"),
                env("APP__TELEGRAM__API_ID", 12345),
                env("APP__TELEGRAM__API_HASH", "0123456789abcdef"),
                env(
                    "APP__TELEGRAM__SESSION_STRING",
                    format!("1{}", URL_SAFE_NO_PAD.encode(session)),
                ),
            ];
            settings.extend_from_slice(extra);
            let proxy = Proxy::start(&settings).await;
            let telegram = Telegram {
                proxy,
                state,
                _dir: dir,
            };
            // Wait for the tunnel and the first Telegram connection.
            let url = telegram.url("stream", "chat_id=-1000000000005&message_id=1");
            let deadline = Instant::now() + Duration::from_secs(40);
            loop {
                let answer = once(client().head(&url)).await;
                let looked_up = !telegram.state.calls.lock().unwrap().is_empty();
                if looked_up && answer.is_ok() {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "SETUP: no Telegram lookup: {:?}\n{}",
                    answer.map(|a| (a.status, a.text())),
                    telegram.proxy.logs()
                );
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            telegram.state.calls.lock().unwrap().clear();
            telegram
        }

        fn url(&self, route: &str, query: &str) -> String {
            self.proxy.url(&format!(
                "/proxy/telegram/{route}?{query}&api_password={}",
                enc(PASSWORD)
            ))
        }

        async fn head(&self, query: &str) -> Answer {
            once(client().head(self.url("stream", query)))
                .await
                .unwrap()
        }

        fn take_calls(&self) -> Vec<(&'static str, i64, i32)> {
            std::mem::take(&mut self.state.calls.lock().unwrap())
        }
    }

    /// Uses this module's WARP stand-in.
    #[tokio::test(flavor = "multi_thread")]
    async fn e7_byparr_is_refused_in_warp_mode() {
        let byparr = Mock::start(|_| ok(r#"{"status":"error","message":"no"}"#));
        let tg = Telegram::start_with(&[env("APP__EXTRACTOR__BYPARR_URL", byparr.url(""))]).await;
        let path = format!(
            "/extractor/video?host=Doodstream&d={}&api_password={}",
            enc("http://dood.test/e/abc"),
            enc(PASSWORD)
        );
        let answer = once(client().get(tg.proxy.url(&path))).await.unwrap();
        assert!(answer.status >= 400, "{}", answer.status);
        assert!(byparr.hits().is_empty(), "Byparr called outside WARP");
        let calls = tg.take_calls();
        assert!(
            !calls.iter().any(|c| c.0 == "http POST"),
            "Byparr called through WARP: {}",
            answer.text()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f1_channel_ids_map_to_the_right_channel() {
        let tg = Telegram::start().await;
        let mut failures = Vec::new();
        let link = format!("d={}", enc("https://t.me/c/1234567890/42"));
        for (query, channel) in [
            ("chat_id=-1001234567890&message_id=42", 1_234_567_890),
            (link.as_str(), 1_234_567_890),
            ("chat_id=-1002000000000&message_id=42", 2_000_000_000),
            ("chat_id=-1000000000005&message_id=42", 5),
        ] {
            let answer = tg.head(query).await;
            let calls = tg.take_calls();
            if !calls.contains(&("channels.getMessages", channel, 42)) || answer.status != 200 {
                failures.push(format!(
                    "{query}: status {}, calls {calls:?}",
                    answer.status
                ));
            }
        }
        assert_no_failures(failures);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f1_forum_links_fetch_the_last_number() {
        let tg = Telegram::start().await;
        let mut failures = Vec::new();
        for link in [
            "https://t.me/c/1234567890/7/99",
            "https://t.me/forumname/7/99",
        ] {
            tg.head(&format!("d={}", enc(link))).await;
            let calls = tg.take_calls();
            if !calls
                .iter()
                .any(|c| c.0 == "channels.getMessages" && c.2 == 99)
            {
                failures.push(format!("{link}: {calls:?}"));
            }
        }
        assert_no_failures(failures);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f2_unsatisfiable_ranges_are_416() {
        let tg = Telegram::start().await;
        let url = tg.url("stream", "chat_id=-1001234567890&message_id=42");
        let mut failures = Vec::new();
        for range in ["bytes=1000-", "bytes=-0", "bytes=5000-6000"] {
            for request in [client().get(&url), client().head(&url)] {
                let answer = match once(request.header("range", range)).await {
                    Ok(answer) => answer,
                    Err(e) => {
                        failures.push(format!("{range}: no answer: {e}"));
                        continue;
                    }
                };
                let total = answer.header("content-range");
                if answer.status != 416 || total != "bytes */1000" {
                    failures.push(format!(
                        "{range}: status {}, Content-Range {total:?}",
                        answer.status
                    ));
                }
            }
        }
        assert_no_failures(failures);
    }

    /// Guard: a satisfiable range is served (also checks the stand-in).
    /// Passes on the unfixed code.
    #[tokio::test(flavor = "multi_thread")]
    async fn guard_f2_satisfiable_ranges_are_served() {
        let tg = Telegram::start().await;
        let url = tg.url("stream", "chat_id=-1001234567890&message_id=42");
        for (range, from, to) in [("bytes=10-19", 10, 20), ("bytes=-5", 995, 1000)] {
            let answer = once(client().get(&url).header("range", range))
                .await
                .unwrap();
            assert_eq!(answer.status, 206);
            assert_eq!(answer.body, &file_bytes()[from..to]);
            assert_eq!(
                answer.header("content-range"),
                format!("bytes {from}-{}/1000", to - 1)
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f3_lookup_failures_have_their_own_statuses() {
        let tg = Telegram::start().await;
        let mut failures = Vec::new();
        for (id, expected) in [(404, 404), (420, 503), (403, 403), (500, 502)] {
            let answer = tg
                .head(&format!("chat_id=-1001234567890&message_id={id}"))
                .await;
            let lookups = tg.take_calls().iter().filter(|c| c.2 == id).count();
            if answer.status != expected {
                failures.push(format!(
                    "message {id}: {}, expected {expected}",
                    answer.status
                ));
            }
            if id == 420 && answer.header("retry-after") != "100" {
                failures.push(format!("Retry-After {:?}", answer.header("retry-after")));
            }
            if id == 500 && lookups != 2 {
                failures.push(format!("dead connection: {lookups} lookups, expected 2"));
            }
        }
        let link = format!("d={}", enc("https://t.me/missingname/5"));
        let answer = tg.head(&link).await;
        if answer.status != 404 {
            failures.push(format!("unknown username: {}", answer.status));
        }
        assert_no_failures(failures);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f3_a_dead_connection_is_reset_and_the_lookup_retried() {
        let tg = Telegram::start().await;
        let answer = tg.head("chat_id=-1001234567890&message_id=501").await;
        assert_eq!(answer.status, 200, "{}", answer.text());
    }

    /// Guard: one lookup without an answer does not stall the others.
    /// Passes on the unfixed code.
    #[tokio::test(flavor = "multi_thread")]
    async fn guard_f3_a_stalled_lookup_does_not_block_others() {
        let tg = Telegram::start().await;
        let stalled = client().head(tg.url("stream", "chat_id=-1001234567890&message_id=600"));
        let stalled = tokio::spawn(once(stalled));
        let deadline = Instant::now() + Duration::from_secs(20);
        while !tg.state.calls.lock().unwrap().iter().any(|c| c.2 == 600) {
            assert!(Instant::now() < deadline, "lookup never arrived");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let other = tg.head("chat_id=-1001234567890&message_id=42");
        let other = tokio::time::timeout(Duration::from_secs(10), other).await;
        assert_eq!(other.expect("blocked").status, 200);
        let status_url = tg.url("status", "x=1");
        let status = get(&status_url);
        let status = tokio::time::timeout(Duration::from_secs(10), status).await;
        assert_eq!(status.expect("blocked").unwrap().status, 200);
        stalled.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f8_info_describes_every_form_of_reference() {
        let tg = Telegram::start().await;
        // Bot API file id: type, dc, id, access hash; zero runs are packed.
        let raw = [
            &0x0102_0304i32.to_le_bytes()[..],
            &2i32.to_le_bytes(),
            &DOCUMENT.to_le_bytes(),
            &77i64.to_le_bytes(),
        ]
        .concat();
        let mut packed = Vec::new();
        for byte in raw {
            match (byte, packed.last_mut()) {
                (0, Some((0, n))) => *n += 1,
                (0, _) => packed.push((0u8, 1u8)),
                _ => packed.push((byte, 0)),
            }
        }
        let packed: Vec<u8> = packed
            .into_iter()
            .flat_map(|(b, n)| if b == 0 { vec![0, n] } else { vec![b] })
            .collect();
        let file_id = URL_SAFE_NO_PAD.encode(packed);
        let mut failures = Vec::new();
        for query in [
            format!("d={}", enc("https://t.me/c/1234567890/42")),
            format!("url={}", enc("https://t.me/somechannel/42")),
            "chat_id=-1001234567890&message_id=42".to_string(),
            format!("chat_id=-1001234567890&document_id={DOCUMENT}"),
            format!("chat_id=-1001234567890&file_id={file_id}"),
        ] {
            let answer = once(client().get(tg.url("info", &query))).await.unwrap();
            let info: serde_json::Value = serde_json::from_slice(&answer.body).unwrap_or_default();
            let good = answer.status == 200
                && info["file_size"] == 1000
                && info["mime_type"] == "video/x-matroska"
                && info["file_name"] == "movie.mkv"
                && info["duration"].as_f64() == Some(5400.0);
            if !good {
                failures.push(format!("{query}: {} {}", answer.status, answer.text()));
            }
        }
        for (query, expected) in [("x=1", 400), ("chat_id=-1001234567890&message_id=404", 404)] {
            let answer = once(client().get(tg.url("info", query))).await.unwrap();
            if answer.status != expected {
                failures.push(format!("{query}: {}, expected {expected}", answer.status));
            }
        }
        assert_no_failures(failures);
    }
}

// ===========================================================================
// F5, F6: Acestream, against a stand-in engine
// ===========================================================================

const CONTENT: &str = "0123456789abcdef0123456789abcdef01234567";

fn playlist_of(url: &str) -> String {
    format!("#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXT-X-MEDIA-SEQUENCE:0\n#EXTINF:4,\n{url}\n")
}

/// The engine's answers when all is well.
fn engine_reply(hit: &Hit) -> Reply {
    let origin = format!("http://{}", hit.host());
    let path = hit.path();
    if path == "/ace/manifest.m3u8" && hit.param("format").as_deref() == Some("json") {
        let id = hit.param("id").or_else(|| hit.param("infohash")).unwrap();
        ok(serde_json::json!({"error": null, "response": {
            "playback_url": format!("{origin}/playback/{id}"),
            "stat_url": format!("{origin}/stat/{id}"),
            "command_url": format!("{origin}/cmd/{id}"),
            "infohash": id, "playback_session_id": "s1", "is_live": 1,
        }})
        .to_string())
    } else if path == "/ace/manifest.m3u8" || path.starts_with("/playback/") {
        ok(playlist_of(&format!("{origin}/seg/1.ts")))
    } else if path == "/ace/getstream" {
        let packet = vec![0x47; 188];
        Reply::new(
            200,
            "video/mp2t",
            Body::Endless(packet.clone(), packet, Duration::from_millis(100)),
        )
    } else if path.starts_with("/seg/") {
        ok("segment bytes")
    } else {
        ok(r#"{"response":"ok","error":null}"#)
    }
}

async fn acestream(engine: &Mock, settings: &[(&'static str, String)]) -> Proxy {
    let mut all = vec![
        env("APP__ACESTREAM__HOST", "127.0.0.1"),
        env("APP__ACESTREAM__PORT", engine.addr.port()),
        env("APP__SERVER__WORKERS", 4),
    ];
    all.extend_from_slice(settings);
    Proxy::start(&all).await
}

fn ace_url(proxy: &Proxy, route: &str) -> String {
    proxy.url(&format!("/proxy/acestream/{route}?id={CONTENT}"))
}

/// Session requests made to the engine.
fn inits(engine: &Mock) -> usize {
    let hits = engine.hits();
    hits.iter()
        .filter(|h| h.param("format").as_deref() == Some("json"))
        .count()
}

/// Manifest requests without `format=json`: the free mode.
fn free_requests(engine: &Mock) -> usize {
    let hits = engine.hits();
    hits.iter()
        .filter(|h| h.path() == "/ace/manifest.m3u8" && h.param("format").is_none())
        .count()
}

fn stops(engine: &Mock) -> usize {
    let hits = engine.hits();
    hits.iter()
        .filter(|h| h.param("method").as_deref() == Some("stop"))
        .count()
}

/// A player on the raw stream; dropping it closes the connection.
async fn viewer(proxy: &Proxy) -> reqwest::Response {
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(2))
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let url = ace_url(proxy, "stream");
    for attempt in 0.. {
        match client.get(&url).send().await {
            Ok(mut response) => {
                assert_eq!(response.status(), 200);
                response.chunk().await.unwrap().expect("no data");
                return response;
            }
            Err(e) if e.is_connect() && attempt < 5 => {}
            Err(e) => panic!("{e}"),
        }
    }
    unreachable!()
}

#[tokio::test(flavor = "multi_thread")]
async fn f5_simultaneous_first_requests_open_one_engine_session() {
    let engine = Mock::start(|hit| {
        if hit.param("format").is_some() {
            std::thread::sleep(Duration::from_millis(700));
        }
        engine_reply(hit)
    });
    let proxy = acestream(&engine, &[]).await;
    let url = ace_url(&proxy, "manifest.m3u8");
    let requests: Vec<_> = (0..10)
        .map(|_| tokio::spawn(once(build_client(0).get(&url))))
        .collect();
    for request in requests {
        assert_eq!(request.await.unwrap().unwrap().status, 200);
    }
    assert_eq!(inits(&engine), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn f5_one_viewer_leaving_never_stops_another() {
    let engine = Mock::start(engine_reply);
    let proxy = acestream(&engine, &[]).await;
    let mut kept = viewer(&proxy).await;
    for _ in 0..3 {
        // Each joins on a new connection, so likely on another worker.
        drop(viewer(&proxy).await);
    }
    let until = Instant::now() + Duration::from_secs(33);
    while Instant::now() < until {
        kept.chunk().await.unwrap().expect("stream ended");
    }
    assert_eq!(stops(&engine), 0, "stopped under a viewer");
    assert_eq!(inits(&engine), 1, "one session for one id");
}

/// Guard: passes on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn guard_f5_the_last_viewer_leaving_stops_the_engine() {
    let engine = Mock::start(engine_reply);
    let proxy = acestream(&engine, &[]).await;
    drop(viewer(&proxy).await);
    let deadline = Instant::now() + Duration::from_secs(45);
    while stops(&engine) == 0 {
        assert!(Instant::now() < deadline, "never stopped");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn f5_manifest_only_sessions_are_stopped_at_the_engine() {
    let engine = Mock::start(engine_reply);
    let proxy = acestream(&engine, &[]).await;
    text(&ace_url(&proxy, "manifest.m3u8")).await.unwrap();
    // The documented grace time is 30 s.
    let deadline = Instant::now() + Duration::from_secs(45);
    while stops(&engine) == 0 {
        assert!(Instant::now() < deadline, "no stop command after 45 s");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn f5_a_failed_playback_url_is_recreated_once() {
    let mut failures = Vec::new();
    for code in [403, 404, 500] {
        for failing in [1, usize::MAX] {
            let count = AtomicUsize::new(0);
            let engine = Mock::start(move |hit| {
                if hit.path().starts_with("/playback/")
                    && count.fetch_add(1, Ordering::SeqCst) < failing
                {
                    return status(code);
                }
                engine_reply(hit)
            });
            let proxy = acestream(&engine, &[]).await;
            let answer = once(client().get(ace_url(&proxy, "manifest.m3u8")))
                .await
                .unwrap();
            let status_ok = if failing == 1 {
                answer.status == 200
            } else {
                answer.status >= 400
            };
            if !status_ok || inits(&engine) != 2 {
                failures.push(format!(
                    "{code}, {} failure(s): status {}, {} session requests",
                    if failing == 1 { "one" } else { "endless" },
                    answer.status,
                    inits(&engine)
                ));
            }
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn f6_only_the_premium_error_counts_as_premium() {
    let mut failures = Vec::new();
    for (name, mode) in [("JSON error", 0), ("hang-up, token 'activate'", 1)] {
        let engine = Mock::start(move |hit| {
            if hit.param("format").is_none() {
                return engine_reply(hit);
            }
            match mode {
                0 => ok(r#"{"response":null,"error":"content not found"}"#),
                _ => Reply::new(200, "text/plain", Body::Hangup),
            }
        });
        let token = [env("APP__ACESTREAM__ACCESS_TOKEN", "activate")];
        let settings: &[_] = if mode == 1 { &token } else { &[] };
        let proxy = acestream(&engine, settings).await;
        let answer = once(client().get(ace_url(&proxy, "manifest.m3u8")))
            .await
            .unwrap();
        if answer.status < 400 || free_requests(&engine) != 0 {
            failures.push(format!(
                "{name}: status {}, {} free-mode requests",
                answer.status,
                free_requests(&engine)
            ));
        }
    }
    assert_no_failures(failures);
}

/// Guard: the engine's premium error still selects the free mode.
/// Passes on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn guard_f6_a_premium_error_selects_the_free_mode() {
    let engine = Mock::start(|hit| match hit.param("format") {
        Some(_) => ok(r#"{"response":null,"error":"This feature requires Premium"}"#),
        None => engine_reply(hit),
    });
    let proxy = acestream(&engine, &[]).await;
    let playlist = text(&ace_url(&proxy, "manifest.m3u8")).await.unwrap();
    assert_eq!(segments(&playlist).len(), 1, "{playlist}");
    assert!(free_requests(&engine) >= 1);
}

/// Guard: passes on the unfixed code.
#[tokio::test(flavor = "multi_thread")]
async fn guard_f6_encrypted_links_work_through_to_the_segments() {
    let engine = Mock::start(engine_reply);
    let proxy = acestream(&engine, &[password()]).await;
    let query = format!(
        "{}&api_password={}",
        ace_url(&proxy, "manifest.m3u8"),
        enc(PASSWORD)
    );
    let engine_url = format!("http://127.0.0.1:{}/", engine.addr.port());
    let token = generate_link(
        &proxy,
        "/proxy/acestream/manifest.m3u8",
        &engine_url,
        &format!("id={CONTENT}"),
    )
    .await;
    let mut failures = Vec::new();
    for (name, url) in [("password in query", query), ("token link", token)] {
        let playlist = match text(&url).await {
            Ok(playlist) => playlist,
            Err(e) => {
                failures.push(format!("{name}: manifest: {e}"));
                continue;
            }
        };
        let link = segments(&playlist).pop().expect("no segment");
        let answer = get(&link).await.unwrap();
        if answer.status != 200 || answer.text() != "segment bytes" {
            failures.push(format!(
                "{name}: segment: {} {}",
                answer.status,
                answer.text()
            ));
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn f6_status_lists_sessions() {
    let engine = Mock::start(engine_reply);
    let proxy = acestream(&engine, &[]).await;
    let status_url = proxy.url("/proxy/acestream/status");
    assert!(!text(&status_url).await.unwrap().contains(CONTENT));
    text(&ace_url(&proxy, "manifest.m3u8")).await.unwrap();
    // Asked repeatedly: the answer must not depend on the worker.
    for _ in 0..6 {
        let status = once(build_client(0).get(&status_url)).await.unwrap().text();
        assert!(status.contains(CONTENT), "{status}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn f6_head_works_on_segments() {
    let engine = Mock::start(engine_reply);
    let proxy = acestream(&engine, &[]).await;
    let playlist = text(&ace_url(&proxy, "manifest.m3u8")).await.unwrap();
    let link = segments(&playlist).pop().expect("no segment");
    let answer = once(client().head(&link)).await.unwrap();
    assert_eq!(answer.status, 200);
    assert_eq!(answer.header("content-type"), "video/mp2t");
    assert!(answer.body.is_empty());
}

// ===========================================================================
// F7: transcoding
// ===========================================================================

#[cfg(all(unix, feature = "transcode"))]
mod transcode {
    use super::*;

    fn installed(tool: &str) -> bool {
        let found = Command::new(tool)
            .arg("-version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !found {
            eprintln!("SKIPPED: {tool} is not installed");
        }
        found
    }

    /// Stand-in `ffmpeg`: records how it was started and what is on its
    /// standard input, then produces output until it is stopped.
    const FFMPEG: &str = r#"#!/usr/bin/env python3
import json, os, select, sys, time
LOG = @LOG@
def log(**entry):
    with open(LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")
if "-encoders" in sys.argv:
    print(" V..... libx264              H.264")
    sys.exit(0)
log(pid=os.getpid(), args=sys.argv[1:])
data = b""
end = time.time() + 0.5
while time.time() < end and select.select([0], [], [], 0.1)[0]:
    chunk = os.read(0, 4096)
    if not chunk:
        break
    data += chunk
log(stdin=data.decode("latin-1"))
for i in range(600):
    os.write(1, b"x" * 65536 if i < 4 else b"y" * 1024)
    time.sleep(0.05)
"#;

    struct Fake {
        dir: tempfile::TempDir,
    }

    impl Fake {
        fn new() -> (Fake, (&'static str, String)) {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            let binary = dir.path().join("ffmpeg");
            let log = serde_json::json!(dir.path().join("log").to_str().unwrap()).to_string();
            std::fs::write(&binary, FFMPEG.replace("@LOG@", &log)).unwrap();
            std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
            let setting = env("FFMPEG_PATH", binary.display());
            (Fake { dir }, setting)
        }

        fn log(&self) -> Vec<serde_json::Value> {
            let text = std::fs::read_to_string(self.dir.path().join("log")).unwrap_or_default();
            text.lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect()
        }

        fn runs(&self) -> Vec<serde_json::Value> {
            let log = self.log();
            log.into_iter().filter(|e| e["args"].is_array()).collect()
        }
    }

    fn transcode_url(proxy: &Proxy, input: &str) -> String {
        proxy.url(&format!("/proxy/transcode?d={}", enc(input)))
    }

    /// The response once its headers are there; the body is left unread.
    async fn begin(proxy: &Proxy, input: &str) -> reqwest::Response {
        let request = build_client(0).get(transcode_url(proxy, input)).send();
        tokio::time::timeout(Duration::from_secs(12), request)
            .await
            .expect("no response while ffmpeg is producing: output is buffered")
            .unwrap()
    }

    /// Send the request without waiting, then wait until ffmpeg has logged
    /// the wanted entry.  The caller aborts or keeps the request.
    async fn run_of(
        fake: &Fake,
        proxy: &Proxy,
        input: &str,
        key: &str,
    ) -> (serde_json::Value, tokio::task::JoinHandle<()>) {
        let request = build_client(0).get(transcode_url(proxy, input)).send();
        let request = tokio::spawn(async move {
            let response = request.await;
            tokio::time::sleep(Duration::from_secs(60)).await;
            drop(response);
        });
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(entry) = fake.log().into_iter().find(|e| !e[key].is_null()) {
                return (entry, request);
            }
            assert!(Instant::now() < deadline, "ffmpeg never ran");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn running(pid: u64) -> bool {
        let ps = Command::new("ps")
            .args(["-o", "state=", "-p", &pid.to_string()])
            .output()
            .unwrap();
        let state = String::from_utf8_lossy(&ps.stdout).trim().to_string();
        !state.is_empty() && !state.starts_with('Z')
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f7_only_http_and_https_inputs_are_accepted() {
        let (fake, setting) = Fake::new();
        let proxy = Proxy::start(&[setting]).await;
        let file = fake.dir.path().join("secret.mp4");
        std::fs::write(&file, "secret").unwrap();
        let mut failures = Vec::new();
        for input in [
            file.display().to_string(),
            format!("file://{}", file.display()),
            "pipe:0".to_string(),
            format!("concat:{}|{}", file.display(), file.display()),
            "ftp://127.0.0.1/x.mp4".to_string(),
        ] {
            let before = fake.runs().len();
            let request = build_client(0).get(transcode_url(&proxy, &input)).send();
            let status = tokio::time::timeout(Duration::from_secs(8), request)
                .await
                .map(|r| r.map(|r| r.status().as_u16()));
            let refused = matches!(status, Ok(Ok(400..=499)));
            if !refused || fake.runs().len() != before {
                failures.push(format!(
                    "{input}: {status:?}, ffmpeg started: {}",
                    fake.runs().len() != before
                ));
            }
        }
        assert_no_failures(failures);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f7_output_is_streamed_and_ffmpeg_dies_with_the_client() {
        let (fake, setting) = Fake::new();
        let proxy = Proxy::start(&[setting]).await;
        let origin = Mock::start(|_| ok("input"));
        let mut response = begin(&proxy, &origin.url("/in.mp4")).await;
        assert_eq!(response.status(), 200);
        let chunk = tokio::time::timeout(Duration::from_secs(10), response.chunk()).await;
        assert!(chunk.expect("buffered").unwrap().is_some());
        let pid = fake.runs()[0]["pid"].as_u64().unwrap();
        assert!(running(pid), "ffmpeg ended before its output was read");
        drop(response);
        let deadline = Instant::now() + Duration::from_secs(10);
        while running(pid) {
            assert!(Instant::now() < deadline, "ffmpeg {pid} is still running");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f7_ffmpeg_does_not_inherit_standard_input() {
        let (fake, setting) = Fake::new();
        let proxy = Proxy::start(&[setting]).await;
        {
            let mut child = proxy.child.lock().unwrap();
            let stdin = child.stdin.as_mut().expect("piped");
            stdin.write_all(b"proxy-private-input\n").unwrap();
            stdin.flush().unwrap();
        }
        let origin = Mock::start(|_| ok("input"));
        let (entry, request) = run_of(&fake, &proxy, &origin.url("/in.mp4"), "stdin").await;
        let seen = entry["stdin"].as_str().unwrap();
        request.abort();
        assert!(!seen.contains("proxy-private-input"), "inherited: {seen:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f7_enabled_false_is_honoured() {
        let (fake, setting) = Fake::new();
        let proxy = Proxy::start(&[setting, env("APP__TRANSCODE__ENABLED", false)]).await;
        let origin = Mock::start(|_| ok("input"));
        let request = build_client(0)
            .get(transcode_url(&proxy, &origin.url("/in.mp4")))
            .send();
        let status = tokio::time::timeout(Duration::from_secs(8), request)
            .await
            .map(|r| r.map(|r| r.status().as_u16()));
        assert!(fake.runs().is_empty(), "ffmpeg was started: {status:?}");
        assert!(matches!(status, Ok(Ok(400..=499 | 503))), "{status:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f7_encoding_settings_are_honoured() {
        let (fake, setting) = Fake::new();
        let proxy = Proxy::start(&[
            setting,
            env("APP__TRANSCODE__PREFER_GPU", false),
            env("APP__TRANSCODE__VIDEO_BITRATE", "5123k"),
            env("APP__TRANSCODE__AUDIO_BITRATE", 123000),
        ])
        .await;
        let origin = Mock::start(|_| ok("input"));
        let (entry, request) = run_of(&fake, &proxy, &origin.url("/in.mp4"), "args").await;
        let args = entry["args"].to_string();
        request.abort();
        for expected in ["libx264", "5123k", "123000"] {
            assert!(args.contains(expected), "{expected} missing: {args}");
        }
    }

    /// Stand-in `ffmpeg` that runs the given shell commands and ends.
    fn shell_ffmpeg(body: &str) -> (tempfile::TempDir, (&'static str, String)) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("ffmpeg");
        std::fs::write(&binary, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        let setting = env("FFMPEG_PATH", binary.display());
        (dir, setting)
    }

    async fn shell_proxy(body: &str) -> (tempfile::TempDir, Proxy) {
        let (dir, setting) = shell_ffmpeg(body);
        let proxy = Proxy::start(&[setting, env("APP__TRANSCODE__PREFER_GPU", false)]).await;
        (dir, proxy)
    }

    const INPUT: &str = "http://user:hunter2@origin.invalid/in.mp4?token=sekrit";

    #[tokio::test(flavor = "multi_thread")]
    async fn f7_ffmpeg_failing_before_output_is_502_and_logged_without_credentials() {
        let (_dir, proxy) = shell_proxy(
            "echo 'http://cdn.invalid/seg?sig=sekrit: Server returned 404 Not Found' >&2\n\
             echo \"$*\" >&2\nexit 7",
        )
        .await;
        for url in [
            transcode_url(&proxy, INPUT),
            proxy.url(&format!(
                "/proxy/transcode/segment.ts?d={}&start_ms=0&end_ms=6000",
                enc(INPUT)
            )),
        ] {
            let answer = get(&url).await.unwrap();
            assert_eq!(answer.status, 502, "{}", answer.text());
            assert!(!answer.text().contains("sekrit"), "{}", answer.text());
        }
        let logs = proxy.logs();
        let warning = logs.lines().position(|l| l.contains("ffmpeg failed"));
        let tail: Vec<&str> = logs.lines().skip(warning.expect(&logs)).collect();
        let tail = tail.join("\n");
        for expected in ["WARN", "7", "Server returned 404", "cdn.invalid"] {
            assert!(tail.contains(expected), "{expected} missing: {logs}");
        }
        for secret in ["seg?sig=", "hunter2", "/in.mp4?token"] {
            assert!(!tail.contains(secret), "{secret} leaked: {tail}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f7_ffmpeg_failing_after_output_breaks_the_transfer() {
        let (_dir, proxy) = shell_proxy("printf PARTIAL\nsleep 1\nexit 1").await;
        let mut response = begin(&proxy, INPUT).await;
        assert_eq!(response.status(), 200);
        let first = response.chunk().await.unwrap().expect("output");
        assert_eq!(&first[..], b"PARTIAL");
        let rest = response.chunk().await;
        assert!(rest.is_err(), "a truncated body ended cleanly: {rest:?}");
        assert!(proxy.logs().contains("ffmpeg failed"), "{}", proxy.logs());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f7_chatty_successful_ffmpeg_is_not_blocked_or_reported() {
        // Far more than a pipe holds, before and after the output.
        let noise = "head -c 1000000 /dev/zero | tr '\\0' x >&2";
        let (_dir, proxy) = shell_proxy(&format!("{noise}\nprintf OUTPUT\n{noise}\nexit 0")).await;
        let answer = get(&transcode_url(&proxy, INPUT)).await.unwrap();
        assert_eq!(answer.status, 200);
        assert_eq!(&answer.body[..], b"OUTPUT");
        assert!(!proxy.logs().contains("ffmpeg failed"), "{}", proxy.logs());
    }

    /// Ten seconds of video with a tone, made once by the real ffmpeg.
    fn clip(seconds: u32, format: &[&str]) -> Vec<u8> {
        let output = Command::new("ffmpeg")
            .args(["-v", "error", "-f", "lavfi", "-i"])
            .arg(format!("testsrc=size=160x120:rate=25:duration={seconds}"))
            .args(["-f", "lavfi", "-i"])
            .arg(format!("sine=duration={seconds}"))
            .args([
                "-c:v", "libx264", "-g", "50", "-pix_fmt", "yuv420p", "-c:a", "aac",
            ])
            .args(format)
            .arg("pipe:1")
            .stdin(Stdio::null())
            .output()
            .expect("SETUP: ffmpeg");
        assert!(output.status.success(), "SETUP: {output:?}");
        output.stdout
    }

    async fn hls_playlist(proxy: &Proxy, input: &str) -> Result<(String, String), Answer> {
        let mut last = None;
        for route in ["playlist.m3u8", "hls/playlist"] {
            let url = proxy.url(&format!("/proxy/transcode/{route}?d={}", enc(input)));
            let answer = get(&url).await.unwrap();
            if answer.status == 200 {
                return Ok((url, answer.text()));
            }
            if answer.status != 404 && answer.status != 405 {
                return Err(answer);
            }
            last = Some(answer);
        }
        Err(last.unwrap())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f7_hls_has_real_durations_and_continuous_mpeg_ts_segments() {
        if !installed("ffmpeg") || !installed("ffprobe") {
            return;
        }
        let video = clip(
            14,
            &[
                "-f",
                "mp4",
                "-movflags",
                "frag_keyframe+empty_moov+default_base_moof",
            ],
        );
        // A fragmented file has no duration in its header; use a normal one.
        let dir = tempfile::tempdir().unwrap();
        let (part, whole) = (dir.path().join("a.mp4"), dir.path().join("b.mp4"));
        std::fs::write(&part, video).unwrap();
        let remux = Command::new("ffmpeg")
            .args(["-v", "error", "-i"])
            .arg(&part)
            .args(["-c", "copy"])
            .arg(&whole)
            .stdin(Stdio::null())
            .status()
            .unwrap();
        assert!(remux.success(), "SETUP");
        let video = std::fs::read(whole).unwrap();
        let origin = Mock::start(move |_| ok(video.clone()));
        let proxy = Proxy::start(&[env("APP__TRANSCODE__PREFER_GPU", false)]).await;
        let (url, playlist) = match hls_playlist(&proxy, &origin.url("/in.mp4")).await {
            Ok(found) => found,
            Err(a) => panic!("playlist: {} {}", a.status, a.text()),
        };
        assert!(playlist.contains("#EXT-X-ENDLIST"), "{playlist}");
        let durations: Vec<f64> = playlist
            .lines()
            .filter_map(|l| l.strip_prefix("#EXTINF:"))
            .map(|l| l.split(',').next().unwrap().parse().unwrap())
            .collect();
        let total: f64 = durations.iter().sum();
        assert!((13.0..15.0).contains(&total), "total {total}\n{playlist}");
        let head = &durations[..durations.len().saturating_sub(1)];
        assert!(
            !head.is_empty() && head.iter().all(|d| (d - head[0]).abs() < 0.001),
            "not fixed-length: {durations:?}"
        );
        let mut joined = Vec::new();
        for link in playlist
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let link = reqwest::Url::parse(&url).unwrap().join(link).unwrap();
            let answer = get(link.as_str()).await.unwrap();
            assert_eq!(answer.status, 200, "{}", answer.text());
            assert!(
                answer.body.len() % 188 == 0 && answer.body.first() == Some(&0x47),
                "not MPEG-TS: {link}"
            );
            joined.extend(answer.body);
        }
        let file = dir.path().join("joined.ts");
        std::fs::write(&file, joined).unwrap();
        let probe = Command::new("ffprobe")
            .args(["-v", "error", "-select_streams", "v", "-show_entries"])
            .args(["packet=dts_time", "-of", "csv=p=0"])
            .arg(&file)
            .output()
            .unwrap();
        let times: Vec<f64> = String::from_utf8_lossy(&probe.stdout)
            .lines()
            .filter_map(|l| l.trim_end_matches(',').parse().ok())
            .collect();
        assert!(times.len() > 300, "{} video packets", times.len());
        let gaps: Vec<_> = times
            .windows(2)
            .filter(|w| !(0.0..0.2).contains(&(w[1] - w[0])))
            .collect();
        assert!(gaps.is_empty(), "timestamps jump: {gaps:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f7_hls_with_unknown_duration_is_422() {
        if !installed("ffmpeg") || !installed("ffprobe") {
            return;
        }
        // A transport stream sent without a length, as a live channel is.
        let video = clip(2, &["-f", "mpegts"]);
        let origin = Mock::start(move |_| {
            Reply::new(
                200,
                "video/mp2t",
                Body::Endless(video.clone(), vec![0x47; 188], Duration::from_millis(100)),
            )
        });
        let proxy = Proxy::start(&[env("APP__TRANSCODE__PREFER_GPU", false)]).await;
        let url = proxy.url(&format!(
            "/proxy/transcode/playlist.m3u8?d={}",
            enc(&origin.url("/live.ts"))
        ));
        let mut answer = once(client().get(&url)).await;
        if answer.as_ref().is_ok_and(|a| a.status == 404) {
            answer = once(client().get(url.replace("playlist.m3u8", "hls/playlist"))).await;
        }
        let answer = answer.expect("no answer within 20 s");
        assert_eq!(answer.status, 422, "{}", answer.text());
        assert!(
            answer.text().contains("/proxy/transcode"),
            "{}",
            answer.text()
        );
    }
}
