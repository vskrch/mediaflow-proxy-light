//! Black-box acceptance tests for phase 3 (CONTRACT.md): lane A (core), lane B
//! (HLS, playlist builder, EPG) and item E1 (Xtream).  Test names start with the
//! item id; `guard_*` tests pin down behaviour that must not change.
//!
//! The real binary is started for every test and talks to mock servers on
//! loopback only.  Public addresses used as destinations are always reached
//! through a mock HTTP proxy, so nothing leaves the machine.
//!
//! Run:  cargo test --test phase3_core_hls

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use mediaflow_proxy_light::auth::encryption::{EncryptionHandler, ProxyData};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Contains characters that need percent-encoding, so escaped leaks are caught.
const PASSWORD: &str = "s3cret+Pw/42&x";
/// A public address; only ever contacted through a mock proxy.
const PUBLIC: &str = "http://93.184.216.34";
const HLS: &str = "/proxy/hls/manifest.m3u8";
const STREAM: &str = "/proxy/stream";
const MIB: u64 = 1024 * 1024;

// ===========================================================================
// Mock upstream
// ===========================================================================

#[derive(Debug, Clone)]
struct Hit {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body_len: u64,
    body_sum: u64,
}

impl Hit {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    /// Path without query; also for the absolute form sent to proxies.
    fn path(&self) -> &str {
        let target = self.target.split('?').next().unwrap();
        match target.split_once("://") {
            Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]),
            None => target,
        }
    }
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Arc<Vec<u8>>,
    /// Wait before answering.
    delay: Duration,
    /// Leave out Content-Length and end the body by closing.
    no_length: bool,
    /// Keep repeating filler after `body` (up to a safety cap).
    endless: bool,
}

impl Reply {
    fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self::shared(status, content_type, Arc::new(body.into()))
    }
    fn shared(status: u16, content_type: &str, body: Arc<Vec<u8>>) -> Self {
        let headers = if content_type.is_empty() {
            Vec::new()
        } else {
            vec![("Content-Type".to_string(), content_type.to_string())]
        };
        Self {
            status,
            headers,
            body,
            delay: Duration::ZERO,
            no_length: false,
            endless: false,
        }
    }
    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
    fn delay(mut self, millis: u64) -> Self {
        self.delay = Duration::from_millis(millis);
        self
    }
    fn no_length(mut self) -> Self {
        self.no_length = true;
        self
    }
    fn endless(mut self) -> Self {
        self.endless = true;
        self
    }
}

fn ok(body: impl Into<Vec<u8>>) -> Reply {
    Reply::new(200, "application/octet-stream", body)
}

fn status(code: u16) -> Reply {
    Reply::new(code, "text/plain", format!("upstream says {code}"))
}

/// Body of every ordinary mock resource, so mix-ups are visible.
fn body_of(path: &str) -> String {
    format!("body of {path}")
}

struct Mock {
    addr: SocketAddr,
    hits: Arc<Mutex<Vec<Hit>>>,
    /// Body bytes written so far.
    sent: Arc<AtomicU64>,
    /// Highest number of requests waiting for an answer at the same time.
    peak: Arc<AtomicUsize>,
}

#[derive(Clone)]
struct Shared {
    hits: Arc<Mutex<Vec<Hit>>>,
    sent: Arc<AtomicU64>,
    waiting: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
}

impl Mock {
    fn start(handler: impl Fn(&Hit) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
        let addr = listener.local_addr().unwrap();
        let shared = Shared {
            hits: Default::default(),
            sent: Default::default(),
            waiting: Default::default(),
            peak: Default::default(),
        };
        let handler = Arc::new(handler);
        let state = shared.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (handler, state) = (Arc::clone(&handler), state.clone());
                std::thread::spawn(move || {
                    let _ = serve_connection(conn, &*handler, &state);
                });
            }
        });
        Self {
            addr,
            hits: shared.hits,
            sent: shared.sent,
            peak: shared.peak,
        }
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
    fn sent_mib(&self) -> u64 {
        self.sent.load(Ordering::SeqCst) / MIB
    }
}

/// Buffered reader over a connection, just enough for HTTP/1.1.
struct Conn {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl Conn {
    fn fill(&mut self) -> std::io::Result<bool> {
        let mut tmp = vec![0u8; 64 * 1024];
        let n = self.stream.read(&mut tmp)?;
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(n > 0)
    }
    /// Everything up to `end`, which is dropped; `None` at end of stream.
    fn until(&mut self, end: &[u8]) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(p) = find(&self.buf, end) {
                let head = self.buf[..p].to_vec();
                self.buf.drain(..p + end.len());
                return Ok(Some(head));
            }
            if !self.fill()? {
                return Ok(None);
            }
        }
    }
    fn body(&mut self, mut len: u64, hit: &mut Hit) -> std::io::Result<()> {
        while len > 0 {
            if self.buf.is_empty() && !self.fill()? {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            let n = len.min(self.buf.len() as u64);
            hit.body_sum += sum(&self.buf[..n as usize]);
            hit.body_len += n;
            self.buf.drain(..n as usize);
            len -= n;
        }
        Ok(())
    }
}

fn sum(bytes: &[u8]) -> u64 {
    bytes.iter().map(|&b| u64::from(b)).sum()
}

fn serve_connection(
    stream: TcpStream,
    handler: &(dyn Fn(&Hit) -> Reply + Send + Sync),
    shared: &Shared,
) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(90)))?;
    let mut conn = Conn {
        stream,
        buf: Vec::new(),
    };
    while let Some(head) = conn.until(b"\r\n\r\n")? {
        let head = String::from_utf8_lossy(&head).into_owned();
        let mut lines = head.split("\r\n");
        let mut request_line = lines.next().unwrap_or("").split(' ');
        let mut hit = Hit {
            method: request_line.next().unwrap_or("").to_string(),
            target: request_line.next().unwrap_or("").to_string(),
            headers: lines
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                .collect(),
            body_len: 0,
            body_sum: 0,
        };
        if let Some(len) = hit.header("content-length").and_then(|v| v.parse().ok()) {
            conn.body(len, &mut hit)?;
        } else if hit.header("transfer-encoding").is_some() {
            while let Some(size) = conn.until(b"\r\n")? {
                let size = u64::from_str_radix(String::from_utf8_lossy(&size).trim(), 16);
                let size = size.map_err(|_| std::io::ErrorKind::InvalidData)?;
                conn.body(size, &mut hit)?;
                conn.until(b"\r\n")?;
                if size == 0 {
                    break;
                }
            }
        }
        shared.hits.lock().unwrap().push(hit.clone());

        let waiting = shared.waiting.fetch_add(1, Ordering::SeqCst) + 1;
        shared.peak.fetch_max(waiting, Ordering::SeqCst);
        let reply = handler(&hit);
        std::thread::sleep(reply.delay);
        shared.waiting.fetch_sub(1, Ordering::SeqCst);

        let total = reply.body.len();
        let range = (reply.status == 200 && !reply.endless && !reply.no_length)
            .then(|| hit.header("range").and_then(|r| parse_range(r, total)))
            .flatten();
        let mut out = String::new();
        let (code, slice) = match range {
            Some((a, b)) => {
                out.push_str(&format!("Content-Range: bytes {a}-{b}/{total}\r\n"));
                (206, &reply.body[a..=b])
            }
            None => (reply.status, &reply.body[..]),
        };
        let mut close = reply.no_length || reply.endless;
        for (name, value) in &reply.headers {
            out.push_str(&format!("{name}: {value}\r\n"));
            // An announced length that `body` does not have.
            close |= name.eq_ignore_ascii_case("content-length");
        }
        if close {
            out.push_str("Connection: close\r\n");
        } else {
            out.push_str(&format!("Content-Length: {}\r\n", slice.len()));
        }
        let head = format!("HTTP/1.1 {code} Mock\r\n{out}\r\n");
        conn.stream.write_all(head.as_bytes())?;
        if hit.method != "HEAD" {
            for chunk in slice.chunks(64 * 1024) {
                conn.stream.write_all(chunk)?;
                shared.sent.fetch_add(chunk.len() as u64, Ordering::SeqCst);
            }
            if reply.endless {
                let filler = vec![b'a'; 64 * 1024];
                // Safety cap: a proxy that buffers it all must not eat the machine.
                for _ in 0..(200 * MIB / filler.len() as u64) {
                    conn.stream.write_all(&filler)?;
                    shared.sent.fetch_add(filler.len() as u64, Ordering::SeqCst);
                }
                while conn.fill()? {}
            }
        }
        if close {
            break;
        }
    }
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
        let mut child = self.child.lock().unwrap();
        let _ = child.kill();
        let _ = child.wait();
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
    fn spawn(password: Option<&str>, env: &[(&str, &str)]) -> Self {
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
            // Without it the server asks the internet for its address.
            .env("APP__FORWARD__PUBLIC_IP", "9.9.9.9")
            .env("APP__PROXY__CONNECT_TIMEOUT", "5")
            .stdin(Stdio::null())
            .stdout(log("stdout"))
            .stderr(log("stderr"));
        if let Some(password) = password {
            cmd.env("APP__AUTH__API_PASSWORD", password);
        }
        for (name, value) in env {
            cmd.env(name, value.replace("{port}", &port.to_string()));
        }
        Self {
            child: Mutex::new(cmd.spawn().expect("spawn proxy binary")),
            addr: SocketAddr::from(([127, 0, 0, 1], port)),
            dir,
        }
    }

    /// Start and wait until healthy; `Err` with the output if it does not come up.
    async fn try_start(password: Option<&str>, env: &[(&str, &str)]) -> Result<Self, String> {
        let mut output = String::new();
        for _ in 0..3 {
            let proxy = Self::spawn(password, env);
            let http = client();
            let deadline = Instant::now() + Duration::from_secs(20);
            while Instant::now() < deadline && proxy.is_alive() {
                let up = http.get(proxy.url("/health")).send().await;
                if up.is_ok_and(|r| r.status() == 200) && proxy.is_alive() {
                    return Ok(proxy);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            output = proxy.logs();
            // Only a port taken by someone else is worth another try.
            if !output.contains("in use") {
                break;
            }
        }
        let tail: String = output.trim().chars().take(400).collect();
        Err(format!("server did not start: {tail}"))
    }

    async fn start_with(password: &str, env: &[(&str, &str)]) -> Self {
        match Self::try_start(Some(password), env).await {
            Ok(proxy) => proxy,
            Err(e) => panic!("SETUP: {e}"),
        }
    }

    async fn start(password: &str) -> Self {
        Self::start_with(password, &[]).await
    }

    /// Start a server that is expected to refuse; returns its output.
    async fn expect_refusal(
        password: Option<&str>,
        env: &[(&str, &str)],
    ) -> Result<String, String> {
        let proxy = Self::spawn(password, env);
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            let exited = proxy.child.lock().unwrap().try_wait().unwrap();
            if let Some(status) = exited {
                return if status.success() {
                    Err("server exited with status 0".to_string())
                } else {
                    Ok(proxy.logs())
                };
            }
            if proxy.logs().contains("Starting MediaFlow") {
                return Err("server started".to_string());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        Err("server neither exited nor started within 10 s".to_string())
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
    /// `endpoint?name=value&…` with all values percent-encoded.
    fn link(&self, endpoint: &str, params: &[(&str, &str)]) -> String {
        let query: Vec<String> = params
            .iter()
            .map(|(k, v)| format!("{k}={}", enc(v)))
            .collect();
        self.url(&format!("{endpoint}?{}", query.join("&")))
    }
    fn is_alive(&self) -> bool {
        matches!(self.child.lock().unwrap().try_wait(), Ok(None))
    }
    /// Everything the process has printed so far, without colour codes.
    fn logs(&self) -> String {
        let mut text = String::new();
        for name in ["stdout", "stderr"] {
            let bytes = std::fs::read(self.dir.path().join(name)).unwrap_or_default();
            text.push_str(&String::from_utf8_lossy(&bytes));
        }
        let mut parts = text.split('\u{1b}');
        let mut out = parts.next().unwrap_or("").to_string();
        for part in parts {
            out.push_str(part.split_once('m').map_or("", |(_, rest)| rest));
        }
        out
    }
    /// Resident memory of the proxy process in MiB.
    fn rss_mib(&self) -> u64 {
        let pid = self.child.lock().unwrap().id().to_string();
        let out = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
            .expect("SETUP: run ps");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.trim().parse::<u64>().expect("SETUP: ps output") / 1024
    }
}

// ===========================================================================
// HTTP client
// ===========================================================================

/// One HTTP client per test (connections belong to the test's runtime).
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
                .no_gzip()
                .no_deflate()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(30))
                .connect_timeout(Duration::from_secs(2))
                // Well below the proxy's own keep-alive timeout.
                .pool_idle_timeout(Duration::from_secs(2))
                .build()
                .unwrap()
        })
        .clone()
}

struct Answer {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    fn short(&self) -> String {
        format!("{} {:.200}", self.status, self.text())
    }
}

/// Send a request and read the answer, repeating it only while no connection
/// can be made: loopback handshakes get lost on this machine now and then.
async fn once(request: reqwest::RequestBuilder) -> Result<Answer, String> {
    let mut tries = 0;
    let resp = loop {
        tries += 1;
        match request.try_clone().unwrap().send().await {
            Err(e) if e.is_connect() && tries < 8 => continue,
            result => break result.map_err(|e| format!("{e:?}"))?,
        }
    };
    Ok(Answer {
        status: resp.status().as_u16(),
        headers: resp.headers().clone(),
        body: resp
            .bytes()
            .await
            .map_err(|e| format!("body: {e:?}"))?
            .into(),
    })
}

/// Like `once`, but also repeats a 502 a few times: lost handshakes between
/// proxy and mock surface that way.  Those attempts never reach the mock, so
/// request counts stay exact.
async fn fetch(request: reqwest::RequestBuilder) -> Result<Answer, String> {
    for _ in 0..3 {
        let answer = once(request.try_clone().unwrap()).await?;
        if answer.status != 502 && find(&answer.body, b"Stream unavailable").is_none() {
            return Ok(answer);
        }
    }
    once(request).await
}

async fn get(url: &str) -> Result<Answer, String> {
    fetch(client().get(url)).await
}

/// GET that must give 200 with exactly this body.
async fn expect_body(url: &str, body: &str) -> Result<Answer, String> {
    let answer = get(url).await?;
    if answer.status != 200 || answer.body != body.as_bytes() {
        return Err(format!("expected 200 {body:?}, got {}", answer.short()));
    }
    Ok(answer)
}

/// Poll until `done` or the time is up; returns whether it happened.
async fn wait_until(seconds: f64, done: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs_f64(seconds);
    loop {
        if done() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn sleep_ms(millis: u64) {
    tokio::time::sleep(Duration::from_millis(millis)).await;
}

fn enc(s: &str) -> String {
    urlencoding::encode(s).into_owned()
}

#[derive(Default)]
struct Failures(Vec<String>);

impl Failures {
    fn check(&mut self, good: bool, message: impl FnOnce() -> String) {
        if !good {
            self.0.push(message());
        }
    }
    /// Record an error under `label`; gives the value otherwise.
    fn take<T>(&mut self, label: &str, result: Result<T, String>) -> Option<T> {
        result
            .map_err(|e| self.0.push(format!("{label}: {e}")))
            .ok()
    }
    #[track_caller]
    fn finish(self) {
        let n = self.0.len();
        assert!(n == 0, "{n} case(s) failed:\n  - {}", self.0.join("\n  - "));
    }
}

// ===========================================================================
// Links
// ===========================================================================

/// POST to a link generator and return the parsed JSON.
async fn post_json(url: &str, body: &Value) -> Result<Value, String> {
    let answer = fetch(client().post(url).json(body)).await?;
    if answer.status != 200 {
        return Err(format!("POST {url}: {}", answer.short()));
    }
    serde_json::from_slice(&answer.body).map_err(|e| format!("{e}: {}", answer.short()))
}

/// Request body for `/generate_url`, extended by the fields of `extra`.
fn link_request(proxy: &Proxy, password: &str, endpoint: &str, dest: &str, extra: Value) -> Value {
    let mut body = json!({
        "mediaflow_proxy_url": proxy.url(""),
        "endpoint": endpoint,
        "destination_url": dest,
    });
    if !password.is_empty() {
        body["api_password"] = json!(password);
    }
    for (key, value) in extra.as_object().unwrap() {
        body[key] = value.clone();
    }
    body
}

async fn generate(
    proxy: &Proxy,
    password: &str,
    endpoint: &str,
    dest: &str,
    extra: Value,
) -> String {
    let body = link_request(proxy, password, endpoint, dest, extra);
    let answer = post_json(&proxy.url("/generate_url"), &body).await;
    answer.expect("SETUP: /generate_url")["url"]
        .as_str()
        .expect("SETUP: no `url` in the answer")
        .to_string()
}

fn open_token(url: &str) -> Option<ProxyData> {
    let token = url.split_once("/_token_")?.1.split(['/', '?']).next()?;
    EncryptionHandler::new(PASSWORD.as_bytes())
        .unwrap()
        .decrypt(token, Some("127.0.0.1"))
        .ok()
}

fn query_param(url: &str, name: &str) -> Option<String> {
    url.split_once('?')?
        .1
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| urlencoding::decode(v).unwrap().into_owned())
}

/// Where a link leads: destination of a proxy link, the link itself otherwise.
fn dest_of(link: &str) -> String {
    open_token(link)
        .map(|data| data.destination)
        .or_else(|| query_param(link, "d"))
        .unwrap_or_else(|| link.to_string())
}

fn resolve(base: &str, uri: &str) -> String {
    url::Url::parse(base)
        .unwrap()
        .join(uri)
        .unwrap()
        .to_string()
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
    secrets
        .iter()
        .find(|secret| views.iter().any(|v| v.contains(*secret)))
        .map(|secret| format!("{secret:?} is readable in {text:.260}"))
}

/// One leaking log line per secret, watched for a second because log lines may
/// trail the response.
async fn log_leaks(proxy: &Proxy, secrets: &[&str], failures: &mut Failures) {
    sleep_ms(1000).await;
    let logs = proxy.logs();
    failures.check(logs.contains("Starting MediaFlow"), || {
        "SETUP: no log output captured".to_string()
    });
    for secret in secrets {
        let mut lines = logs.lines().filter_map(|l| find_leak(l, &[secret]));
        if let Some(first) = lines.next() {
            failures
                .0
                .push(format!("{first} (and {} more lines)", lines.count()));
        }
    }
}

// ===========================================================================
// Playlists
// ===========================================================================

/// The value of a `URI="…"` attribute.
fn uri_attr(line: &str) -> Option<&str> {
    let (_, rest) = line.split_once("URI=\"")?;
    rest.split('"').next()
}

/// Every URL in a playlist: `URI="…"` attributes and plain lines.
fn playlist_links(playlist: &str) -> Vec<String> {
    playlist
        .lines()
        .map(str::trim)
        .filter_map(|line| match line.strip_prefix('#') {
            Some(tag) => uri_attr(tag),
            None => (!line.is_empty()).then_some(line),
        })
        .map(str::to_string)
        .collect()
}

/// Media lines (no tags) of a playlist.
fn plain_lines(playlist: &str) -> Vec<String> {
    playlist
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

#[derive(Default)]
struct Walk {
    /// Every playlist returned.
    playlists: Vec<Answer>,
    /// Destination and answer of everything else that came through the proxy.
    media: Vec<(String, Answer)>,
    /// Links that do not go through the proxy.
    direct: Vec<String>,
}

impl Walk {
    /// Playlists that list segments.
    fn media_playlists(&self) -> Vec<String> {
        self.playlists
            .iter()
            .map(Answer::text)
            .filter(|t| t.contains("#EXTINF"))
            .collect()
    }
    fn bodies(&self) -> Vec<String> {
        let mut all: Vec<String> = self.media.iter().map(|(_, a)| a.text()).collect();
        all.sort();
        all
    }
}

/// Fetch `start` and everything reachable from it through the proxy, like a
/// player would.  Links that do not work are added to `failures`.
async fn walk(proxy: &Proxy, start: &str, failures: &mut Failures) -> Walk {
    let mut walk = Walk::default();
    let mut queue = VecDeque::from([start.to_string()]);
    let mut seen = HashSet::new();
    while let Some(url) = queue.pop_front() {
        if !seen.insert(url.clone()) {
            continue;
        }
        if !url.starts_with(&proxy.url("/")) {
            walk.direct.push(url);
            continue;
        }
        let dest = dest_of(&url);
        let Some(answer) = failures.take(&dest, get(&url).await) else {
            continue;
        };
        if let (300..=399, Some(location)) = (answer.status, answer.header("location")) {
            queue.push_back(resolve(&url, location));
        } else if answer.status != 200 {
            failures.0.push(format!("{dest}: {}", answer.short()));
        } else if answer.body.starts_with(b"#EXTM3U") {
            queue.extend(playlist_links(&answer.text()));
            walk.playlists.push(answer);
        } else {
            walk.media.push((dest, answer));
        }
    }
    walk
}

/// `s0.ts`, `s1.ts`, … of four seconds each.
fn vod(count: usize) -> String {
    let mut out = String::from("#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:4\n");
    for i in 0..count {
        out.push_str(&format!("#EXTINF:4.0,\ns{i}.ts\n"));
    }
    out + "#EXT-X-ENDLIST\n"
}

/// Load a playlist and return its media links; panics if that does not work,
/// because everything after it would be meaningless.
async fn load(url: &str) -> Vec<String> {
    let answer = get(url).await.expect("SETUP: load playlist");
    assert_eq!(
        answer.status,
        200,
        "SETUP: load playlist: {}",
        answer.short()
    );
    plain_lines(&answer.text())
}

// ===========================================================================
// A1 — /proxy/forward and non-public destinations
// ===========================================================================

const FORWARD: &str = "/proxy/forward";

/// Server whose whole outbound traffic goes through `gateway`, a mock HTTP proxy.
async fn behind(gateway: &Mock, env: &[(&str, &str)]) -> Proxy {
    let url = gateway.url("");
    let mut all = vec![
        ("APP__PROXY__ALL_PROXY", "true"),
        ("APP__PROXY__PROXY_URL", url.as_str()),
    ];
    all.extend_from_slice(env);
    Proxy::start_with("", &all).await
}

/// Names from /etc/hosts that stand for a non-public address.
fn private_host_names() -> Vec<String> {
    let text = std::fs::read_to_string("/etc/hosts").unwrap_or_default();
    let mut names = Vec::new();
    for line in text.lines() {
        let mut fields = line.split('#').next().unwrap().split_whitespace();
        let private = match fields.next().and_then(|a| a.parse::<IpAddr>().ok()) {
            Some(IpAddr::V4(a)) => {
                a.is_loopback() || a.is_private() || a.is_broadcast() || a.is_link_local()
            }
            Some(IpAddr::V6(a)) => a.is_loopback() || a.is_multicast(),
            None => false,
        };
        if private {
            names.extend(fields.map(str::to_string));
        }
    }
    names
}

#[tokio::test(flavor = "multi_thread")]
async fn a1_forward_blocks_private_targets() {
    let gateway = Mock::start(|_| ok("reached"));
    let proxy = behind(&gateway, &[]).await;
    let mut failures = Failures::default();
    let mut hosts: Vec<String> = [
        // loopback, also in unusual spellings
        "127.0.0.1",
        "127.8.9.10",
        "127.1",
        "2130706433",
        "0x7f.0.0.1",
        "0177.0.0.1",
        "127.0.0.1.",
        // private, CGNAT, link-local
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "100.64.0.1",
        "100.127.255.254",
        "169.254.169.254",
        // unspecified, multicast, reserved
        "0.0.0.0",
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
        // IPv6: unspecified, loopback, ULA, link-local, multicast
        "[::]",
        "[::1]",
        "[fc00::1]",
        "[fd12:3456::1]",
        "[fe80::1]",
        "[febf::1]",
        "[ff02::1]",
        // IPv4 in IPv6: mapped, compatible, NAT64, 6to4
        "[::ffff:127.0.0.1]",
        "[::ffff:10.0.0.1]",
        "[::ffff:100.64.0.1]",
        "[::127.0.0.1]",
        "[::192.168.1.1]",
        "[64:ff9b::127.0.0.1]",
        "[64:ff9b::a9fe:a9fe]",
        "[2002:7f00:1::]",
        "[2002:c0a8:101::1]",
        // names
        "localhost",
        "LOCALHOST",
        "localhost.",
        "foo.localhost",
        "foo.localhost.",
        "a.b.localhost",
    ]
    .map(str::to_string)
    .into();
    hosts.extend(private_host_names());

    for host in &hosts {
        let link = proxy.link(FORWARD, &[("d", &format!("http://{host}:8080/x"))]);
        if let Some(answer) = failures.take(host, once(client().get(link)).await) {
            failures.check(answer.status == 403, || {
                format!("{host}: expected 403, got {}", answer.short())
            });
        }
    }
    let reached: Vec<String> = gateway.hits().into_iter().map(|h| h.target).collect();
    failures.check(reached.is_empty(), || format!("contacted: {reached:?}"));

    // Neighbours of the blocked ranges are public.
    for host in [
        "93.184.216.34",
        "100.63.255.255",
        "100.128.0.1",
        "172.15.0.1",
        "172.32.0.1",
        "169.253.0.1",
        "11.0.0.1",
        "223.255.255.254",
        "[2606:4700::1111]",
        "[::ffff:93.184.216.34]",
    ] {
        let link = proxy.link(FORWARD, &[("d", &format!("http://{host}/x"))]);
        failures.take(
            &format!("public {host}"),
            expect_body(&link, "reached").await,
        );
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn a1_forward_checks_every_redirect_hop() {
    let secret = Mock::start(|_| ok("internal secret"));
    let port = secret.addr.port();
    let gateway = Mock::start(move |hit| {
        let to = |code: u16, location: &str| status(code).header("Location", location);
        match hit.path() {
            "/direct" => to(302, &format!("http://127.0.0.1:{port}/secret")),
            "/name" => to(301, &format!("http://localhost.:{port}/secret")),
            "/keep-method" => to(307, &format!("http://[::ffff:127.0.0.1]:{port}/secret")),
            "/metadata" => to(303, "http://169.254.169.254/secret"),
            "/two-hops" => to(302, "http://93.184.216.35/direct"),
            "/relative" => to(302, "final"),
            "/final" => ok("public content"),
            _ => ok("internal secret"),
        }
    });
    let proxy = behind(&gateway, &[]).await;
    let mut failures = Failures::default();
    for path in ["/direct", "/name", "/keep-method", "/metadata", "/two-hops"] {
        let link = proxy.link(FORWARD, &[("d", &format!("{PUBLIC}{path}"))]);
        for request in [client().get(&link), client().post(&link).body("x=1")] {
            if let Some(answer) = failures.take(path, once(request).await) {
                failures.check(answer.status == 403, || {
                    format!("{path}: expected 403, got {}", answer.short())
                });
            }
        }
    }
    let reached = gateway.count("/secret") + secret.hits().len();
    failures.check(reached == 0, || {
        format!("{reached} requests to private hosts")
    });
    let link = proxy.link(FORWARD, &[("d", &format!("{PUBLIC}/relative"))]);
    failures.take(
        "public redirect",
        expect_body(&link, "public content").await,
    );
    failures.finish();
}

/// The operator's list is how a private host becomes reachable; everything
/// else stays refused, also as the target of a redirect from a listed host.
#[tokio::test(flavor = "multi_thread")]
async fn a1_listed_hosts_are_reachable_but_do_not_open_others() {
    let internal = Mock::start(|_| ok("internal secret"));
    let port = internal.addr.port();
    let listed = Mock::start(move |hit| match hit.path() {
        "/away" => status(302).header("Location", &format!("http://localhost:{port}/secret")),
        _ => ok(format!("{} {}", hit.method, hit.body_len)),
    });
    let env = [("APP__FORWARD__ALLOWED_HOSTS", r#"["127.0.0.1"]"#)];
    let mut failures = Failures::default();
    let Some(proxy) = failures.take("start", Proxy::try_start(Some(""), &env).await) else {
        return failures.finish();
    };
    let link = |url: &str| proxy.link(FORWARD, &[("d", url)]);
    let posted = fetch(client().post(link(&listed.url("/api"))).body("12345")).await;
    if let Some(answer) = failures.take("listed host", posted) {
        failures.check(answer.status == 200 && answer.body == b"POST 5", || {
            format!("listed host: {}", answer.short())
        });
    }
    for url in [
        listed.url("/away"),
        internal.url("/").replace("127.0.0.1", "localhost"),
    ] {
        if let Some(answer) = failures.take(&url, once(client().get(link(&url))).await) {
            failures.check(answer.status == 403, || {
                format!("{url}: expected 403, got {}", answer.short())
            });
        }
    }
    let reached = internal.hits().len();
    failures.check(reached == 0, || {
        format!("{reached} requests to an unlisted host")
    });
    failures.finish();
}

// ===========================================================================
// A2 — no well-known password
// ===========================================================================

async fn ip_status(proxy: &Proxy, password: &str) -> u16 {
    let link = proxy.link("/proxy/ip", &[("api_password", password)]);
    once(client().get(link))
        .await
        .expect("GET /proxy/ip")
        .status
}

/// The generated password as an operator finds it in the log: the one word
/// that opens the server.
async fn password_in_log(proxy: &Proxy) -> Option<String> {
    let logs = proxy.logs();
    let mut tried = HashSet::new();
    for word in logs.split(|c: char| c.is_whitespace() || "\"'`()<>=,".contains(c)) {
        let word = word.trim_end_matches(['.', ';', ':']);
        if word.len() >= 8 && tried.insert(word) && ip_status(proxy, word).await == 200 {
            return Some(word.to_string());
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread")]
async fn a2_random_password_replaces_missing_and_well_known_ones() {
    let config = tempfile::NamedTempFile::with_suffix(".toml").unwrap();
    std::fs::write(&config, "[auth]\napi_password = \"your-password\"\n").unwrap();
    let config = config.path().to_str().unwrap();
    let cases: [StartupCase; 3] = [
        ("not configured", None, &[]),
        ("changeme", Some("changeme"), &[]),
        ("your-password from TOML", None, &[("CONFIG_PATH", config)]),
    ];
    let mut failures = Failures::default();
    let mut generated = Vec::new();
    for (name, password, env) in cases {
        let Some(proxy) = failures.take(name, Proxy::try_start(password, env).await) else {
            continue;
        };
        for known in ["changeme", "your-password", ""] {
            let status = ip_status(&proxy, known).await;
            failures.check(status == 401, || {
                format!("{name}: password {known:?} gives {status}, expected 401")
            });
        }
        let Some(found) = password_in_log(&proxy).await else {
            failures
                .0
                .push(format!("{name}: no working password in the log"));
            continue;
        };
        let logs = proxy.logs();
        let count = logs.matches(&found).count();
        failures.check(count == 1, || format!("{name}: printed {count} times"));
        let before = &logs[..logs.find(&found).unwrap()];
        let level = |l: &str| before.rfind(l);
        failures.check(
            level("WARN") > level("INFO").max(level("ERROR")).max(level("DEBUG")),
            || format!("{name}: password is not printed at WARN"),
        );
        let hint = ["APP__AUTH__API_PASSWORD", "auth.api_password"];
        failures.check(hint.iter().any(|h| logs.contains(h)), || {
            format!("{name}: log does not say how to set a permanent password")
        });
        generated.push(found);
    }
    let distinct: HashSet<&String> = generated.iter().collect();
    failures.check(distinct.len() == generated.len(), || {
        "two starts generated the same password".to_string()
    });
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn guard_a2_empty_password_means_no_auth_and_own_password_is_kept() {
    let open = Proxy::start("").await;
    let answer = get(&open.url("/proxy/ip")).await.unwrap();
    assert_eq!(answer.status, 200, "{}", answer.short());
    let logs = open.logs();
    assert!(
        logs.lines()
            .any(|l| l.contains("WARN") && l.contains("APP__AUTH__API_PASSWORD")),
        "no warning about running without a password:\n{logs}"
    );
    let own = Proxy::start(PASSWORD).await;
    assert_eq!(ip_status(&own, PASSWORD).await, 200);
    assert_eq!(ip_status(&own, "changeme").await, 401);
    assert_eq!(get(&own.url("/proxy/ip")).await.unwrap().status, 401);
    assert!(
        !own.logs().contains(PASSWORD),
        "configured password is logged"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn guard_a2_warp_mode_refuses_missing_and_well_known_passwords() {
    // Never does anything useful, but passes for an installed binary.
    let warp = [
        ("APP__WARP__ENABLED", "true"),
        ("APP__WARP__BINARY", "/bin/sleep"),
    ];
    let mut failures = Failures::default();
    for password in [None, Some("changeme"), Some("your-password"), Some("")] {
        let label = format!("password {password:?}");
        let refused = Proxy::expect_refusal(password, &warp).await;
        if let Some(output) = failures.take(&label, refused) {
            failures.check(output.contains("APP__AUTH__API_PASSWORD"), || {
                format!("{label}: reason not given: {output:.300}")
            });
        }
    }
    failures.finish();
}

// ===========================================================================
// A3 / A4 — outbound proxy and routes
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn a3_proxy_url_is_only_a_default_for_routes_unless_all_proxy() {
    let origin = Mock::start(|_| ok("direct"));
    let default = Mock::start(|_| ok("default proxy"));
    let own = Mock::start(|_| ok("own proxy"));
    let default_url = default.url("");
    let own_url = own.url("");
    let with_default = r#"{"all://127.0.0.1": {"proxy": true}}"#;
    let with_own = format!(r#"{{"all://127.0.0.1": {{"proxy": true, "proxy_url": "{own_url}"}}}}"#);
    let other = r#"{"all://other.example.test": {"proxy": true}}"#;
    let off = r#"{"all://127.0.0.1": {"proxy": false}}"#;
    let mut failures = Failures::default();
    for (name, all_proxy, routes, expected) in [
        ("no route", "false", "{}", "direct"),
        ("route for another host", "false", other, "direct"),
        ("route without URL", "false", with_default, "default proxy"),
        ("route with URL", "false", with_own.as_str(), "own proxy"),
        ("all_proxy", "true", "{}", "default proxy"),
        ("all_proxy, route says no", "true", off, "direct"),
    ] {
        let env = [
            ("APP__PROXY__PROXY_URL", default_url.as_str()),
            ("APP__PROXY__ALL_PROXY", all_proxy),
            ("APP__PROXY__TRANSPORT_ROUTES", routes),
        ];
        let Some(proxy) = failures.take(name, Proxy::try_start(Some(""), &env).await) else {
            continue;
        };
        for endpoint in [STREAM, "/proxy/epg"] {
            let link = proxy.link(endpoint, &[("d", &origin.url("/x"))]);
            let label = format!("{name}, {endpoint}");
            failures.take(&label, expect_body(&link, expected).await);
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn a3_route_without_any_proxy_url_is_a_startup_error() {
    let routes = r#"{"all://no-url.example.test": {"proxy": true}}"#;
    let mut failures = Failures::default();
    for (name, env) in [
        (
            "no proxy_url",
            vec![("APP__PROXY__TRANSPORT_ROUTES", routes)],
        ),
        (
            "empty proxy_url",
            vec![
                ("APP__PROXY__TRANSPORT_ROUTES", routes),
                ("APP__PROXY__PROXY_URL", ""),
            ],
        ),
    ] {
        if let Some(output) = failures.take(name, Proxy::expect_refusal(Some(""), &env).await) {
            failures.check(output.contains("no-url.example.test"), || {
                format!("{name}: route is not named: {output:.300}")
            });
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn a4_most_specific_route_wins() {
    // One mock proxy per route; the answer tells which one was used.
    let patterns = [
        "all://*",
        "all://*.example.test",
        "https://*.example.test",
        "all://*.deep.example.test",
        "all://exact.example.test",
        "https://exact.example.test",
        "all://plain.example.test",
        // Several pairs, so that a random order cannot pass by luck.
        "all://*.one.test",
        "all://*.sub.one.test",
        "all://*.two.test",
        "all://*.sub.two.test",
        "all://*.three.test",
        "all://*.sub.three.test",
        "all://*.four.test",
        "all://*.sub.four.test",
    ];
    let mocks = patterns.map(|pattern| {
        Mock::start(move |hit| match hit.method.as_str() {
            "CONNECT" => status(502),
            _ => ok(pattern),
        })
    });
    let routes: serde_json::Map<String, Value> = patterns
        .iter()
        .zip(&mocks)
        .map(|(p, m)| {
            (
                p.to_string(),
                json!({"proxy": true, "proxy_url": m.url("")}),
            )
        })
        .collect();
    let routes = Value::Object(routes).to_string();
    let proxy = Proxy::start_with("", &[("APP__PROXY__TRANSPORT_ROUTES", &routes)]).await;

    let mut failures = Failures::default();
    for (url, expected) in [
        ("http://other.test/x", "all://*"),
        ("http://a.example.test/x", "all://*.example.test"),
        ("http://a.deep.example.test/x", "all://*.deep.example.test"),
        ("http://exact.example.test/x", "all://exact.example.test"),
        (
            "http://exact.example.test:8081/x",
            "all://exact.example.test",
        ),
        // Only looks like the exact host.
        ("http://exact.example.test.evil.test/x", "all://*"),
        ("http://a.sub.one.test/x", "all://*.sub.one.test"),
        ("http://a.sub.two.test/x", "all://*.sub.two.test"),
        ("http://a.sub.three.test/x", "all://*.sub.three.test"),
        ("http://a.sub.four.test/x", "all://*.sub.four.test"),
        ("https://other.test/x", "all://*"),
        ("https://a.example.test/x", "https://*.example.test"),
        // The host counts more than the scheme.
        ("https://a.deep.example.test/x", "all://*.deep.example.test"),
        ("https://plain.example.test/x", "all://plain.example.test"),
        ("https://exact.example.test/x", "https://exact.example.test"),
    ] {
        let before: Vec<usize> = mocks.iter().map(|m| m.hits().len()).collect();
        let link = proxy.link(STREAM, &[("d", url)]);
        failures.take(url, once(client().get(link)).await);
        let used: Vec<&str> = (0..patterns.len())
            .filter(|&i| mocks[i].hits().len() > before[i])
            .map(|i| patterns[i])
            .collect();
        failures.check(used == [expected], || {
            format!("{url}: expected route {expected}, used {used:?}")
        });
    }
    failures.finish();
}

// ===========================================================================
// A5 — request bodies of /proxy/forward
// ===========================================================================

const BODY_LIMIT: usize = 50 * 1024 * 1024;

/// Upload by hand and return the status, even if the server answers early.
fn upload_status(proxy: &Proxy, target: &str, size: usize, chunked: bool) -> Result<u16, String> {
    let mut last = String::new();
    for _ in 0..4 {
        let attempt = || -> std::io::Result<u16> {
            let mut conn = TcpStream::connect_timeout(&proxy.addr, Duration::from_secs(5))?;
            conn.set_read_timeout(Some(Duration::from_secs(30)))?;
            conn.set_write_timeout(Some(Duration::from_secs(30)))?;
            let framing = if chunked {
                "Transfer-Encoding: chunked".to_string()
            } else {
                format!("Content-Length: {size}")
            };
            let head = format!(
                "POST {target} HTTP/1.1\r\nHost: {}\r\n{framing}\r\n\r\n",
                proxy.addr
            );
            conn.write_all(head.as_bytes())?;
            let mut writer = conn.try_clone()?;
            std::thread::spawn(move || {
                let block = vec![b'x'; MIB as usize];
                let mut left = size;
                while left > 0 {
                    let part = &block[..left.min(block.len())];
                    if chunked {
                        write!(writer, "{:x}\r\n", part.len())?;
                    }
                    writer.write_all(part)?;
                    if chunked {
                        writer.write_all(b"\r\n")?;
                    }
                    left -= part.len();
                }
                if chunked {
                    writer.write_all(b"0\r\n\r\n")?;
                }
                std::io::Result::Ok(())
            });
            let mut answer = Vec::new();
            while answer.len() < 12 {
                let mut tmp = [0u8; 512];
                let n = conn.read(&mut tmp)?;
                if n == 0 {
                    return Err(std::io::ErrorKind::UnexpectedEof.into());
                }
                answer.extend_from_slice(&tmp[..n]);
            }
            let code = String::from_utf8_lossy(&answer[9..12]).into_owned();
            code.parse()
                .map_err(|_| std::io::ErrorKind::InvalidData.into())
        };
        match attempt() {
            Ok(status) => return Ok(status),
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

#[tokio::test(flavor = "multi_thread")]
async fn a5_forward_accepts_50_mb_and_answers_413_above() {
    let gateway = Mock::start(|hit| ok(format!("{} {}", hit.body_len, hit.body_sum)));
    let proxy = Arc::new(behind(&gateway, &[]).await);
    let target = format!("{FORWARD}?d={}", enc(&format!("{PUBLIC}/upload")));
    let mut failures = Failures::default();
    for size in [0, 1000, 300_000, 3_000_000, BODY_LIMIT] {
        let body: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let expected = format!("{size} {}", sum(&body));
        let answer = fetch(client().post(proxy.url(&target)).body(body)).await;
        if let Some(answer) = failures.take(&format!("{size} bytes"), answer) {
            failures.check(answer.status == 200 && answer.text() == expected, || {
                format!(
                    "{size} bytes: expected 200 {expected:?}, got {}",
                    answer.short()
                )
            });
        }
    }
    let before = gateway.hits().len();
    for (size, chunked) in [(BODY_LIMIT + 1, false), (BODY_LIMIT + 1, true)] {
        let (proxy, target) = (Arc::clone(&proxy), target.clone());
        let status =
            tokio::task::spawn_blocking(move || upload_status(&proxy, &target, size, chunked))
                .await
                .unwrap();
        let label = format!("{size} bytes, chunked: {chunked}");
        if let Some(status) = failures.take(&label, status) {
            failures.check(status == 413, || {
                format!("{label}: expected 413, got {status}")
            });
        }
    }
    failures.check(gateway.hits().len() == before, || {
        "an oversized body was forwarded".to_string()
    });
    failures.finish();
}

// ===========================================================================
// A6 — environment values
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn a6_string_options_are_kept_verbatim() {
    let origin = Mock::start(|_| ok(vod(1)));
    let mut failures = Failures::default();
    for (password, mangled) in [
        ("00123", "123"),
        ("true", "1"),
        ("TRUE", "true"),
        ("1.50", "1.5"),
    ] {
        // Used as path prefix and as address, neither of which is a number.
        let env = [
            ("APP__SERVER__PATH", "007"),
            ("APP__FORWARD__PUBLIC_IP", "1.10"),
        ];
        let Some(proxy) = failures.take(password, Proxy::try_start(Some(password), &env).await)
        else {
            continue;
        };
        for (attempt, expected) in [(password, 200), (mangled, 401)] {
            let status = ip_status(&proxy, attempt).await;
            failures.check(status == expected, || {
                format!("api_password={password}: {attempt:?} gives {status}")
            });
        }
        // An encrypted link needs no knowledge of what the server made of it.
        let link = generate(&proxy, password, HLS, &origin.url("/l.m3u8"), json!({})).await;
        if let Some(answer) = failures.take(password, get(&link).await) {
            let expected = proxy.url("/007/");
            failures.check(answer.text().contains(&expected), || {
                format!(
                    "api_password={password}, server.path=007: {}",
                    answer.short()
                )
            });
        }
        let link = proxy.link("/proxy/ip", &[("api_password", password)]);
        if let Some(answer) = failures.take("/proxy/ip", get(&link).await) {
            failures.check(answer.text().contains(r#""1.10""#), || {
                format!("forward.public_ip=1.10: {}", answer.short())
            });
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn a6_allowed_hosts_as_comma_list_or_json() {
    let gateway = Mock::start(|_| ok("reached"));
    let gateway_url = gateway.url("");
    let mut failures = Failures::default();
    for list in [
        "93.184.216.34",
        "93.184.216.34,93.184.216.35",
        "93.184.216.35, 93.184.216.34",
        r#"["93.184.216.34"]"#,
        r#"["93.184.216.35", "93.184.216.34"]"#,
    ] {
        let env = [
            ("APP__PROXY__ALL_PROXY", "true"),
            ("APP__PROXY__PROXY_URL", gateway_url.as_str()),
            ("APP__FORWARD__ALLOWED_HOSTS", list),
        ];
        let Some(proxy) = failures.take(list, Proxy::try_start(Some(""), &env).await) else {
            continue;
        };
        let link = proxy.link(FORWARD, &[("d", &format!("{PUBLIC}/x"))]);
        failures.take(list, expect_body(&link, "reached").await);
        let link = proxy.link(FORWARD, &[("d", "http://93.184.216.36/x")]);
        if let Some(answer) = failures.take(list, get(&link).await) {
            failures.check(answer.status == 403, || {
                format!("{list}: unlisted host gives {}", answer.short())
            });
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn a6_server_port_may_refer_to_port() {
    let mut failures = Failures::default();
    for value in ["$PORT", "${PORT}"] {
        let env = [("APP__SERVER__PORT", value), ("PORT", "{port}")];
        failures.take(value, Proxy::try_start(Some(""), &env).await);
        let unset = [("APP__SERVER__PORT", value)];
        let invalid = [("APP__SERVER__PORT", value), ("PORT", "eighty")];
        let empty = [("APP__SERVER__PORT", value), ("PORT", "")];
        for (state, env) in [
            ("unset", &unset[..]),
            ("invalid", &invalid),
            ("empty", &empty),
        ] {
            let label = format!("{value}, PORT {state}");
            if let Some(output) = failures.take(&label, Proxy::expect_refusal(Some(""), env).await)
            {
                failures.check(output.contains("PORT"), || {
                    format!("{label}: unclear error: {output:.300}")
                });
            }
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn a6_empty_rust_log_counts_as_unset() {
    let proxy = Proxy::start_with("", &[("RUST_LOG", "")]).await;
    get(&proxy.url("/health")).await.unwrap();
    sleep_ms(300).await;
    let logs = proxy.logs();
    assert!(
        logs.contains("Starting MediaFlow"),
        "no info messages with RUST_LOG=\"\":\n{logs}"
    );
}

// ===========================================================================
// A7 — /proxy/stream
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn a7_stream_maps_upstream_statuses() {
    let origin = Mock::start(|hit| {
        let code: u16 = hit.path().trim_start_matches('/').parse().unwrap();
        match code {
            416 => status(416).header("Content-Range", "bytes */1234"),
            429 => status(429).header("Retry-After", "17"),
            _ => status(code),
        }
    });
    let proxy = Proxy::start("").await;
    let mut failures = Failures::default();
    for (upstream, expected) in [
        (400, 400),
        (403, 403),
        (404, 404),
        (410, 410),
        (416, 416),
        (429, 429),
        (451, 451),
        (401, 502),
        (407, 502),
        (500, 502),
        (503, 502),
    ] {
        let link = proxy.link(STREAM, &[("d", &origin.url(&format!("/{upstream}")))]);
        for request in [client().get(&link), client().head(&link)] {
            let answer = if expected == 502 {
                once(request).await
            } else {
                fetch(request).await
            };
            let Some(answer) = failures.take(&link, answer) else {
                continue;
            };
            failures.check(answer.status == expected, || {
                format!(
                    "upstream {upstream}: expected {expected}, got {}",
                    answer.short()
                )
            });
            let extra = match upstream {
                416 => Some(("content-range", "bytes */1234")),
                429 => Some(("retry-after", "17")),
                _ => None,
            };
            if let Some((name, value)) = extra {
                failures.check(answer.header(name) == Some(value), || {
                    format!("upstream {upstream}: {name} is {:?}", answer.header(name))
                });
            }
        }
    }
    let nobody = format!("http://127.0.0.1:{}/x", free_port());
    let answer = once(client().get(proxy.link(STREAM, &[("d", &nobody)])))
        .await
        .unwrap();
    failures.check(answer.status == 502, || {
        format!("unreachable: {}", answer.short())
    });
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn a7_stream_keeps_all_cookies_and_head_length() {
    const HUGE: &str = "5368709120";
    let origin = Mock::start(|hit| match hit.path() {
        "/huge" => Reply::new(200, "video/mp4", "").header("Content-Length", HUGE),
        _ => ok("0123456789")
            .header("Set-Cookie", "a=1; Path=/")
            .header("Set-Cookie", "b=2; HttpOnly"),
    });
    let proxy = Proxy::start("").await;
    let mut failures = Failures::default();
    let link = proxy.link(STREAM, &[("d", &origin.url("/cookies"))]);
    let answer = expect_body(&link, "0123456789").await.unwrap();
    let cookies: Vec<&[u8]> = answer
        .headers
        .get_all("set-cookie")
        .iter()
        .map(|v| v.as_bytes())
        .collect();
    failures.check(cookies == [&b"a=1; Path=/"[..], b"b=2; HttpOnly"], || {
        format!("{} Set-Cookie headers instead of 2", cookies.len())
    });
    for (path, length) in [("/cookies", "10"), ("/huge", HUGE)] {
        let link = proxy.link(STREAM, &[("d", &origin.url(path))]);
        if let Some(answer) = failures.take(path, fetch(client().head(link)).await) {
            failures.check(
                answer.status == 200 && answer.header("content-length") == Some(length),
                || {
                    format!(
                        "HEAD {path}: {} {:?}",
                        answer.status,
                        answer.header("content-length")
                    )
                },
            );
        }
    }
    // Ranges are what players use to seek.
    let part = fetch(client().get(&link).header("Range", "bytes=2-4"))
        .await
        .unwrap();
    failures.check(
        part.status == 206
            && part.body == b"234"
            && part.header("content-range") == Some("bytes 2-4/10"),
        || format!("range request: {}", part.short()),
    );
    failures.finish();
}

// ===========================================================================
// A8 — base64 and plus signs
// ===========================================================================

/// A URL whose base64 form contains the characters that differ by alphabet.
fn tricky_url(base: &str) -> String {
    (0..4)
        .map(|pad| format!("{base}{}~~~???>>>", "x".repeat(pad)))
        .find(|url| {
            let text = URL_SAFE.encode(url);
            text.contains('-') && text.contains('_') && text.ends_with('=')
        })
        .expect("SETUP: no suitable URL")
}

fn base64_forms(url: &str) -> [(&'static str, String); 4] {
    [
        ("URL-safe, unpadded", URL_SAFE_NO_PAD.encode(url)),
        ("URL-safe, padded", URL_SAFE.encode(url)),
        ("standard, padded", STANDARD.encode(url)),
        ("standard, unpadded", STANDARD_NO_PAD.encode(url)),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn a8_base64_check_accepts_every_alphabet_and_padding() {
    let proxy = Proxy::start("").await;
    let url = tricky_url("http://example.com/");
    let mut failures = Failures::default();
    for (form, text) in base64_forms(&url) {
        // docs/usage/url-params.md calls the parameter `d`, the code `url`.
        for params in [&[("d", text.as_str()), ("url", &text)][..], &[("d", &text)]] {
            let label = format!("{form}, {} parameter(s)", params.len());
            let answer = get(&proxy.link("/base64/check", params)).await;
            let Some(answer) = failures.take(&label, answer) else {
                continue;
            };
            let json: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
            failures.check(
                json["is_base64"] == true && json["decoded_url"] == url.as_str(),
                || format!("{label}: {}", answer.short()),
            );
        }
    }
    let answer = get(&proxy.link("/base64/check", &[("d", &url), ("url", &url)]))
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&answer.body).unwrap();
    failures.check(json["is_base64"] == false, || format!("plain URL: {json}"));
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn a8_plus_is_a_space_except_in_destinations() {
    let origin = Mock::start(|_| ok("#EXTM3U\n<tv></tv>\n"));
    let proxy = Proxy::start("").await;
    let mut failures = Failures::default();
    let plain = origin.url("/a+b.x?q=1+2");
    let header = "h_X-Test=Bearer+a%2Bb+c";
    for (endpoint, name) in [
        (STREAM, "d"),
        (HLS, "d"),
        ("/proxy/hls/segment.ts", "d"),
        ("/proxy/epg", "d"),
        ("/playlist/builder", "url"),
    ] {
        let start = origin.hits().len();
        let raw = plain.replace('?', "%3F").replace('=', "%3D");
        let link = proxy.url(&format!("{endpoint}?{name}={raw}&{header}"));
        failures.take(endpoint, get(&link).await);
        let hits = origin.hits();
        let Some(hit) = hits.get(start) else {
            failures
                .0
                .push(format!("{endpoint}: upstream was not asked"));
            continue;
        };
        failures.check(hit.target == "/a+b.x?q=1+2", || {
            format!("{endpoint}: + in {name}: upstream saw {}", hit.target)
        });
        // The builder does not promise to use headers for the list itself.
        failures.check(
            name == "url" || hit.header("x-test") == Some("Bearer a+b c"),
            || format!("{endpoint}: + in a header: {:?}", hit.header("x-test")),
        );
    }
    // A raw + in standard base64 belongs to the data.
    let url = tricky_url(&origin.url("/"));
    let raw = STANDARD.encode(&url);
    assert!(raw.contains('+'), "SETUP");
    let start = origin.hits().len();
    failures.take(
        "base64",
        get(&proxy.url(&format!("{STREAM}?d={raw}"))).await,
    );
    let expected = &resolve(&url, "")[origin.url("").len()..];
    let seen = origin.hits().get(start).map(|h| h.target.clone());
    failures.check(seen.as_deref() == Some(expected), || {
        format!("raw + in base64 d: upstream saw {seen:?}, expected {expected}")
    });
    // Values inside an encrypted link are not query text and stay as they are.
    let locked = Proxy::start(PASSWORD).await;
    let extra = json!({"request_headers": {"x-test": "Bearer a+b c"}});
    let link = generate(&locked, PASSWORD, STREAM, &plain, extra).await;
    let start = origin.hits().len();
    failures.take("token", get(&link).await);
    let hit = origin.hits().get(start).cloned();
    failures.check(
        hit.as_ref().is_some_and(|h| {
            h.target == "/a+b.x?q=1+2" && h.header("x-test") == Some("Bearer a+b c")
        }),
        || format!("encrypted link: upstream saw {hit:?}"),
    );
    failures.finish();
}

// ===========================================================================
// A9 — link generators
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn a9_every_generator_option_takes_effect() {
    let origin = Mock::start(|hit| match hit.path() {
        "/l.m3u8" => ok(vod(1)),
        _ => ok(body_of(hit.path())).header("ETag", "\"tag\""),
    });
    let mut failures = Failures::default();
    let options = json!({
        "request_headers": {"h_referer": "http://ref.example/", "x-plain": "1"},
        "response_headers": {"x-added": "yes", "r_x-prefixed": "yes"},
        "remove_response_headers": ["etag"],
        "filename": "my movie.mp4",
        "stream_transformer": "ts_stream",
    });
    for password in ["", PASSWORD] {
        let proxy = Proxy::start(password).await;
        let film = origin.url("/film.mp4");
        let mut links = Vec::new();
        for generator in ["/generate_url", "/generate_encrypted_or_encoded_url"] {
            let body = link_request(&proxy, password, STREAM, &film, options.clone());
            let Some(json) =
                failures.take(generator, post_json(&proxy.url(generator), &body).await)
            else {
                continue;
            };
            // docs/ do not name the field of the second one.
            match json["url"].as_str().or(json["encoded_url"].as_str()) {
                Some(url) => links.push((generator, url.to_string())),
                None => failures.0.push(format!("{generator}: no link in {json}")),
            }
        }
        let mut item = options.clone();
        item["endpoint"] = json!(STREAM);
        item["destination_url"] = json!(film);
        let mut body = json!({"mediaflow_proxy_url": proxy.url(""), "urls": [item]});
        if !password.is_empty() {
            body["api_password"] = json!(password);
        }
        let many = post_json(&proxy.url("/generate_urls"), &body).await;
        if let Some(json) = failures.take("/generate_urls", many) {
            match json["urls"][0].as_str() {
                Some(url) => links.push(("/generate_urls", url.to_string())),
                None => failures
                    .0
                    .push(format!("/generate_urls: no link in {json}")),
            }
        }

        for (generator, link) in links {
            let label = format!("{generator}, password {password:?}");
            failures.check(link.contains("/my%20movie.mp4"), || {
                format!("{label}: file name missing in {link}")
            });
            let survived = match open_token(&link) {
                Some(data) => data.query_params.unwrap_or_default().to_string(),
                None => link.clone(),
            };
            failures.check(survived.contains("ts_stream"), || {
                format!("{label}: stream transformer is lost")
            });
            let start = origin.hits().len();
            let expected = body_of("/film.mp4");
            let Some(answer) = failures.take(&label, expect_body(&link, &expected).await) else {
                continue;
            };
            for (name, value) in [
                ("x-added", Some("yes")),
                ("x-prefixed", Some("yes")),
                ("etag", None),
            ] {
                failures.check(answer.header(name) == value, || {
                    format!(
                        "{label}: response header {name} is {:?}",
                        answer.header(name)
                    )
                });
            }
            let hit = &origin.hits()[start];
            failures.check(
                hit.header("referer") == Some("http://ref.example/")
                    && hit.header("x-plain") == Some("1")
                    && !hit
                        .headers
                        .iter()
                        .any(|(k, _)| k.to_lowercase().starts_with("h_")),
                || format!("{label}: upstream got headers {:?}", hit.headers),
            );
        }

        // The base64 flag, on endpoints with and without a file name part.
        for (endpoint, dest, expected) in [
            (STREAM, "/film.mp4", body_of("/film.mp4")),
            (HLS, "/l.m3u8", "#EXTM3U".to_string()),
        ] {
            let label = format!("base64 flag, {endpoint}, password {password:?}");
            let extra = json!({"base64_encode_destination": true});
            let link = generate(&proxy, password, endpoint, &origin.url(dest), extra).await;
            failures.check(!link.contains(dest) && !link.contains(&enc(dest)), || {
                format!("{label}: destination is readable in {link}")
            });
            if let Some(answer) = failures.take(&label, get(&link).await) {
                failures.check(answer.text().starts_with(&expected), || {
                    format!("{label}: {}", answer.short())
                });
            }
        }

        // Headers meant for the segments of a playlist.
        let extra = json!({"propagate_response_headers": {"x-segment": "yes"}});
        let link = generate(&proxy, password, HLS, &origin.url("/l.m3u8"), extra).await;
        let played = walk(&proxy, &link, &mut failures).await;
        failures.check(
            played.media.len() == 1 && played.media[0].1.header("x-segment") == Some("yes"),
            || format!("password {password:?}: propagated header missing on the segment"),
        );
    }
    failures.finish();
}

// ===========================================================================
// A10 / B10 — logs
// ===========================================================================

const XC_USER: &str = "xcuser7391";
const XC_PASS: &str = "xcpass5528";

#[tokio::test(flavor = "multi_thread")]
async fn a10_access_log_shows_requests_without_secrets() {
    let origin = Mock::start(|hit| match hit.path() {
        "/hidden-path-88/gone" => status(404),
        _ => ok("fine"),
    });
    let mut failures = Failures::default();
    let dest = origin.url("/hidden-path-88/film.mp4?key=hidden-key-88");
    let gone = origin.url("/hidden-path-88/gone?key=hidden-key-88");
    let proxy = Proxy::start(PASSWORD).await;
    let extra = json!({"request_headers": {"authorization": "Bearer hidden-key-88"}});
    let link = generate(&proxy, PASSWORD, STREAM, &dest, extra).await;
    let token = link
        .split_once("/_token_")
        .unwrap()
        .1
        .split('/')
        .next()
        .unwrap();
    let packed = URL_SAFE_NO_PAD.encode(format!("http://{}:{XC_USER}:{PASSWORD}", origin.addr));
    let b64 = URL_SAFE_NO_PAD.encode(&dest);
    for target in [
        link.clone(),
        proxy.url(&format!("{STREAM}?token={token}")),
        proxy.link(STREAM, &[("d", &dest), ("api_password", PASSWORD)]),
        proxy.link(STREAM, &[("d", &gone), ("api_password", PASSWORD)]),
        proxy.link(&format!("{STREAM}/{b64}"), &[("api_password", PASSWORD)]),
        proxy.link(STREAM, &[("d", &dest), ("api_password", "wrong-Guess-88")]),
        proxy.url(&format!("/movie/{packed}/{XC_PASS}/42.mp4")),
        proxy.url(&format!("/{packed}/{XC_PASS}/42")),
        proxy.url(&format!(
            "/player_api.php?username={packed}&password={XC_PASS}"
        )),
    ] {
        for method in [reqwest::Method::GET, reqwest::Method::HEAD] {
            once(client().request(method, &target)).await.unwrap();
        }
    }
    let secrets = [
        PASSWORD,
        "wrong-Guess-88",
        XC_USER,
        XC_PASS,
        "hidden-key-88",
        "hidden-path-88",
        &token[..24],
        &packed[..24],
    ];
    log_leaks(&proxy, &secrets, &mut failures).await;

    let logs = proxy.logs();
    for (what, words) in [
        ("working stream", ["GET", STREAM, "200"]),
        ("HEAD request", ["HEAD", STREAM, "200"]),
        ("missing file", ["GET", STREAM, "404"]),
        ("refused request", ["GET", STREAM, "401"]),
        ("Xtream movie", ["GET", "/movie/", "200"]),
        ("Xtream API", ["GET", "/player_api.php", "200"]),
    ] {
        failures.check(
            logs.lines().any(|l| words.iter().all(|w| l.contains(w))),
            || format!("{what}: no log line with {words:?}"),
        );
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b10_logs_name_hosts_only() {
    let origin = Mock::start(|hit| {
        let host = hit.header("host").unwrap();
        match hit.path().rsplit('/').next().unwrap() {
            "ok.m3u8" => ok(vod(3)),
            "odd.m3u8" => ok("<html>not a playlist</html>"),
            "ok.m3u" => ok(format!(
                "#EXTM3U\n#EXTINF:-1,One\nhttp://{host}/hidden-path-88/1.ts\n"
            )),
            "ok.xml" => ok("<?xml version=\"1.0\"?><tv></tv>"),
            // Prefetching or playing this one is worth a log line.
            "s1.ts" => status(503),
            "gone" => status(404),
            _ => ok("TS"),
        }
    });
    let nobody = format!("http://127.0.0.1:{}", free_port());
    let mut failures = Failures::default();
    let proxy = Proxy::start("").await;
    let secret = "?key=hidden-key-88";
    for (endpoint, good) in [
        (HLS, "ok.m3u8"),
        (HLS, "odd.m3u8"),
        ("/proxy/hls/segment.ts", "s1.ts"),
        ("/playlist/builder", "ok.m3u"),
        ("/playlist/playlist", "ok.m3u"),
        ("/proxy/epg", "ok.xml"),
    ] {
        for (base, file) in [
            (origin.url(""), good),
            (origin.url(""), "gone"),
            (nobody.clone(), good),
        ] {
            let dest = format!("{base}/hidden-path-88/{file}{secret}");
            let link = proxy.link(endpoint, &[("d", &dest), ("url", &dest)]);
            // Broken upstreams are expected here; only the log matters.
            walk(&proxy, &link, &mut Failures::default()).await;
        }
    }
    log_leaks(&proxy, &["hidden-path-88", "hidden-key-88"], &mut failures).await;
    failures.finish();
}

// ===========================================================================
// A11 — stable URLs
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn a11_same_request_gives_identical_urls() {
    let origin = Mock::start(|hit| {
        let host = hit.header("host").unwrap();
        match hit.path() {
            "/list.m3u" => ok(format!(
                "#EXTM3U\n\
                 #EXTVLCOPT:http-user-agent=P/1\n#EXTVLCOPT:http-referrer=http://r.example/\n\
                 #EXTVLCOPT:http-origin=http://o.example\n#EXTVLCOPT:http-cookie=a=1\n\
                 #EXTINF:-1,One\nhttp://{host}/1.ts\n\
                 #EXTHTTP:{{\"X-A\":\"1\",\"X-B\":\"2\",\"X-C\":\"3\",\"X-D\":\"4\"}}\n\
                 #EXTINF:-1,Two\nhttp://{host}/2.m3u8\n"
            )),
            "/master.m3u8" => ok("#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nmedia.m3u8\n"),
            _ => ok(vod(2)),
        }
    });
    let proxy = Proxy::start("").await;
    let master = origin.url("/master.m3u8");
    let media = origin.url("/media.m3u8");
    let list = origin.url("/list.m3u");
    let options = [
        ("rp_x-one", "1"),
        ("rp_x-two", "2"),
        ("rp_x-three", "3"),
        ("start_offset", "-9"),
        ("h_x-one", "1"),
        ("h_x-two", "2"),
        ("h_x-three", "3"),
        ("h_referer", "http://r.example/"),
    ];
    let with = |d: &str, name: &str, endpoint: &str| {
        let mut params = vec![(name.to_string(), d.to_string())];
        params.extend(options.map(|(k, v)| (k.to_string(), v.to_string())));
        let params: Vec<(&str, &str)> = params.iter().map(|(k, v)| (&**k, &**v)).collect();
        proxy.link(endpoint, &params)
    };
    let user = URL_SAFE_NO_PAD.encode(format!("http://{}:{XC_USER}", origin.addr));
    let xtream = [
        ("username", user.as_str()),
        ("password", XC_PASS),
        ("type", "m3u_plus"),
        ("output", "ts"),
        ("one", "1"),
        ("two", "2"),
        ("three", "3"),
        ("four", "4"),
    ];
    let mut failures = Failures::default();
    for (name, link) in [
        ("master playlist", with(&master, "d", HLS)),
        ("media playlist", with(&media, "d", HLS)),
        ("playlist builder", with(&list, "url", "/playlist/builder")),
        ("Xtream get.php redirect", proxy.link("/get.php", &xtream)),
    ] {
        let mut seen = HashSet::new();
        for _ in 0..8 {
            let Some(answer) = failures.take(name, get(&link).await) else {
                break;
            };
            failures.check(answer.status < 400, || {
                format!("{name}: {}", answer.short())
            });
            seen.insert((answer.header("location").map(str::to_string), answer.body));
        }
        failures.check(seen.len() == 1, || {
            format!("{name}: {} different answers", seen.len())
        });
    }
    failures.finish();
}

// ===========================================================================
// A12 — speed test
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn a12_speedtest_call_follows_proxy_settings_and_times_out() {
    let request = json!({"provider": "all_debrid", "api_key": "k"});
    // Catches a client that ignores the settings, instead of the internet.
    let trap = Mock::start(|_| status(502));
    let refusing = Mock::start(|_| status(502));
    let silent = Mock::start(|_| status(502).delay(60_000));
    let trap_url = trap.url("");
    let mut failures = Failures::default();
    for (name, gateway) in [
        ("all_proxy", &refusing),
        ("route", &refusing),
        ("silent proxy", &silent),
    ] {
        let url = gateway.url("");
        let routes = json!({"all://*": {"proxy": true, "proxy_url": url}}).to_string();
        let mut env = vec![
            ("HTTPS_PROXY", trap_url.as_str()),
            ("HTTP_PROXY", &trap_url),
            ("APP__PROXY__REQUEST_TIMEOUT_FACTOR", "1"),
        ];
        if name == "route" {
            env.push(("APP__PROXY__TRANSPORT_ROUTES", &routes));
        } else {
            env.push(("APP__PROXY__ALL_PROXY", "true"));
            env.push(("APP__PROXY__PROXY_URL", &url));
        }
        let Some(proxy) = failures.take(name, Proxy::try_start(Some(""), &env).await) else {
            continue;
        };
        let before = gateway.hits().len();
        let call = client()
            .post(proxy.url("/speedtest/config"))
            .timeout(Duration::from_secs(35))
            .json(&request);
        if let Some(answer) = failures.take(name, once(call).await) {
            failures.check(answer.status >= 500, || {
                format!("{name}: {}", answer.short())
            });
        }
        failures.check(gateway.hits().len() > before, || {
            format!("{name}: provider was not asked through the configured proxy")
        });
    }
    failures.check(trap.hits().is_empty(), || {
        format!("{} calls bypassed the settings", trap.hits().len())
    });
    failures.finish();
}

// ===========================================================================
// B1 — rewriting playlists
// ===========================================================================

/// Compare a rewritten playlist with the original, line by line: only URIs may
/// differ, and they must lead to the same resource through the proxy.
fn check_rewrite(proxy: &Proxy, base: &str, original: &[u8], got: &[u8], failures: &mut Failures) {
    let original = original.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(original);
    let old: Vec<&[u8]> = original.split(|&b| b == b'\n').collect();
    let new: Vec<&[u8]> = got.split(|&b| b == b'\n').collect();
    let text = |line: &[u8]| String::from_utf8_lossy(line).into_owned();
    if old.len() != new.len() {
        let lost = old
            .iter()
            .filter(|l| l.starts_with(b"#") && find(l, b"URI=").is_none());
        let lost: Vec<String> = lost.filter(|l| !new.contains(l)).map(|l| text(l)).collect();
        failures.0.push(format!(
            "{} lines became {}; changed or missing: {lost:?}",
            old.len(),
            new.len()
        ));
        return;
    }
    for (old, new) in old.iter().zip(&new) {
        let (old_text, new_text) = (text(old), text(new));
        let line = old_text.trim_end_matches('\r');
        let uri = if line.starts_with('#') {
            uri_attr(line)
        } else {
            Some(line).filter(|l| !l.trim().is_empty())
        };
        let uri = uri.filter(|u| !u.starts_with("data:") && !u.starts_with("skd:"));
        let Some(uri) = uri else {
            failures.check(old == new, || format!("{old_text:?} became {new_text:?}"));
            continue;
        };
        let link = if line.starts_with('#') {
            uri_attr(&new_text)
        } else {
            Some(new_text.trim_end_matches('\r'))
        };
        let link = link.unwrap_or("");
        failures.check(new_text.replacen(link, uri, 1) == old_text, || {
            format!("{old_text:?} became {new_text:?}")
        });
        let expected = resolve(base, uri);
        failures.check(
            link.starts_with(&proxy.url("/")) && dest_of(link) == expected,
            || format!("{uri} should lead to {expected} through the proxy: {link}"),
        );
    }
}

type Pairs<'a> = &'a [(&'a str, &'a str)];
type StartupCase<'a> = (&'a str, Option<&'a str>, Pairs<'a>);
type EpgCaller<'a> = (&'a str, Pairs<'a>, &'a str);

fn b1_media(host: &str) -> Vec<u8> {
    let mut out = b"\xEF\xBB\xBF".to_vec();
    out.extend_from_slice(
        r#"#EXTM3U
#EXT-X-VERSION:9
#EXT-X-TARGETDURATION:4.004
#EXT-X-MEDIA-SEQUENCE:7
#EXT-X-UNKNOWN-TAG:foo=bar, baz="q"
#EXT-X-MAP:URI="init.mp4"
#EXT-X-KEY:METHOD=AES-128,URI="key1.bin",IV=0x00000000000000000000000000000001
#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://key-7",KEYFORMAT="com.apple.streamingkeydelivery",KEYFORMATVERSIONS="1"
#EXT-X-KEY:METHOD=SAMPLE-AES,URI="data:text/plain;base64,AAAAO3Bzc2g=",KEYFORMAT="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"
#EXTINF:4.00400,A title, with commas,, and "quotes"
seg1.ts?a=1&b=2
#EXT-X-PROGRAM-DATE-TIME:2024-01-01T00:00:00.000Z
#EXTINF:3,"#
            .as_bytes(),
    );
    out.extend_from_slice(b"Caf\xE9 \xFF\xFE\n");
    out.extend_from_slice(
        format!(
            r#"http://{host}/abs/seg2.ts

# an ordinary comment
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="a",NAME="English, main",FORCED=NO,URI="audio.m3u8"
#EXT-X-KEY:METHOD=NONE
#EXTINF:4,
../up/seg3.ts
#EXT-X-PART:DURATION=0.5,URI="part4.1.m4s",INDEPENDENT=YES
#EXT-X-PRELOAD-HINT:TYPE=PART,URI="part4.2.m4s"
#EXT-X-RENDITION-REPORT:URI="audio.m3u8",LAST-MSN=9,LAST-PART=1"#
        )
        .as_bytes(),
    );
    out
}

const B1_MASTER: &str = r#"#EXTM3U
#EXT-X-INDEPENDENT-SEGMENTS
#EXT-X-SESSION-KEY:METHOD=AES-128,URI="session-key.bin"
#EXT-X-SESSION-KEY:METHOD=SAMPLE-AES,URI="skd://session",KEYFORMAT="com.apple.streamingkeydelivery"
#EXT-X-SESSION-DATA:DATA-ID="com.example.title",URI="data.json",LANGUAGE="en"
#EXT-X-STREAM-INF:RESOLUTION=1280x720,CODECS="avc1.64001f,mp4a.40.2",AUDIO="a"
variant?quality=1
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="a",NAME="English",FORCED=NO,URI="audio.m3u8"
#EXT-X-I-FRAME-STREAM-INF:BANDWIDTH=100,URI="iframes.m3u8"
#EXT-X-IMAGE-STREAM-INF:BANDWIDTH=10,RESOLUTION=320x180,CODECS="jpeg",URI="images.m3u8"
#EXT-X-CUSTOM:keep me
"#;

const B1_IPTV: &str = "#EXTM3U x-tvg-url=\"http://epg.example/guide.xml\"\r\n\
    #EXTINF:-1 tvg-id=\"1\" group-title=\"News, World\",One, the first\r\nchannel1.ts\r\n\
    #EXTINF:-1,Name\r\nchannel2.ts\r\n";

#[tokio::test(flavor = "multi_thread")]
async fn b1_only_uris_change_in_playlists() {
    let origin = Mock::start(|hit| match hit.path() {
        "/dir/media.m3u8" => ok(b1_media(hit.header("host").unwrap())),
        "/dir/master.m3u8" => ok(B1_MASTER),
        "/dir/crlf.m3u8" => ok(vod(2).replace('\n', "\r\n")),
        "/dir/iptv.m3u" => ok(B1_IPTV),
        "/dir/variant" | "/dir/audio.m3u8" | "/dir/iframes.m3u8" | "/dir/images.m3u8" => ok(vod(1)),
        path => ok(body_of(path)),
    });
    let host = origin.addr.to_string();
    let proxy = Proxy::start("").await;
    let mut failures = Failures::default();
    for (file, original) in [
        ("media.m3u8", b1_media(&host)),
        ("master.m3u8", B1_MASTER.into()),
        ("crlf.m3u8", vod(2).replace('\n', "\r\n").into()),
        ("iptv.m3u", B1_IPTV.into()),
    ] {
        let source = origin.url(&format!("/dir/{file}"));
        let answer = get(&proxy.link(HLS, &[("d", &source)])).await.unwrap();
        let mut found = Failures::default();
        found.check(answer.status == 200, || answer.short());
        check_rewrite(&proxy, &source, &original, &answer.body, &mut found);

        // Every rewritten link has to work: playlists as playlists, the rest as is.
        for link in playlist_links(&answer.text()) {
            if !link.starts_with("http") {
                continue;
            }
            let dest = dest_of(&link);
            let path = dest
                .strip_prefix(&origin.url(""))
                .unwrap_or(&dest)
                .to_string();
            let name = path.split('?').next().unwrap();
            let is_playlist = name.ends_with(".m3u8") || name.ends_with("/variant");
            let expected = if is_playlist {
                "#EXTM3U".to_string()
            } else {
                body_of(name)
            };
            if let Some(answer) = found.take(&path, get(&link).await) {
                let text = answer.text();
                let through = !is_playlist || text.contains(&proxy.url("/"));
                found.check(
                    answer.status == 200 && text.starts_with(&expected) && through,
                    || format!("{path} does not work through the proxy: {}", answer.short()),
                );
            }
        }
        failures
            .0
            .extend(found.0.into_iter().map(|f| format!("{file}: {f}")));
    }
    failures.finish();
}

// ===========================================================================
// B2 — upstream failures on manifests
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn b2_manifest_failures_are_errors_not_empty_playlists() {
    let origin = Mock::start(|hit| match hit.path() {
        "/html" => Reply::new(200, "text/html", "<html><body>Please log in</body></html>"),
        "/empty" => ok(""),
        "/binary" => ok(vec![0x47; 5000]),
        "/429" => status(429).header("Retry-After", "17"),
        path => status(path.trim_start_matches('/').parse().unwrap()),
    });
    let proxy = Proxy::start("").await;
    let nobody = format!("http://127.0.0.1:{}/x", free_port());
    let mut failures = Failures::default();
    for (dest, expected) in [
        (origin.url("/404"), 404),
        (origin.url("/403"), 403),
        (origin.url("/410"), 410),
        (origin.url("/429"), 429),
        (origin.url("/401"), 502),
        (origin.url("/407"), 502),
        (origin.url("/500"), 502),
        (origin.url("/503"), 502),
        (origin.url("/html"), 502),
        (origin.url("/empty"), 502),
        (origin.url("/binary"), 502),
        (nobody, 502),
    ] {
        let link = proxy.link(HLS, &[("d", &dest)]);
        let mut answer = once(client().get(&link)).await;
        if expected != 502 && answer.as_ref().is_ok_and(|a| a.status == 502) {
            answer = get(&link).await; // perhaps only a lost handshake
        }
        let Some(answer) = failures.take(&dest, answer) else {
            continue;
        };
        failures.check(answer.status == expected, || {
            format!("{dest}: expected {expected}, got {}", answer.short())
        });
        failures.check(!answer.text().contains("#EXT-X-ENDLIST"), || {
            format!("{dest}: answer is a playable playlist")
        });
        let caching = answer.header("cache-control").unwrap_or("");
        failures.check(caching.contains("no-store"), || {
            format!("{dest}: Cache-Control is {caching:?}")
        });
        if dest.ends_with("/429") {
            failures.check(answer.header("retry-after") == Some("17"), || {
                "429 without Retry-After".to_string()
            });
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b2_endless_manifests_are_cut_off() {
    let mut failures = Failures::default();
    for (name, start) in [
        ("not a playlist", "TS"),
        ("playlist", "#EXTM3U\n#EXTINF:4,\nx"),
    ] {
        let origin = Mock::start(move |_| ok(start).endless());
        let proxy = Proxy::start("").await;
        let before = proxy.rss_mib();
        let link = proxy.link(HLS, &[("d", &origin.url("/live.m3u8"))]);
        let request = client().get(link).timeout(Duration::from_secs(12));
        if let Some(answer) = failures.take(name, once(request).await) {
            failures.check(name == "playlist" || answer.status == 502, || {
                format!("{name}: expected 502, got {}", answer.short())
            });
        }
        // Ten MiB plus whatever fits into socket buffers.
        let sent = origin.sent_mib();
        failures.check(sent <= 26, || format!("{name}: {sent} MiB were read"));
        let growth = proxy.rss_mib().saturating_sub(before);
        failures.check(growth <= 80, || {
            format!("{name}: memory grew by {growth} MiB")
        });
        failures.check(proxy.is_alive(), || format!("{name}: server died"));
    }
    failures.finish();
}

/// Providers with many channels export lists far above the playlist limit.
#[tokio::test(flavor = "multi_thread")]
async fn b2_large_channel_lists_still_load() {
    let mut list = String::from("#EXTM3U\n");
    while list.len() < 12 * MIB as usize {
        let n = list.len();
        list.push_str(&format!(
            "#EXTINF:-1 tvg-id=\"c{n}\" group-title=\"G\",Channel {n} {}\nhttp://tv.example/live/u/p/{n}.ts\n",
            "x".repeat(4000)
        ));
    }
    list.push_str("#EXTINF:-1,Last\nhttp://tv.example/live/u/p/last.ts\n");
    let list = Arc::new(list.into_bytes());
    let origin = Mock::start(move |_| Reply::shared(200, "text/plain", Arc::clone(&list)));
    let proxy = Proxy::start("").await;
    let mut failures = Failures::default();
    let url = origin.url("/get.php");
    for link in [
        proxy.link(HLS, &[("d", &url)]),
        proxy.link("/playlist/builder", &[("url", &url)]),
        proxy.link("/playlist/playlist", &[("d", &url)]),
    ] {
        let Some(answer) = failures.take(&link, get(&link).await) else {
            continue;
        };
        let text = String::from_utf8_lossy(&answer.body);
        let last = text.lines().last().unwrap_or_default();
        failures.check(
            answer.status == 200 && last.contains("last.ts") && last.contains("/proxy/"),
            || format!("{link}: {}, last line {last:?}", answer.status),
        );
    }
    failures.finish();
}

// ===========================================================================
// B3 — prefetching
// ===========================================================================

fn seg_index(path: &str) -> Option<usize> {
    path.strip_prefix("/s")?.strip_suffix(".ts")?.parse().ok()
}

/// `/list.m3u8` with segments that `segment` answers.
fn vod_origin(count: usize, segment: impl Fn(usize) -> Reply + Send + Sync + 'static) -> Mock {
    Mock::start(move |hit| match seg_index(hit.path()) {
        Some(i) => segment(i),
        None => ok(vod(count)),
    })
}

async fn prefetching(segments: usize, env: &[(&str, &str)]) -> Proxy {
    let ahead = segments.to_string();
    let mut all = vec![("APP__HLS__PREBUFFER_SEGMENTS", ahead.as_str())];
    all.extend_from_slice(env);
    Proxy::start_with("", &all).await
}

#[tokio::test(flavor = "multi_thread")]
async fn b3_playback_downloads_each_segment_once_and_stays_ahead() {
    const COUNT: usize = 10;
    const AHEAD: usize = 3;
    let mut failures = Failures::default();
    for password in ["", PASSWORD] {
        let origin = vod_origin(COUNT, |i| ok(body_of(&format!("s{i}"))).delay(60));
        let env = [("APP__HLS__PREBUFFER_SEGMENTS", "3")];
        let proxy = Proxy::start_with(password, &env).await;
        let params = [
            ("d", &*origin.url("/list.m3u8")),
            ("api_password", password),
        ];
        let links = load(&proxy.link(HLS, &params)).await;
        assert_eq!(links.len(), COUNT, "SETUP");
        for (i, link) in links.iter().enumerate() {
            let label = format!("password {password:?}, segment {i}");
            failures.take(&label, expect_body(link, &body_of(&format!("s{i}"))).await);
            let next = (i + 1)..COUNT.min(i + 1 + AHEAD);
            let seen = |n: usize| origin.count(&format!("/s{n}.ts")) > 0;
            let ahead = wait_until(5.0, || next.clone().all(seen)).await;
            sleep_ms(80).await;
            failures.check(ahead, || {
                let missing: Vec<usize> = next.clone().filter(|&n| !seen(n)).collect();
                format!("{label}: not prefetched while playing: {missing:?}")
            });
            let beyond: Vec<usize> = (next.end..COUNT).filter(|&n| seen(n)).collect();
            failures.check(beyond.is_empty(), || {
                format!("{label}: prefetched too far ahead: {beyond:?}")
            });
            if !ahead {
                break;
            }
        }
        sleep_ms(300).await;
        let repeated: Vec<(usize, usize)> = (0..COUNT)
            .map(|n| (n, origin.count(&format!("/s{n}.ts"))))
            .filter(|&(_, times)| times > 1)
            .collect();
        failures.check(repeated.is_empty(), || {
            format!("password {password:?}: (segment, downloads): {repeated:?}")
        });
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b3_player_waits_for_a_running_prefetch() {
    let slow = |i| if i == 0 { 0 } else { 1500 };
    let origin = vod_origin(3, move |i| ok(body_of(&format!("s{i}"))).delay(slow(i)));
    let proxy = prefetching(1, &[]).await;
    let links = load(&proxy.link(HLS, &[("d", &origin.url("/list.m3u8"))])).await;
    expect_body(&links[0], &body_of("s0")).await.unwrap();
    let mut failures = Failures::default();
    failures.check(wait_until(5.0, || origin.count("/s1.ts") > 0).await, || {
        "the next segment is not prefetched".to_string()
    });
    let expected = body_of("s1");
    let (a, b) = tokio::join!(
        expect_body(&links[1], &expected),
        expect_body(&links[1], &expected)
    );
    failures.take("first player", a);
    failures.take("second player", b);
    let count = origin.count("/s1.ts");
    failures.check(count == 1, || format!("downloaded {count} times"));
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b3_prefetch_uses_the_shared_upstream_settings() {
    let mut failures = Failures::default();
    // Outbound proxy, User-Agent and pass-through headers.
    let direct = Mock::start(|_| ok("not through the proxy"));
    let gateway = vod_origin(4, |i| ok(body_of(&format!("s{i}"))));
    let env = [
        ("APP__PROXY__ALL_PROXY", "true"),
        ("APP__PROXY__PROXY_URL", &*gateway.url("")),
    ];
    let proxy = prefetching(2, &env).await;
    let params = [
        ("d", &*direct.url("/list.m3u8")),
        ("h_referer", "http://r.example/"),
    ];
    let links = load(&proxy.link(HLS, &params)).await;
    failures.take("play", expect_body(&links[0], &body_of("s0")).await);
    let prefetched = wait_until(5.0, || gateway.count("/s2.ts") > 0).await;
    failures.check(prefetched, || {
        "no prefetch through the configured proxy".to_string()
    });
    failures.check(direct.hits().is_empty(), || {
        format!(
            "{} requests bypassed the configured proxy",
            direct.hits().len()
        )
    });
    for hit in gateway.hits().iter().chain(&direct.hits()) {
        failures.check(
            hit.header("user-agent")
                .is_some_and(|ua| ua.starts_with("Mozilla/")),
            || {
                format!(
                    "{}: User-Agent is {:?}",
                    hit.path(),
                    hit.header("user-agent")
                )
            },
        );
        failures.check(hit.header("referer") == Some("http://r.example/"), || {
            format!("{}: Referer is {:?}", hit.path(), hit.header("referer"))
        });
    }

    // Per-host limit.
    let origin = vod_origin(9, |i| ok(body_of(&format!("s{i}"))).delay(300));
    let proxy = prefetching(6, &[("APP__PROXY__MAX_CONCURRENT_PER_HOST", "2")]).await;
    let links = load(&proxy.link(HLS, &[("d", &origin.url("/list.m3u8"))])).await;
    failures.take("play", expect_body(&links[0], &body_of("s0")).await);
    let prefetched = wait_until(8.0, || {
        (1..=6).all(|i| origin.count(&format!("/s{i}.ts")) > 0)
    });
    failures.check(prefetched.await, || {
        "segments 1 to 6 not prefetched".to_string()
    });
    let peak = origin.peak.load(Ordering::SeqCst);
    failures.check(peak <= 2, || {
        format!("{peak} simultaneous requests, limit is 2")
    });
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b3_huge_segments_are_not_prefetched_to_the_end() {
    const SIZE: usize = 100 * MIB as usize;
    let body = Arc::new(vec![b'v'; SIZE]);
    let origin = vod_origin(3, move |i| match i {
        0 => ok(body_of("s0")),
        1 => Reply::shared(200, "video/mp2t", Arc::clone(&body)),
        _ => Reply::shared(200, "video/mp2t", Arc::clone(&body)).no_length(),
    });
    let proxy = prefetching(2, &[]).await;
    let links = load(&proxy.link(HLS, &[("d", &origin.url("/list.m3u8"))])).await;
    expect_body(&links[0], &body_of("s0")).await.unwrap();
    let mut failures = Failures::default();
    let mut last = 0;
    for _ in 0..12 {
        sleep_ms(500).await;
        let now = origin.sent.load(Ordering::SeqCst);
        if now == last {
            break;
        }
        last = now;
    }
    // Two times 32 MiB plus socket buffers, instead of 200 MiB.
    let sent = origin.sent_mib();
    failures.check(sent <= 90, || {
        format!("prefetching two 100 MiB segments read {sent} MiB")
    });
    for link in &links[1..] {
        if let Some(answer) = failures.take("huge segment", get(link).await) {
            failures.check(answer.status == 200 && answer.body.len() == SIZE, || {
                format!(
                    "huge segment: {} with {} bytes",
                    answer.status,
                    answer.body.len()
                )
            });
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b3_cached_bytes_are_bounded() {
    const SIZE: usize = 24 * MIB as usize;
    const LISTS: usize = 5;
    let body = Arc::new(vec![b'v'; SIZE]);
    let origin = Mock::start(move |hit| match hit.path().rsplit('/').next().unwrap() {
        "list.m3u8" => ok(vod(6)),
        "s0.ts" => ok("small"),
        _ => Reply::shared(200, "video/mp2t", Arc::clone(&body)),
    });
    let proxy = prefetching(5, &[]).await;
    let before = proxy.rss_mib();
    let mut last_link = String::new();
    for n in 0..LISTS {
        let link = proxy.link(HLS, &[("d", &origin.url(&format!("/{n}/list.m3u8")))]);
        let links = load(&link).await;
        expect_body(&links[0], "small").await.unwrap();
        last_link = links[5].clone();
    }
    let mut last = 0;
    for _ in 0..12 {
        sleep_ms(500).await;
        let now = origin.sent.load(Ordering::SeqCst);
        if now == last && now > 0 {
            break;
        }
        last = now;
    }
    // 600 MiB were offered; 128 MiB may be kept.
    let growth = proxy.rss_mib().saturating_sub(before);
    let mut failures = Failures::default();
    failures.check(growth <= 350, || format!("memory grew by {growth} MiB"));
    if let Some(answer) = failures.take("play on", get(&last_link).await) {
        failures.check(answer.body.len() == SIZE, || {
            format!("{} bytes", answer.body.len())
        });
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b3_live_segments_expire_with_the_playlist_window() {
    let version = Arc::new(AtomicUsize::new(1));
    let current = Arc::clone(&version);
    let origin = Mock::start(move |hit| match hit.path() {
        // Three segments of one second.
        "/live/list.m3u8" => ok(vod(3).replace(":4", ":1").replace("#EXT-X-ENDLIST\n", "")),
        "/vod/list.m3u8" => ok(vod(3)),
        _ => ok(format!("version {}", current.load(Ordering::SeqCst))),
    });
    let proxy = prefetching(2, &[]).await;
    let live = load(&proxy.link(HLS, &[("d", &origin.url("/live/list.m3u8"))])).await;
    let film = load(&proxy.link(HLS, &[("d", &origin.url("/vod/list.m3u8"))])).await;
    for links in [&live, &film] {
        expect_body(&links[0], "version 1").await.unwrap();
    }
    let mut failures = Failures::default();
    for path in ["/live/s2.ts", "/vod/s2.ts"] {
        failures.check(wait_until(5.0, || origin.count(path) > 0).await, || {
            format!("{path} is not prefetched")
        });
    }
    sleep_ms(10_000).await;
    version.store(2, Ordering::SeqCst);
    failures.take("live, 10 s later", expect_body(&live[2], "version 2").await);
    failures.take("film, 10 s later", expect_body(&film[2], "version 1").await);
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b3_channel_lists_are_never_prefetched() {
    let origin = Mock::start(|hit| {
        let tags = match hit.path() {
            "/rich.m3u" => " tvg-id=\"1\" group-title=\"News\"",
            "/plain.m3u" => "",
            _ => return ok("TS"),
        };
        let name = &hit.path()[1..6];
        let entry = |n| format!("#EXTINF:-1{tags},Channel {n}\n{name}-{n}.ts\n");
        ok(format!("#EXTM3U\n{}{}{}", entry(1), entry(2), entry(3)))
    });
    let proxy = prefetching(3, &[]).await;
    let mut failures = Failures::default();
    let mut lists = Vec::new();
    for list in ["/rich.m3u", "/plain.m3u"] {
        lists.push(load(&proxy.link(HLS, &[("d", &origin.url(list))])).await);
    }
    let opened = || -> Vec<String> {
        let hits = origin.hits().into_iter().map(|h| h.target);
        hits.filter(|t| t.ends_with(".ts")).collect()
    };
    sleep_ms(1500).await;
    failures.check(opened().is_empty(), || {
        format!("loading the lists opened {:?}", opened())
    });
    let before = opened().len();
    for links in &lists {
        expect_body(&links[0], "TS").await.unwrap();
    }
    sleep_ms(1500).await;
    let others: Vec<String> = opened().split_off(before);
    let others: Vec<&String> = others.iter().filter(|t| !t.contains("-1.ts")).collect();
    failures.check(others.is_empty(), || {
        format!("playing channel 1 opened {others:?}")
    });
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b3_upstream_errors_are_not_cached() {
    let down = Arc::new(AtomicUsize::new(1));
    let state = Arc::clone(&down);
    let origin = vod_origin(3, move |i| match (i, state.load(Ordering::SeqCst)) {
        (0, _) | (_, 0) => ok(body_of(&format!("s{i}"))),
        (1, _) => status(503),
        _ => status(404),
    });
    let proxy = prefetching(1, &[]).await;
    let links = load(&proxy.link(HLS, &[("d", &origin.url("/list.m3u8"))])).await;
    expect_body(&links[0], &body_of("s0")).await.unwrap();
    let mut failures = Failures::default();
    failures.check(wait_until(5.0, || origin.count("/s1.ts") > 0).await, || {
        "segment 1 is not prefetched".to_string()
    });
    let gone = get(&links[2]).await.unwrap();
    failures.check(gone.status == 404, || {
        format!("missing segment: {}", gone.short())
    });
    sleep_ms(300).await;
    down.store(0, Ordering::SeqCst);
    for i in [1, 2] {
        let label = format!("segment {i} after recovery");
        failures.take(
            &label,
            expect_body(&links[i], &body_of(&format!("s{i}"))).await,
        );
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn guard_b3_byte_range_playlists_are_never_prefetched() {
    // One file cut into ranges, and one file per segment with a range each.
    let origin = Mock::start(|hit| {
        let entry =
            |range: &str, file: &str| format!("#EXTINF:4,\n#EXT-X-BYTERANGE:{range}\n{file}\n");
        let list = |entries: [String; 3]| {
            ok(format!(
                "#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-TARGETDURATION:4\n{}#EXT-X-ENDLIST\n",
                entries.concat()
            ))
        };
        match hit.path() {
            "/one.m3u8" => list(["4@0", "4@4", "4@8"].map(|r| entry(r, "all.ts"))),
            "/many.m3u8" => list(["r1.ts", "r2.ts", "r3.ts"].map(|f| entry("4@0", f))),
            _ => ok("0123456789ab"),
        }
    });
    let proxy = prefetching(3, &[]).await;
    let mut failures = Failures::default();
    let media = || -> Vec<String> {
        let hits = origin.hits().into_iter().map(|h| h.target);
        hits.filter(|t| t.ends_with(".ts")).collect()
    };
    for list in ["/one.m3u8", "/many.m3u8"] {
        let before = media().len();
        let links = load(&proxy.link(HLS, &[("d", &origin.url(list))])).await;
        sleep_ms(700).await;
        let early = media().split_off(before);
        failures.check(early.is_empty(), || {
            format!("{list}: loading it fetched {early:?}")
        });
        let before = media().len();
        let request = client().get(&links[0]).header("Range", "bytes=0-3");
        if let Some(answer) = failures.take(list, fetch(request).await) {
            failures.check(answer.status == 206 && answer.body == b"0123", || {
                format!("{list}: first range gives {}", answer.short())
            });
        }
        sleep_ms(700).await;
        let asked = media().split_off(before);
        failures.check(asked.len() == 1, || {
            format!("{list}: playing one range fetched {asked:?}")
        });
    }
    failures.finish();
}

// ===========================================================================
// B4 — a stalled upstream
// ===========================================================================

/// The observable side of "no lock is held across an await": while downloads
/// hang, everything that does not need them is still answered.
#[tokio::test(flavor = "multi_thread")]
async fn guard_b4_a_stalled_upstream_does_not_hold_up_others() {
    let origin = Mock::start(|hit| match hit.path() {
        "/a/s1.ts" | "/a/s2.ts" | "/slow.xml" => ok("late").delay(25_000),
        "/a/list.m3u8" | "/b/list.m3u8" => ok(vod(3)),
        "/fast.xml" => ok(guide("fast")),
        path => ok(body_of(path)),
    });
    let proxy = prefetching(2, &[]).await;
    let list = |name: &str| proxy.link(HLS, &[("d", &origin.url(name))]);
    let a = load(&list("/a/list.m3u8")).await;
    expect_body(&a[0], &body_of("/a/s0.ts")).await.unwrap();
    // One player waits for a hanging segment, one for a hanging guide.
    let stalled: Vec<_> = [
        a[1].clone(),
        proxy.link(EPG, &[("d", &origin.url("/slow.xml"))]),
    ]
    .into_iter()
    .map(|url| tokio::spawn(async move { once(client().get(url)).await.map(|r| r.status) }))
    .collect();
    let mut failures = Failures::default();
    let arrived = wait_until(5.0, || {
        origin.count("/a/s1.ts") > 0 && origin.count("/slow.xml") > 0
    });
    failures.check(arrived.await, || {
        "SETUP: no download is hanging".to_string()
    });

    let quick = |url: String| async move {
        let answer = once(client().get(&url).timeout(Duration::from_secs(8))).await?;
        match answer.status {
            200 => Ok(answer),
            _ => Err(answer.short()),
        }
    };
    failures.take("the stalled list again", quick(list("/a/list.m3u8")).await);
    failures.take("cached segment", quick(a[0].clone()).await);
    if let Some(answer) = failures.take("another list", quick(list("/b/list.m3u8")).await) {
        for (i, link) in plain_lines(&answer.text()).into_iter().enumerate() {
            failures.take(&format!("its segment {i}"), quick(link).await);
        }
    }
    let epg = proxy.link(EPG, &[("d", &origin.url("/fast.xml"))]);
    failures.take("another guide", quick(epg).await);
    for task in stalled {
        task.abort();
    }
    failures.finish();
}

// ===========================================================================
// B5 — manifest and segment details
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn b5_base64_destinations_and_accept_encoding() {
    let origin = Mock::start(|hit| {
        if hit
            .header("accept-encoding")
            .is_some_and(|v| v.contains("gzip"))
        {
            // What a real server does: the player could not read this.
            return ok("compressed").header("Content-Encoding", "gzip");
        }
        match hit.header("x-kind") {
            Some("list") => ok(vod(3)),
            _ => ok(body_of(hit.path())),
        }
    });
    let mut failures = Failures::default();
    let url = tricky_url(&origin.url("/dir/"));
    let path = &resolve(&url, "")[origin.url("").len()..];
    let path = path.split('?').next().unwrap();
    for password in ["", PASSWORD] {
        let proxy = Proxy::start(password).await;
        for (form, text) in base64_forms(&url) {
            for (endpoint, kind) in [(HLS, "list"), ("/proxy/hls/segment.ts", "segment")] {
                let label = format!("{kind}, {form}, password {password:?}");
                let params = [
                    ("d", &*text),
                    ("h_x-kind", kind),
                    ("h_accept-encoding", "gzip"),
                    ("api_password", password),
                ];
                let answer = get(&proxy.link(endpoint, &params)).await;
                let Some(answer) = failures.take(&label, answer) else {
                    continue;
                };
                let good = match kind {
                    "list" => {
                        dest_of(plain_lines(&answer.text()).first().map_or("", |l| l))
                            == origin.url("/dir/s0.ts")
                    }
                    _ => answer.text() == body_of(path),
                };
                failures.check(answer.status == 200 && good, || {
                    format!("{label}: {}", answer.short())
                });
            }
        }
    }
    let asked: Vec<Hit> = origin.hits();
    let asked = asked.iter().filter(|h| {
        h.header("accept-encoding")
            .is_some_and(|v| v.contains("gzip"))
    });
    let asked = asked.count();
    failures.check(asked == 0, || {
        format!("h_accept-encoding was passed on {asked} times")
    });
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b5_head_on_a_segment_downloads_nothing() {
    let body = Arc::new(vec![b'v'; 64 * MIB as usize]);
    let origin = Mock::start(move |_| Reply::shared(200, "video/mp2t", Arc::clone(&body)));
    let proxy = Proxy::start("").await;
    let link = proxy.link("/proxy/hls/segment.ts", &[("d", &origin.url("/s.ts"))]);
    let answer = fetch(client().head(link)).await.unwrap();
    sleep_ms(1000).await;
    assert_eq!(answer.status, 200);
    assert_eq!(answer.header("content-type"), Some("video/mp2t"));
    assert!(answer.body.is_empty());
    let sent = origin.sent_mib();
    assert!(sent <= 8, "HEAD made the proxy download {sent} MiB");
}

#[tokio::test(flavor = "multi_thread")]
async fn b5_segment_content_types() {
    let types: [(&str, &[&str]); 7] = [
        ("ts", &["video/mp2t"]),
        ("vtt", &["text/vtt"]),
        ("aac", &["audio/aac"]),
        ("m4a", &["audio/mp4"]),
        ("m4v", &["video/mp4"]),
        ("m4s", &["video/mp4", "video/iso.segment"]),
        ("mp4", &["video/mp4"]),
    ];
    let origin = Mock::start(move |hit| match hit.path() {
        "/list.m3u8" => {
            let entry =
                |(ext, _): &(&str, _)| format!("#EXTINF:4,\nx.{ext}\n#EXTINF:4,\nnamed.{ext}\n");
            let entries: String = types.iter().map(entry).collect();
            ok(format!(
                "#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXTINF:4,\nfirst.ts\n{entries}#EXT-X-ENDLIST\n"
            ))
        }
        path if path.starts_with("/named") => Reply::new(200, "video/x-mock", body_of(path)),
        path => Reply::new(200, "", body_of(path)),
    });
    let proxy = prefetching(20, &[]).await;
    let mut failures = Failures::default();
    let is = |answer: &Answer, allowed: &[&str]| {
        let got = answer
            .header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        allowed.contains(&got.split(';').next().unwrap().trim())
    };
    // Straight from upstream first, then the same from the prefetch cache.
    for cached in [false, true] {
        let mut links = HashMap::new();
        if cached {
            let list = load(&proxy.link(HLS, &[("d", &origin.url("/list.m3u8"))])).await;
            failures.take("play", expect_body(&list[0], &body_of("/first.ts")).await);
            wait_until(3.0, || origin.count("/named.mp4") > 1).await;
            sleep_ms(200).await;
            links = list.into_iter().map(|l| (dest_of(&l), l)).collect();
        }
        for (ext, allowed) in types {
            for (name, allowed) in [("x", allowed), ("named", &["video/x-mock"])] {
                let dest = origin.url(&format!("/{name}.{ext}"));
                let endpoint = format!("/proxy/hls/segment.{ext}");
                let direct = proxy.link(&endpoint, &[("d", &dest)]);
                let link = links.get(&dest).unwrap_or(&direct);
                let label = format!("{name}.{ext}, prefetched: {cached}");
                let body = body_of(&format!("/{name}.{ext}"));
                if let Some(answer) = failures.take(&label, expect_body(link, &body).await) {
                    failures.check(is(&answer, allowed), || {
                        format!("{label}: Content-Type {:?}", answer.header("content-type"))
                    });
                }
            }
        }
    }
    failures.finish();
}

// ===========================================================================
// B6 — options
// ===========================================================================

const B6_MASTER: &str = r#"#EXTM3U
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="a",NAME="English",DEFAULT=YES,URI="audio.m3u8"
#EXT-X-STREAM-INF:BANDWIDTH=900000,RESOLUTION=854x480,AUDIO="a"
mid.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=5000000,RESOLUTION=1920x1080,AUDIO="a"
high.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=400000,RESOLUTION=640x360,AUDIO="a"
low.m3u8
"#;

/// Six segments of 4 s; key and init segment change before the second one.
fn b6_media(name: &str) -> String {
    let segment = |i: usize| format!("#EXTINF:4.0,\n{name}-{i}.m4s\n");
    format!(
        "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:4\n\
         #EXT-X-START:TIME-OFFSET=5,PRECISE=NO\n\
         #EXT-X-MAP:URI=\"{name}-init-a.mp4\"\n\
         #EXT-X-KEY:METHOD=AES-128,URI=\"{name}-key-a.bin\",IV=0x01\n{}\
         #EXT-X-KEY:METHOD=AES-128,URI=\"{name}-key-b.bin\",IV=0x02\n\
         #EXT-X-MAP:URI=\"{name}-init-b.mp4\"\n{}#EXT-X-ENDLIST\n",
        segment(0),
        (1..6).map(segment).collect::<String>(),
    )
}

fn b6_origin() -> Mock {
    Mock::start(|hit| {
        let name = hit.path().trim_start_matches('/');
        match name.strip_suffix(".m3u8") {
            Some("master") => ok(B6_MASTER),
            Some(track) => ok(b6_media(track)),
            None => ok(body_of(name)).header("Cache-Control", "max-age=60"),
        }
    })
}

/// Walk through `file` with `params`, once as plain link on an open server and
/// once as encrypted link on a server with password.
async fn b6_walks(
    origin: &Mock,
    file: &str,
    params: &[(&str, &str)],
    failures: &mut Failures,
) -> Vec<(String, Walk)> {
    let mut walks = Vec::new();
    let dest = origin.url(file);
    for password in ["", PASSWORD] {
        let proxy = Proxy::start(password).await;
        let start = if password.is_empty() {
            let mut all = vec![("d", dest.as_str())];
            all.extend_from_slice(params);
            proxy.link(HLS, &all)
        } else {
            // The generator has a field of its own for each kind of header option.
            let mut extra = json!({
                "query_params": {}, "response_headers": {}, "propagate_response_headers": {},
            });
            for (name, value) in params {
                if let Some(name) = name.strip_prefix("rp_") {
                    extra["propagate_response_headers"][name] = json!(value);
                } else if let Some(name) = name.strip_prefix("r_") {
                    extra["response_headers"][name] = json!(value);
                } else if *name == "x_headers" {
                    let names: Vec<&str> = value.split(',').map(str::trim).collect();
                    extra["remove_response_headers"] = json!(names);
                } else {
                    extra["query_params"][*name] = json!(value);
                }
            }
            generate(&proxy, password, HLS, &dest, extra).await
        };
        let mut found = Failures::default();
        let walk = walk(&proxy, &start, &mut found).await;
        let label = format!("{file} {params:?}, password {password:?}");
        failures
            .0
            .extend(found.0.into_iter().map(|f| format!("{label}: {f}")));
        walks.push((label, walk));
    }
    walks
}

#[tokio::test(flavor = "multi_thread")]
async fn b6_key_only_proxy_reaches_variants() {
    let origin = b6_origin();
    let mut failures = Failures::default();
    let mut walks = b6_walks(
        &origin,
        "/master.m3u8",
        &[("key_only_proxy", "true")],
        &mut failures,
    )
    .await;
    let proxy = Proxy::start("").await;
    let route = "/proxy/hls/key_proxy/manifest.m3u8";
    let start = proxy.link(route, &[("d", &origin.url("/master.m3u8"))]);
    walks.push((route.to_string(), walk(&proxy, &start, &mut failures).await));
    for (label, walk) in walks {
        let lists = walk.media_playlists();
        failures.check(lists.len() == 4, || {
            format!(
                "{label}: {} of 4 media playlists came through the proxy",
                lists.len()
            )
        });
        for i in 0..6 {
            let segment = origin.url(&format!("/high-{i}.m4s"));
            failures.check(walk.direct.contains(&segment), || {
                format!("{label}: segment {segment} is not listed directly")
            });
        }
        for key in ["high-key-a.bin", "high-key-b.bin"] {
            failures.check(walk.bodies().contains(&body_of(key)), || {
                format!("{label}: {key} did not come through the proxy")
            });
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn guard_b6_force_playlist_proxy_keeps_playback_working() {
    let origin = b6_origin();
    let mut failures = Failures::default();
    let params = [("force_playlist_proxy", "true")];
    for (label, walk) in b6_walks(&origin, "/master.m3u8", &params, &mut failures).await {
        let lists = walk.media_playlists().len();
        failures.check(lists == 4 && walk.direct.is_empty(), || {
            format!(
                "{label}: {lists} of 4 playlists proxied, direct: {:?}",
                walk.direct
            )
        });
        // Four tracks with six segments, two keys and two init segments each.
        failures.check(walk.media.len() == 40, || {
            format!("{label}: {} of 40 media files played", walk.media.len())
        });
    }

    // A channel list whose entry is a playlist without any hint in its name.
    let channels = Mock::start(|hit| match hit.path() {
        "/list.m3u" => ok("#EXTM3U\n#EXTINF:-1,One\nlive/1\n"),
        "/live/1" => ok(vod(2)),
        path => ok(body_of(path)),
    });
    let proxy = Proxy::start("").await;
    let list = channels.url("/list.m3u");
    let start = proxy.link(HLS, &[("d", &list), ("force_playlist_proxy", "true")]);
    let played = walk(&proxy, &start, &mut failures).await;
    let expected = ["/live/s0.ts", "/live/s1.ts"].map(body_of);
    failures.check(played.bodies() == expected, || {
        format!("extensionless channel: played {:?}", played.bodies())
    });
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b6_start_offset_replaces_an_existing_start_tag() {
    let origin = b6_origin();
    let mut failures = Failures::default();
    for file in ["/master.m3u8", "/high.m3u8"] {
        for (label, walk) in
            b6_walks(&origin, file, &[("start_offset", "-18")], &mut failures).await
        {
            failures.check(!walk.media_playlists().is_empty(), || {
                format!("{label}: no playlist")
            });
            for list in walk.media_playlists() {
                let offsets: Vec<f64> = list
                    .lines()
                    .filter_map(|l| l.strip_prefix("#EXT-X-START:"))
                    .filter_map(|attrs| {
                        attrs
                            .split("TIME-OFFSET=")
                            .nth(1)?
                            .split(',')
                            .next()?
                            .parse()
                            .ok()
                    })
                    .collect();
                failures.check(offsets == [-18.0], || {
                    format!("{label}: EXT-X-START offsets are {offsets:?}")
                });
            }
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b6_header_options_reach_variants_and_segments() {
    let origin = b6_origin();
    let params = [
        ("r_x-manifest", "yes"),
        ("rp_x-segment", "yes"),
        ("rp_content-type", "video/mp2t"),
        ("x_headers", "cache-control, x-unknown"),
    ];
    let mut failures = Failures::default();
    for (label, walk) in b6_walks(&origin, "/master.m3u8", &params, &mut failures).await {
        failures.check(walk.playlists.len() == 5, || {
            format!("{label}: {} of 5 playlists", walk.playlists.len())
        });
        let missing = walk
            .playlists
            .iter()
            .filter(|a| a.header("x-manifest") != Some("yes"));
        let missing = missing.count();
        failures.check(missing == 0, || {
            format!("{label}: {missing} playlists lack the r_ header")
        });
        let segments: Vec<_> = walk
            .media
            .iter()
            .filter(|(d, _)| d.ends_with(".m4s"))
            .collect();
        failures.check(segments.len() == 24, || {
            format!("{label}: {} segments", segments.len())
        });
        for (name, value) in [
            ("x-segment", Some("yes")),
            ("content-type", Some("video/mp2t")),
            ("cache-control", None),
        ] {
            let wrong = segments
                .iter()
                .filter(|(_, a)| a.header(name) != value)
                .count();
            failures.check(wrong == 0, || {
                format!("{label}: {name} should be {value:?}, wrong on {wrong} segments")
            });
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b6_resolution_options_select_one_variant() {
    let origin = b6_origin();
    let mut failures = Failures::default();
    for (name, value, expected) in [
        ("max_res", "true", "high"),
        ("resolution", "1080p", "high"),
        ("resolution", "2160p", "high"),
        ("resolution", "720p", "mid"),
        ("resolution", "360p", "low"),
    ] {
        for (label, walk) in
            b6_walks(&origin, "/master.m3u8", &[(name, value)], &mut failures).await
        {
            let tracks: HashSet<String> = walk
                .media
                .iter()
                .filter_map(|(d, _)| Some(d.rsplit('/').next()?.split('-').next()?.to_string()))
                .filter(|track| track != "audio")
                .collect();
            failures.check(tracks == HashSet::from([expected.to_string()]), || {
                format!("{label}: expected only {expected:?}, got {tracks:?}")
            });
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b6_key_url_replaces_the_key() {
    let origin = b6_origin();
    let own_key = origin.url("/own-key.bin?id=1&x=2");
    let mut failures = Failures::default();
    for (label, walk) in b6_walks(
        &origin,
        "/master.m3u8",
        &[("key_url", &own_key)],
        &mut failures,
    )
    .await
    {
        failures.check(walk.bodies().contains(&body_of("own-key.bin")), || {
            format!("{label}: the given key is not used")
        });
        let old = walk
            .media
            .iter()
            .filter(|(d, _)| d.contains("-key-"))
            .count();
        failures.check(old == 0, || {
            format!("{label}: {old} original keys still listed")
        });
        let segments = walk
            .media
            .iter()
            .filter(|(d, _)| d.ends_with(".m4s"))
            .count();
        failures.check(segments == 24, || {
            format!("{label}: {segments} of 24 segments")
        });
    }
    failures.finish();
}

/// What a player needs for each segment: (segment, key, init segment, whether a
/// discontinuity was announced right before it).
fn timeline(playlist: &str, base: &str) -> Vec<(String, String, String, bool)> {
    let real = |uri: &str| resolve(base, &dest_of(uri));
    let (mut key, mut map, mut discontinuity) = (String::new(), String::new(), false);
    let mut out = Vec::new();
    for line in playlist.lines().map(str::trim) {
        if line.starts_with("#EXT-X-KEY:") {
            key = uri_attr(line).map(real).unwrap_or_default();
        } else if line.starts_with("#EXT-X-MAP:") {
            map = uri_attr(line).map(real).unwrap_or_default();
        } else if line == "#EXT-X-DISCONTINUITY" {
            discontinuity = true;
        } else if !line.is_empty() && !line.starts_with('#') {
            out.push((
                real(line),
                key.clone(),
                map.clone(),
                std::mem::take(&mut discontinuity),
            ));
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn b6_skip_keeps_keys_and_marks_the_gap() {
    let origin = b6_origin();
    let base = origin.url("/high.m3u8");
    let all = timeline(&b6_media("high"), &base);
    let mut failures = Failures::default();
    // Seconds, "start-end" pairs; every segment lasts four.
    for (skip, kept) in [
        ("0-8", vec![2, 3, 4, 5]),
        ("8.0-12.0", vec![0, 1, 3, 4, 5]),
        ("0-8,16-20", vec![2, 3, 5]),
        ("20-24", vec![0, 1, 2, 3, 4]),
    ] {
        for file in ["/high.m3u8", "/master.m3u8"] {
            for (label, walk) in b6_walks(&origin, file, &[("skip", skip)], &mut failures).await {
                let lists = walk.media_playlists();
                let Some(list) = lists.iter().find(|l| {
                    plain_lines(l)
                        .iter()
                        .any(|link| dest_of(link).contains("/high-"))
                }) else {
                    failures.0.push(format!("{label}: no playlist"));
                    continue;
                };
                let got = timeline(list, &base);
                let strip =
                    |t: &(String, String, String, bool)| (t.0.clone(), t.1.clone(), t.2.clone());
                let expected: Vec<_> = kept.iter().map(|&i| strip(&all[i])).collect();
                if got.iter().map(strip).collect::<Vec<_>>() != expected {
                    let short: Vec<_> = got
                        .iter()
                        .map(|t| (&t.0[base.len() - 9..], &t.1, &t.2))
                        .collect();
                    failures.0.push(format!(
                        "{label}: expected segments {kept:?}, got {short:?}"
                    ));
                    continue;
                }
                for (n, pair) in kept.windows(2).enumerate() {
                    let gap = pair[1] != pair[0] + 1;
                    failures.check(got[n + 1].3 == gap, || {
                        format!(
                            "{label}: discontinuity before segment {}: {}",
                            pair[1], !gap
                        )
                    });
                }
            }
        }
    }
    failures.finish();
}

// ===========================================================================
// B7 / B8 — playlist builder
// ===========================================================================

/// (name, link) of every channel.
fn channels(playlist: &str) -> Vec<(String, String)> {
    let mut name = String::new();
    let mut out = Vec::new();
    for line in playlist.lines().map(str::trim) {
        if line.starts_with("#EXTINF:") {
            name = line.rsplit(',').next().unwrap().to_string();
        } else if !line.is_empty() && !line.starts_with('#') {
            out.push((std::mem::take(&mut name), line.to_string()));
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn b7_playlist_merges_sorts_and_leaves_urls_alone() {
    let origin = Mock::start(|hit| {
        let host = hit.header("host").unwrap();
        let entry = |name: &str| {
            let file = name.to_lowercase();
            format!("#EXTINF:-1 group-title=\"G\",{name}\n#EXTVLCOPT:http-user-agent=UA-{name}\nhttp://{host}/{file}.ts\n")
        };
        match hit.path() {
            "/one.m3u" => ok(format!(
                "#EXTM3U\n{}{}{}",
                entry("Delta"),
                entry("Alpha"),
                entry("Charlie")
            )),
            "/two.m3u" if hit.target == "/two.m3u?user=u&type=m3u" => {
                ok(format!("#EXTM3U\n{}{}", entry("Zulu"), entry("Bravo")))
            }
            "/two.m3u" => status(404),
            path => {
                let name = path.trim_start_matches('/').trim_end_matches(".ts");
                let ua = hit.header("user-agent").unwrap_or("").to_lowercase();
                ok(if ua == format!("ua-{name}") {
                    body_of(name)
                } else {
                    format!("wrong UA {ua}")
                })
            }
        }
    });
    let one = origin.url("/one.m3u");
    let two = origin.url("/two.m3u?user=u&type=m3u");
    let (one_enc, two_enc) = (enc(&one), enc(&two));
    let mut failures = Failures::default();
    for password in ["", PASSWORD] {
        let proxy = Proxy::start(password).await;
        for (d, names, direct) in [
            (one.clone(), "Delta Alpha Charlie", ""),
            (
                format!("{one};{two_enc}"),
                "Delta Alpha Charlie Zulu Bravo",
                "",
            ),
            (
                format!("{two_enc};{one_enc}"),
                "Zulu Bravo Delta Alpha Charlie",
                "",
            ),
            (
                enc(&format!("sort:{one};{two}")),
                "Alpha Charlie Delta Zulu Bravo",
                "",
            ),
            (
                format!("sort:{one_enc};sort:{two_enc}"),
                "Alpha Charlie Delta Bravo Zulu",
                "",
            ),
            (
                format!("no_proxy:{one};{two_enc}"),
                "Delta Alpha Charlie Zulu Bravo",
                "Delta Alpha Charlie",
            ),
            (
                format!("{one};sort:no_proxy:{two_enc}"),
                "Delta Alpha Charlie Bravo Zulu",
                "Bravo Zulu",
            ),
        ] {
            let label = format!("d={d:.60}…, password {password:?}");
            let link = proxy.url(&format!(
                "/playlist/playlist?d={d}&api_password={}",
                enc(password)
            ));
            let Some(answer) = failures.take(&label, get(&link).await) else {
                continue;
            };
            let text = answer.text();
            let found = channels(&text);
            let order: Vec<&str> = found.iter().map(|(n, _)| n.as_str()).collect();
            if answer.status != 200 || order.join(" ") != names {
                failures.0.push(format!(
                    "{label}: expected {names:?}, got {order:?}: {}",
                    answer.short()
                ));
                continue;
            }
            let headers = text.matches("#EXTM3U").count();
            failures.check(headers == 1 && text.starts_with("#EXTM3U"), || {
                format!("{label}: {headers} #EXTM3U lines")
            });
            for (name, link) in found {
                let own = origin.url(&format!("/{}.ts", name.to_lowercase()));
                if direct.split(' ').any(|n| n == name) {
                    failures.check(link == own, || {
                        format!("{label}: {name} was changed to {link}")
                    });
                } else {
                    failures.check(link.starts_with(&proxy.url("/")), || {
                        format!("{label}: {name} is not proxied: {link}")
                    });
                    let body = body_of(&name.to_lowercase());
                    failures.take(&format!("{label}: {name}"), expect_body(&link, &body).await);
                }
            }
        }
        if !password.is_empty() {
            let before = origin.hits().len();
            let answer = get(&proxy.url(&format!("/playlist/playlist?d={one}")))
                .await
                .unwrap();
            failures.check(
                answer.status == 401 && origin.hits().len() == before,
                || format!("without password: {}", answer.short()),
            );
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b7_builder_accepts_url_or_d_or_an_encrypted_destination() {
    let origin = Mock::start(|hit| match hit.path() {
        "/list.m3u" => ok(format!(
            "#EXTM3U\n#EXTINF:-1,One\nhttp://{}/one.ts\n",
            hit.header("host").unwrap()
        )),
        _ => ok("one"),
    });
    let list = origin.url("/list.m3u");
    let proxy = Proxy::start(PASSWORD).await;
    let mut failures = Failures::default();
    for (label, link) in [
        (
            "url",
            proxy.link(
                "/playlist/builder",
                &[("url", &list), ("api_password", PASSWORD)],
            ),
        ),
        (
            "d",
            proxy.link(
                "/playlist/builder",
                &[("d", &list), ("api_password", PASSWORD)],
            ),
        ),
        (
            "encrypted link",
            generate(&proxy, PASSWORD, "/playlist/builder", &list, json!({})).await,
        ),
    ] {
        let mut found = Failures::default();
        let played = walk(&proxy, &link, &mut found).await;
        failures
            .0
            .extend(found.0.into_iter().map(|f| format!("{label}: {f}")));
        failures.check(played.bodies() == ["one"], || {
            format!("{label}: channel does not play: {:?}", played.bodies())
        });
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b8_builder_understands_licences_and_keeps_headers_apart() {
    const KID: &str = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0";
    const KEY: &str = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf";
    let origin = Mock::start(|hit| {
        let host = hit.header("host").unwrap();
        if hit.path() != "/list.m3u" {
            return ok("TS");
        }
        ok(format!(
            "#EXTM3U\n\
             #EXTINF:-1,ClearKey\n\
             #KODIPROP:inputstream.adaptive.manifest_type=mpd\n\
             #KODIPROP:inputstream.adaptive.license_type=clearkey\n\
             #KODIPROP:inputstream.adaptive.license_key={KID}:{KEY}\n\
             http://{host}/drm.mpd\n\
             #EXTINF:-1,Clear\nhttp://{host}/clear.mpd\n\
             #EXTINF:-1,Widevine\n\
             #KODIPROP:inputstream.adaptive.license_type=com.widevine.alpha\n\
             #KODIPROP:inputstream.adaptive.license_key=http://license.example/\n\
             http://{host}/widevine.mpd\n\
             #EXTINF:-1,Headers\n\
             #EXTVLCOPT:http-referrer=http://ref.example/page\n\
             #EXTVLCOPT:http-user-agent=Player/1\n\
             http://{host}/headers.ts\n\
             #EXTINF:-1,After headers\nhttp://{host}/after-headers.ts\n\
             #EXTINF:-1,Other protocol\n\
             #EXTVLCOPT:http-user-agent=Player/2\n\
             #EXTHTTP:{{\"X-Token\":\"secret\"}}\n\
             rtmp://{host}/live\n\
             #EXTINF:-1,After other protocol\nhttp://{host}/after-rtmp.ts\n\
             #EXTINF:-1,No proxying needed\n\
             #EXTVLCOPT:http-user-agent=Player/3\n\
             http://stream.pluto.tv/x.ts\n\
             #EXTINF:-1,Last\nhttp://{host}/last.ts\n"
        ))
    });
    let proxy = Proxy::start("").await;
    let answer = get(&proxy.link("/playlist/builder", &[("url", &origin.url("/list.m3u"))])).await;
    let links: HashMap<String, String> = channels(&answer.unwrap().text()).into_iter().collect();
    let mut failures = Failures::default();
    for (name, kid, key) in [
        ("ClearKey", Some(KID), Some(KEY)),
        ("Clear", None, None),
        ("Widevine", None, None),
    ] {
        let link = &links[name];
        let got = (query_param(link, "key_id"), query_param(link, "key"));
        failures.check(
            got == (kid.map(String::from), key.map(String::from)),
            || format!("{name}: key_id and key are {got:?}"),
        );
    }
    for (name, path, referer, player) in [
        (
            "Headers",
            "/headers.ts",
            Some("http://ref.example/page"),
            Some("Player/1"),
        ),
        ("After headers", "/after-headers.ts", None, None),
        ("After other protocol", "/after-rtmp.ts", None, None),
        ("Last", "/last.ts", None, None),
    ] {
        failures.take(name, expect_body(&links[name], "TS").await);
        let hits = origin.hits();
        let Some(hit) = hits.iter().find(|h| h.path() == path) else {
            continue;
        };
        let agent = hit
            .header("user-agent")
            .filter(|ua| ua.starts_with("Player/"));
        let got = (hit.header("referer"), agent, hit.header("x-token"));
        failures.check(got == (referer, player, None), || {
            format!("{name}: upstream got Referer, User-Agent, X-Token {got:?}")
        });
        failures.check(hit.header("referrer").is_none(), || {
            format!("{name}: upstream got a header called \"referrer\"")
        });
    }
    failures.check(links["Other protocol"].starts_with("rtmp://"), || {
        format!("rtmp link became {}", links["Other protocol"])
    });
    failures.finish();
}

// ===========================================================================
// B9 — EPG
// ===========================================================================

const EPG: &str = "/proxy/epg";

fn guide(content: &str) -> String {
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<tv><!-- {content} --></tv>\n")
}

/// Smallest valid gzip file: one stored block per 65535 bytes.
fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    let chunks: Vec<&[u8]> = data.chunks(65535).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        let len = chunk.len() as u16;
        out.push(u8::from(i + 1 == chunks.len()));
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    out.extend_from_slice(&(!crc).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn b9_epg_cache_keeps_credentials_apart() {
    let origin = Mock::start(|hit| {
        let who = hit
            .header("authorization")
            .or(hit.header("cookie"))
            .unwrap_or("nobody");
        ok(guide(who))
    });
    let proxy = Proxy::start("").await;
    let url = origin.url("/guide.xml");
    let mut failures = Failures::default();
    let own = url.replace("http://", "http://user:pass@");
    // Similar on purpose: a shortened hash must not mix them up.
    let callers: [EpgCaller; 6] = [
        (&url, &[], "nobody"),
        (
            &url,
            &[("h_authorization", "Bearer 0123456789abcdef-user-1")],
            "Bearer 0123456789abcdef-user-1",
        ),
        (
            &url,
            &[("h_authorization", "Bearer 0123456789abcdef-user-2")],
            "Bearer 0123456789abcdef-user-2",
        ),
        (&url, &[("h_cookie", "session=1")], "session=1"),
        (&url, &[("h_cookie", "session=2")], "session=2"),
        (&own, &[], "Basic dXNlcjpwYXNz"),
    ];
    for round in ["MISS", "HIT"] {
        for (dest, headers, expected) in callers {
            let mut params = vec![("d", dest)];
            params.extend_from_slice(headers);
            let answer = expect_body(&proxy.link(EPG, &params), &guide(expected)).await;
            if let Some(answer) = failures.take(expected, answer) {
                failures.check(answer.header("x-epg-cache") == Some(round), || {
                    format!(
                        "{expected}: {:?} instead of {round}",
                        answer.header("x-epg-cache")
                    )
                });
            }
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b9_epg_honours_cache_ttl_per_request() {
    let origin = Mock::start(|_| ok(guide("x")));
    let long = Proxy::start("").await;
    let short = Proxy::start_with("", &[("APP__EPG__CACHE_TTL", "1")]).await;
    let none = Proxy::start_with("", &[("APP__EPG__CACHE_TTL", "0")]).await;
    let mut failures = Failures::default();
    let state = |proxy: &Proxy, path: &str, ttl: &str| {
        let dest = origin.url(path);
        let mut params = vec![("d", dest.as_str())];
        if !ttl.is_empty() {
            params.push(("cache_ttl", ttl));
        }
        let link = proxy.link(EPG, &params);
        async move {
            let answer = expect_body(&link, &guide("x")).await?;
            Ok::<_, String>(answer.header("x-epg-cache").unwrap_or("").to_string())
        }
    };
    // Server, resource, cache_ttl, expected; in this order.
    let first = [
        (&long, "/zero", "0", "MISS"),
        (&long, "/zero", "0", "MISS"),
        (&long, "/zero", "", "MISS"),
        (&long, "/zero", "", "HIT"),
        (&long, "/zero", "0", "MISS"),
        (&long, "/short", "2", "MISS"),
        (&long, "/default", "", "MISS"),
        (&short, "/long", "60", "MISS"),
        (&short, "/default", "", "MISS"),
        (&none, "/default", "", "MISS"),
        (&none, "/default", "", "MISS"),
    ];
    let later = [
        (&long, "/short", "2", "MISS"),
        (&long, "/default", "", "HIT"),
        (&short, "/long", "60", "HIT"),
        (&short, "/default", "", "MISS"),
    ];
    for (when, steps) in [("at once", &first[..]), ("3 s later", &later[..])] {
        for (proxy, path, ttl, expected) in steps {
            let which = [("3600", &long), ("1", &short), ("0", &none)];
            let global = which.iter().find(|(_, p)| p.addr == proxy.addr).unwrap().0;
            let label = format!("{when}: server ttl {global}, {path}, cache_ttl={ttl:?}");
            if let Some(got) = failures.take(&label, state(proxy, path, ttl).await) {
                failures.check(got == *expected, || {
                    format!("{label}: {got} instead of {expected}")
                });
            }
        }
        if when == "at once" {
            sleep_ms(3000).await;
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b9_epg_unpacks_gzip_and_caches_only_guides() {
    let plain = guide(&"entry ".repeat(20_000));
    let packed = gzip(plain.as_bytes());
    let calls = Arc::new(AtomicUsize::new(0));
    let origin = Mock::start(move |hit| match hit.path() {
        "/guide.xml.gz" => Reply::new(200, "application/gzip", packed.clone()),
        "/encoded.xml" => {
            Reply::new(200, "application/xml", packed.clone()).header("Content-Encoding", "gzip")
        }
        // An error page first, the guide afterwards.
        _ => match calls.fetch_add(1, Ordering::SeqCst) {
            0 => Reply::new(
                200,
                "text/html",
                "<html><body>Try again later</body></html>",
            ),
            _ => ok(guide("back")),
        },
    });
    let proxy = Proxy::start("").await;
    let mut failures = Failures::default();
    for path in ["/guide.xml.gz", "/encoded.xml"] {
        for round in ["first", "second"] {
            let label = format!("{path}, {round} request");
            let answer = get(&proxy.link(EPG, &[("d", &origin.url(path))])).await;
            if let Some(answer) = failures.take(&label, answer) {
                failures.check(
                    answer.status == 200 && answer.body == plain.as_bytes(),
                    || {
                        format!(
                            "{label}: not the unpacked guide ({} bytes)",
                            answer.body.len()
                        )
                    },
                );
                let encoding = answer.header("content-encoding");
                failures.check(encoding.is_none(), || {
                    format!("{label}: labelled {encoding:?}")
                });
            }
        }
    }
    let link = proxy.link(EPG, &[("d", &origin.url("/flaky.xml"))]);
    failures.take("error page", get(&link).await);
    failures.take(
        "after an error page",
        expect_body(&link, &guide("back")).await,
    );
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn b9_epg_cached_bytes_are_bounded() {
    let body = Arc::new(guide(&"x".repeat(10 * MIB as usize)).into_bytes());
    let size = body.len();
    let origin = Mock::start(move |_| Reply::shared(200, "text/xml", Arc::clone(&body)));
    let proxy = Proxy::start("").await;
    let before = proxy.rss_mib();
    for n in 0..48 {
        let link = proxy.link(EPG, &[("d", &origin.url(&format!("/{n}.xml")))]);
        let answer = get(&link).await.unwrap();
        assert_eq!((answer.status, answer.body.len()), (200, size), "guide {n}");
    }
    let growth = proxy.rss_mib().saturating_sub(before);
    assert!(
        growth <= 320,
        "480 MiB of guides made memory grow by {growth} MiB"
    );
}

// ===========================================================================
// E1 — Xtream
// ===========================================================================

/// Echoes the path it was asked for, so the client sees where it ended up.
fn panel() -> Mock {
    Mock::start(|hit| {
        let path = hit.path();
        let host = hit.header("host").unwrap();
        match path.rsplit('/').next().unwrap() {
            "player_api.php" => ok(json!([
                {"stream_id": 77, "direct_source": format!("http://{host}/hls/tok123/77.m3u8")},
                {"stream_id": 78, "direct_source": format!("http://{host}/hls/tok123/78_5.ts")},
            ])
            .to_string()),
            "404.mp4" => status(404),
            "403.mp4" => status(403),
            "429.mp4" => status(429).header("Retry-After", "17"),
            "401.mp4" => status(401),
            "500.mp4" => status(500),
            name if name.ends_with(".m3u8") => {
                ok("#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXTINF:4,\nmedia.ts\n")
            }
            _ => ok(body_of(path)),
        }
    })
}

fn packed_user(panel: &Mock, password: &str) -> String {
    let mut text = format!("http://{}:{XC_USER}", panel.addr);
    if !password.is_empty() {
        text.push_str(&format!(":{password}"));
    }
    URL_SAFE_NO_PAD.encode(text)
}

/// Request a link like a player, following redirects.
async fn follow(url: &str, method: reqwest::Method) -> Result<Answer, String> {
    let mut url = url.to_string();
    for _ in 0..5 {
        let answer = fetch(client().request(method.clone(), &url)).await?;
        match (answer.status, answer.header("location")) {
            (300..=399, Some(location)) => url = resolve(&url, location),
            _ => return Ok(answer),
        }
    }
    Err("too many redirects".to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn e1_xtream_paths_reach_the_right_upstream_path() {
    let panel = panel();
    let mut failures = Failures::default();
    for password in ["", PASSWORD] {
        let proxy = Proxy::start(password).await;
        let user = packed_user(&panel, password);
        // `U` stands for the username, packed towards the proxy.
        for path in [
            "/series/U/P/42.mkv",
            "/series/U/P/42",
            "/live/U/P/42",
            "/live/U/P/42.ts",
            "/live/U/P/42.m3u8",
            "/movie/U/P/42",
            "/movie/U/P/42.mp4",
            "/U/P/42",
            "/U/P/42.ts",
            "/U/P/42.m3u8",
            "/timeshift/U/P/60/2024-01-01:20-00/42.ts",
            "/timeshift/U/P/60/2024-01-01:20-00/42.m3u8",
            "/streaming/timeshift.php?username=U&password=P&stream=42&start=2024-01-01:20-00&duration=60",
        ] {
            let expected = path.replace('U', XC_USER).replace('P', XC_PASS);
            for method in [reqwest::Method::GET, reqwest::Method::HEAD] {
                let label = format!("{method} {path}, password {password:?}");
                let start = panel.hits().len();
                let link = proxy.url(&path.replace('U', &user).replace('P', XC_PASS));
                let Some(answer) = failures.take(&label, follow(&link, method).await) else {
                    continue;
                };
                // A playlist's segment may still be prefetched after the GET before this one.
                let seen: Vec<String> = panel.hits()[start..].iter().map(|h| h.target.clone())
                    .filter(|target| !target.ends_with("/media.ts")).collect();
                let same = |target: &String| {
                    // The order of query parameters does not matter.
                    let parts = |t: &str| t.split(['?', '&']).map(|p| {
                        urlencoding::decode(p).unwrap().into_owned()
                    }).collect::<HashSet<_>>();
                    parts(target) == parts(&expected)
                };
                failures.check(answer.status == 200 && seen.first().is_some_and(same), || {
                    format!("{label}: {}, upstream saw {seen:?}", answer.status)
                });
            }
        }

        // Nobody gets through without the server's password.
        if !password.is_empty() {
            let stranger = packed_user(&panel, "");
            let start = panel.hits().len();
            for path in [
                "/series/U/P/1.mkv",
                "/live/U/P/1",
                "/U/P/1.ts",
                "/timeshift/U/P/60/x/1.ts",
            ] {
                let link = proxy.url(&path.replace('U', &stranger).replace('P', XC_PASS));
                let status = get(&link).await.unwrap().status;
                failures.check(matches!(status, 401 | 403), || {
                    format!("{path} without server password: {status}")
                });
            }
            failures.check(panel.hits().len() == start, || {
                "upstream was asked".to_string()
            });
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn e1_hls_links_given_by_the_panel_work() {
    let panel = panel();
    let mut failures = Failures::default();
    for password in ["", PASSWORD] {
        let proxy = Proxy::start(password).await;
        let user = packed_user(&panel, password);
        let params = [
            ("username", &*user),
            ("password", XC_PASS),
            ("action", "get_live_streams"),
        ];
        // Panel and proxy share 127.0.0.1 here, which never happens for real;
        // a public name for the proxy keeps their addresses apart.
        let request = client()
            .get(proxy.link("/player_api.php", &params))
            .header("X-Forwarded-Host", "player.example");
        let json: Value = serde_json::from_slice(&fetch(request).await.unwrap().body).unwrap();
        for (i, path) in ["/hls/tok123/77.m3u8", "/hls/tok123/78_5.ts"]
            .iter()
            .enumerate()
        {
            let label = format!("{path}, password {password:?}");
            let link = json[i]["direct_source"].as_str().unwrap();
            if !link.starts_with("http://player.example/") {
                failures
                    .0
                    .push(format!("{label}: does not lead to the proxy: {link}"));
                continue;
            }
            let start = panel.hits().len();
            let link = link.replace("http://player.example", &proxy.url(""));
            let Some(answer) = failures.take(&label, follow(&link, reqwest::Method::GET).await)
            else {
                continue;
            };
            // The first link's playlist may still be prefetching its segment.
            let seen: Vec<String> = panel.hits()[start..]
                .iter()
                .map(|h| h.target.clone())
                .filter(|target| !target.ends_with("/media.ts"))
                .collect();
            failures.check(
                answer.status == 200 && seen.first().is_some_and(|t| t == path),
                || format!("{label}: {}, upstream saw {seen:?}", answer.short()),
            );
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn e1_xtream_statuses_ranges_and_head_follow_a7() {
    let panel = panel();
    let proxy = Proxy::start("").await;
    let user = packed_user(&panel, "");
    let mut failures = Failures::default();
    for (upstream, expected) in [(404, 404), (403, 403), (429, 429), (401, 502), (500, 502)] {
        let link = proxy.url(&format!("/movie/{user}/{XC_PASS}/{upstream}.mp4"));
        let request = client().get(&link);
        let answer = if expected == 502 {
            once(request).await
        } else {
            fetch(request).await
        };
        let answer = answer.unwrap();
        failures.check(answer.status == expected, || {
            format!(
                "upstream {upstream}: expected {expected}, got {}",
                answer.short()
            )
        });
        failures.check(
            upstream != 429 || answer.header("retry-after") == Some("17"),
            || "429 without Retry-After".to_string(),
        );
    }
    let body = body_of(&format!("/series/{XC_USER}/{XC_PASS}/42.mkv"));
    let link = proxy.url(&format!("/series/{user}/{XC_PASS}/42.mkv"));
    let part = fetch(client().get(&link).header("Range", "bytes=2-6"))
        .await
        .unwrap();
    failures.check(
        part.status == 206 && part.body == body.as_bytes()[2..7],
        || format!("range request: {}", part.short()),
    );
    let head = fetch(client().head(&link)).await.unwrap();
    let length = body.len().to_string();
    failures.check(
        head.status == 200
            && head.header("content-length") == Some(&length)
            && head.body.is_empty(),
        || format!("HEAD: {} {:?}", head.status, head.header("content-length")),
    );
    failures.finish();
}

// ===========================================================================
// Guards
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn guard_ordinary_playback_and_encrypted_links() {
    let origin = Mock::start(|hit| match hit.path() {
        "/master.m3u8" => {
            ok("#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1000,RESOLUTION=640x360\nlist.m3u8\n")
        }
        "/list.m3u8" => ok(vod(3)),
        path => ok(body_of(path)),
    });
    let expected = ["/s0.ts", "/s1.ts", "/s2.ts"].map(body_of);
    let master = origin.url("/master.m3u8");
    let mut failures = Failures::default();

    let open = Proxy::start("").await;
    let played = walk(&open, &open.link(HLS, &[("d", &master)]), &mut failures).await;
    failures.check(played.bodies() == expected, || {
        "no-password playback".to_string()
    });

    let locked = Proxy::start(PASSWORD).await;
    let link = locked.link(HLS, &[("d", &master), ("api_password", PASSWORD)]);
    let played = walk(&locked, &link, &mut failures).await;
    failures.check(played.bodies() == expected, || {
        "playback with password".to_string()
    });
    let refused = get(&locked.link(HLS, &[("d", &master)]))
        .await
        .unwrap()
        .status;
    failures.check(refused == 401, || format!("without password: {refused}"));

    for (name, restriction, allowed) in [
        (
            "exp and ip",
            json!({"expiration": 3600, "ip": "127.0.0.1"}),
            true,
        ),
        ("other ip", json!({"ip": "203.0.113.77"}), false),
        ("expired", json!({"expiration": 0}), false),
    ] {
        let link = generate(&locked, PASSWORD, HLS, &master, restriction).await;
        if allowed {
            let played = walk(&locked, &link, &mut failures).await;
            failures.check(played.bodies() == expected, || {
                format!("{name}: does not play")
            });
        } else {
            // Expiry has a resolution of one second.
            sleep_ms(2100).await;
            let status = get(&link).await.unwrap().status;
            failures.check(status == 401, || format!("{name}: {status} instead of 401"));
        }
    }
    failures.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn guard_warp_is_off_by_default() {
    let origin = Mock::start(|_| ok("direct"));
    let proxy = Proxy::start(PASSWORD).await;
    assert_eq!(get(&proxy.url("/warp/status")).await.unwrap().status, 401);
    let answer = get(&proxy.link("/warp/status", &[("api_password", PASSWORD)]))
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&answer.body).unwrap();
    assert_eq!(
        (&json["enabled"], &json["state"]),
        (&json!(false), &json!("disabled"))
    );
    let link = proxy.link(
        STREAM,
        &[("d", &origin.url("/x")), ("api_password", PASSWORD)],
    );
    expect_body(&link, "direct").await.unwrap();
}
