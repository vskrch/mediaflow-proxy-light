//! Black-box acceptance tests for the "fix first" bugs.
//!
//! Every HTTP test starts the real binary (own process, ephemeral port) and
//! points it at a mock upstream living inside the test process, so nothing
//! here touches the network.
//!
//! Run:  cargo test --test fix_first_regression

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use futures::StreamExt;
use mediaflow_proxy_light::auth::encryption::{EncryptionHandler, ProxyData};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Contains characters that need percent-encoding, so escaped leaks are caught.
const PASSWORD: &str = "s3cret+Pw/42&x";
const KID_HEX: &str = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0";
const KEY_HEX: &str = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf";
const REFERER: &str = "http://referer.example/page";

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
    /// Sends `first`, then `chunk` every `interval` until the peer goes away.
    /// `length` is the advertised content-length, if any.
    Endless {
        content_type: &'static str,
        length: Option<u64>,
        first: Vec<u8>,
        chunk: Vec<u8>,
        interval: Duration,
    },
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

    /// Upstream answering every path with the same small body.
    fn constant(body: &'static [u8]) -> Self {
        Self::start(move |_| ok(body))
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
    fn hits(&self) -> Vec<Hit> {
        self.hits.lock().unwrap().clone()
    }
    fn take_hits(&self) -> Vec<Hit> {
        std::mem::take(&mut *self.hits.lock().unwrap())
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
            Reply::Endless {
                content_type,
                length,
                first,
                chunk,
                interval,
            } => {
                let length = length
                    .map(|l| format!("Content-Length: {l}\r\n"))
                    .unwrap_or_default();
                write!(
                    conn,
                    "HTTP/1.1 200 Mock\r\nContent-Type: {content_type}\r\n{length}\
                     Connection: close\r\n\r\n"
                )?;
                if is_head {
                    return Ok(());
                }
                conn.write_all(&first)?;
                loop {
                    conn.write_all(&chunk)?;
                    std::thread::sleep(interval);
                }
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
        Self::start_with(password, &[]).await
    }

    async fn start_with(password: &str, extra_env: &[(&str, &str)]) -> Self {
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
                .envs(extra_env.iter().copied())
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

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

/// Status + body; a dropped connection or timeout becomes `Err`.
async fn get(url: &str) -> Result<(u16, Vec<u8>), String> {
    let resp = client()
        .get(url)
        .send()
        .await
        .map_err(|e| format!("{e:?}"))?;
    let status = resp.status().as_u16();
    let body = resp.bytes().await.map_err(|e| format!("body: {e:?}"))?;
    Ok((status, body.to_vec()))
}

/// Send bytes verbatim (no client-side URL normalisation), read to EOF.
async fn raw(addr: SocketAddr, request: String) -> Result<Vec<u8>, String> {
    tokio::time::timeout(Duration::from_secs(6), async {
        let mut s = tokio::net::TcpStream::connect(addr).await?;
        s.write_all(request.as_bytes()).await?;
        let mut out = Vec::new();
        s.read_to_end(&mut out).await?;
        Ok::<_, std::io::Error>(out)
    })
    .await
    .map_err(|_| "no complete response within 6 s".to_string())?
    .map_err(|e| e.to_string())
}

async fn raw_status(addr: SocketAddr, method: &str, target: &str) -> Result<u16, String> {
    let request =
        format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    let out = raw(addr, request).await?;
    String::from_utf8_lossy(&out)
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "no HTTP status line (connection dropped)".to_string())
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

async fn generate_link(
    proxy: &Proxy,
    endpoint: &str,
    destination: &str,
    query_params: serde_json::Value,
    expiration: Option<u64>,
    ip: Option<&str>,
) -> String {
    let resp = client()
        .post(proxy.url("/generate_url"))
        .json(&serde_json::json!({
            "mediaflow_proxy_url": proxy.url(""),
            "endpoint": endpoint,
            "destination_url": destination,
            "query_params": query_params,
            "request_headers": {"referer": REFERER},
            "expiration": expiration,
            "ip": ip,
            "api_password": PASSWORD,
        }))
        .send()
        .await
        .expect("POST /generate_url");
    assert_eq!(resp.status(), 200, "POST /generate_url");
    let body: serde_json::Value = resp.json().await.unwrap();
    let url = body["url"].as_str().expect("url in response").to_string();
    assert!(
        token_of(&url).is_some(),
        "SETUP: link is not encrypted: {url}"
    );
    url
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
// MP4 / DASH fixtures
// ===========================================================================

fn mp4_box(tag: &[u8; 4], parts: &[&[u8]]) -> Vec<u8> {
    let payload = parts.concat();
    let mut out = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
    out.extend_from_slice(tag);
    out.extend(payload);
    out
}

/// A box declaring a 64-bit size of u64::MAX.
fn huge_box(tag: &[u8; 4]) -> Vec<u8> {
    let mut out = 1u32.to_be_bytes().to_vec();
    out.extend_from_slice(tag);
    out.extend_from_slice(&u64::MAX.to_be_bytes());
    out.extend_from_slice(&[0u8; 16]);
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

fn init_segment() -> Vec<u8> {
    init_segment_with(b"cenc", 8, &tkhd())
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

const VOD_MPD: &str = r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" mediaPresentationDuration="PT8S">
 <Period>
  <AdaptationSet id="1" mimeType="video/mp4">
   <SegmentTemplate initialization="init-$RepresentationID$.mp4" media="seg-$RepresentationID$-$Number$.m4s" startNumber="1" timescale="1" duration="4"/>
   <Representation id="v" bandwidth="1000000" width="1280" height="720" codecs="avc1.64001f"/>
  </AdaptationSet>
  <AdaptationSet id="2" mimeType="audio/mp4" lang="en">
   <SegmentTemplate initialization="init-$RepresentationID$.mp4" media="seg-$RepresentationID$-$Number$.m4s" startNumber="1" timescale="1" duration="4"/>
   <Representation id="a" bandwidth="128000" codecs="mp4a.40.2"/>
  </AdaptationSet>
 </Period>
</MPD>"#;

const LIVE_MPD: &str = r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="dynamic" availabilityStartTime="2024-01-01T00:00:00Z" minimumUpdatePeriod="PT4S">
 <Period start="PT0S">
  <AdaptationSet id="1" mimeType="video/mp4">
   <SegmentTemplate initialization="init-$RepresentationID$.mp4" media="seg-$RepresentationID$-$Number$.m4s" startNumber="7" timescale="1">
    <SegmentTimeline><S t="400" d="4" r="2"/></SegmentTimeline>
   </SegmentTemplate>
   <Representation id="v" bandwidth="1000000" width="1280" height="720" codecs="avc1.64001f"/>
  </AdaptationSet>
 </Period>
</MPD>"#;

/// Whole representation in one file, addressed by byte ranges.
fn single_file_mpd() -> String {
    format!(
        r#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" mediaPresentationDuration="PT8S">
 <Period>
  <AdaptationSet id="1" mimeType="video/mp4">
   <Representation id="v" bandwidth="1000000" width="1280" height="720" codecs="avc1.64001f">
    <BaseURL>single.mp4</BaseURL>
    <SegmentBase><Initialization range="0-{}"/></SegmentBase>
   </Representation>
  </AdaptationSet>
 </Period>
</MPD>"#,
        init_segment().len() - 1
    )
}

/// (manifest path, media playlists in the master, segments per media playlist)
const MANIFESTS: &[(&str, usize, usize)] = &[
    ("/vod.mpd", 2, 2),
    ("/live.mpd", 1, 3),
    ("/single.mpd", 1, 1),
];

/// DASH origin that insists on the Referer header configured in the link.
fn dash_origin() -> Mock {
    Mock::start(|hit| {
        if hit.header("referer") != Some(REFERER) {
            return Reply::Full(403, "text/plain", b"referer required".to_vec());
        }
        let name = hit.path().trim_start_matches('/');
        match name {
            "vod.mpd" => ok(VOD_MPD),
            "live.mpd" => ok(LIVE_MPD),
            "single.mpd" => ok(single_file_mpd()),
            "single.mp4" => {
                let segment = cenc_segment(&plaintext("single.mp4"), 8, true);
                ok([init_segment(), segment].concat())
            }
            n if n.starts_with("init-") => ok(init_segment()),
            n if n.starts_with("seg-") => ok(cenc_segment(&plaintext(n), 8, true)),
            _ => Reply::Full(404, "text/plain", Vec::new()),
        }
    })
}

#[derive(Default)]
struct Walk {
    /// Bodies and headers of all playlists returned.
    playlists: Vec<String>,
    /// Every link found in those playlists, in order.
    links: Vec<String>,
}

/// Play a DASH title the way an HLS player would: master → media playlists →
/// init + segments, checking that the content comes out decrypted.
async fn play(proxy: &Proxy, master_url: &str, variants: usize, segments: usize) -> Walk {
    let http = client();
    let mut walk = Walk::default();
    let mut pending = vec![(master_url.to_string(), true)];
    while let Some((url, is_master)) = pending.pop() {
        let resp = http.get(&url).send().await.expect("fetch playlist");
        let status = resp.status();
        let headers = format!("{:?}", resp.headers());
        let text = resp.text().await.unwrap();
        assert_eq!(status, 200, "playlist {url}: {text}");
        let links = playlist_links(&text);
        let expected = if is_master { variants } else { segments + 1 };
        assert_eq!(links.len(), expected, "links in playlist:\n{text}");
        walk.playlists.push(text);
        walk.playlists.push(headers);
        walk.links.extend(links.iter().cloned());
        for (i, link) in links.iter().enumerate() {
            assert!(link.starts_with(&proxy.url("/")), "foreign link {link}");
            if is_master {
                pending.push((link.clone(), false));
                continue;
            }
            let (status, body) = get(link).await.expect("follow playlist link");
            assert_eq!(status, 200, "{link}: {}", String::from_utf8_lossy(&body));
            if i == 0 {
                assert!(
                    find(&body, b"avc1").is_some(),
                    "init lost its codec: {link}"
                );
                assert!(
                    find(&body, b"encv").is_none(),
                    "init still encrypted: {link}"
                );
            } else {
                let mdat = top_level_box(&body, b"mdat").expect("mdat in segment");
                let text = String::from_utf8_lossy(&mdat);
                assert!(text.starts_with("plain:"), "segment not decrypted: {link}");
                let name = text.split(':').nth(1).unwrap().to_string();
                assert_eq!(mdat, plaintext(&name), "segment corrupted: {link}");
            }
        }
    }
    walk
}

// ===========================================================================
// Bug 1 — static extensions bypassing authentication
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn bug01_static_extension_does_not_bypass_auth() {
    let origin = Mock::constant(b"SECRET MEDIA");
    let proxy = Proxy::start(PASSWORD).await;
    let d = enc(&origin.url("/x.ts"));
    let mut failures = Vec::new();

    let mut paths: Vec<String> = ["png", "jpg", "js", "css", "html", "svg", "ico", "woff2"]
        .iter()
        .map(|ext| format!("/proxy/acestream/segment.{ext}"))
        .collect();
    paths.extend(
        [
            "/proxy/telegram/stream/x.png",
            "/proxy/stream/cover.jpg",
            "/proxy/hls/segment.js",
            "/proxy/mpd/segment.css",
            "/extractor/video.html",
        ]
        .map(String::from),
    );
    let exact = paths.len();
    // Percent-encoded spellings: refused, whichever 4xx is used.
    paths.extend(
        [
            "/%70roxy/acestream/segment.png",
            "/%70roxy/acestream/segment.ts",
            "/proxy/acestream/segment%2Epng",
            "/p%72oxy/%61cestream/segment.js",
        ]
        .map(String::from),
    );

    for (i, path) in paths.iter().enumerate() {
        for query in [
            format!("d={d}&segment_url={d}&init_url={d}&host=LiveTV"),
            format!("d={d}&segment_url={d}&init_url={d}&host=LiveTV&api_password=wrong"),
        ] {
            let result = raw_status(proxy.addr, "GET", &format!("{path}?{query}")).await;
            let refused = match &result {
                Ok(s) if i < exact => *s == 401,
                Ok(s) => (400..500).contains(s),
                Err(_) => false,
            };
            if !refused {
                failures.push(format!("GET {path}: expected refusal, got {result:?}"));
            }
            if !origin.take_hits().is_empty() {
                failures.push(format!(
                    "GET {path}: unauthenticated request hit the upstream"
                ));
            }
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn bug01_authenticated_stream_with_static_extension_works() {
    let origin = Mock::constant(b"JPEG BYTES");
    let proxy = Proxy::start(PASSWORD).await;
    let d = enc(&origin.url("/cover.jpg"));

    let url = proxy.url(&format!(
        "/proxy/stream/cover.jpg?api_password={}&d={d}",
        enc(PASSWORD)
    ));
    assert_eq!(get(&url).await, Ok((200, b"JPEG BYTES".to_vec())));

    let link = generate_link(
        &proxy,
        "/proxy/stream/cover.jpg",
        &origin.url("/cover.jpg"),
        serde_json::json!({}),
        None,
        None,
    )
    .await;
    assert_eq!(get(&link).await, Ok((200, b"JPEG BYTES".to_vec())));
}

#[tokio::test(flavor = "multi_thread")]
async fn guard_web_ui_assets_stay_public() {
    let proxy = Proxy::start(PASSWORD).await;
    for (path, file) in [
        ("/", "index.html"),
        ("/index.html", "index.html"),
        ("/speedtest.html", "speedtest.html"),
        ("/speedtest.js", "speedtest.js"),
        ("/url_generator.html", "url_generator.html"),
        ("/playlist_builder.html", "playlist_builder.html"),
        ("/logo.png", "logo.png"),
    ] {
        let expected = std::fs::read(repo_file("static").join(file)).unwrap();
        let (status, body) = get(&proxy.url(path)).await.unwrap();
        assert_eq!(status, 200, "{path}");
        assert!(body == expected, "{path} does not serve static/{file}");
    }
}

// ===========================================================================
// Bug 2 — playlist builder without authentication
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn bug02_playlist_builder_requires_password() {
    let origin = Mock::start(|hit| match hit.path() {
        "/list.m3u" => {
            let host = hit.header("host").unwrap();
            ok(format!("#EXTM3U\n#EXTINF:-1,One\nhttp://{host}/one.ts\n"))
        }
        _ => ok("ONE"),
    });
    let proxy = Proxy::start(PASSWORD).await;
    let target = format!("/playlist/builder?url={}", enc(&origin.url("/list.m3u")));

    for suffix in ["", "&api_password=wrong", "&api_password="] {
        let (status, _) = get(&proxy.url(&format!("{target}{suffix}"))).await.unwrap();
        assert_eq!(status, 401, "{target}{suffix}");
        assert_eq!(origin.hits().len(), 0, "upstream hit without credentials");
    }

    let (status, body) = get(&proxy.url(&format!("{target}&api_password={}", enc(PASSWORD))))
        .await
        .unwrap();
    let text = String::from_utf8(body).unwrap();
    assert_eq!(status, 200, "{text}");
    assert!(text.starts_with("#EXTM3U\n#EXTINF:-1,One\n"), "{text}");
    let links = playlist_links(&text);
    assert_eq!(links.len(), 1, "{text}");
    assert!(links[0].starts_with(&proxy.url("/")), "{text}");
    assert_eq!(get(&links[0]).await, Ok((200, b"ONE".to_vec())));
}

// ===========================================================================
// Bug 3 — encrypted links leaking the password / DRM key
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn bug03_encrypted_dash_links_do_not_leak_secrets_and_keep_restrictions() {
    let origin = dash_origin();
    let proxy = Proxy::start(PASSWORD).await;
    let mut failures = Vec::new();

    let separate = serde_json::json!({"key_id": KID_HEX, "key": KEY_HEX});
    let combined = serde_json::json!({"key": format!("{KID_HEX}:{KEY_HEX}")});
    let cases = [
        ("/vod.mpd", &separate, Some(3600), Some("127.0.0.1")),
        ("/live.mpd", &separate, Some(3600), None),
        ("/single.mpd", &separate, None, Some("127.0.0.1")),
        ("/vod.mpd", &combined, None, None),
    ];
    for (manifest, keys, expiration, ip) in cases {
        let (_, variants, segments) = *MANIFESTS.iter().find(|m| m.0 == manifest).unwrap();
        let endpoint = "/proxy/mpd/manifest.m3u8";
        let path_style = generate_link(
            &proxy,
            endpoint,
            &origin.url(manifest),
            keys.clone(),
            expiration,
            ip,
        )
        .await;
        let original = open_token(&path_style).unwrap();
        assert_eq!(original.exp.is_some(), expiration.is_some(), "SETUP exp");
        assert_eq!(original.ip.as_deref(), ip, "SETUP ip");
        let query_style = proxy.url(&format!(
            "{endpoint}?token={}",
            token_of(&path_style).unwrap()
        ));

        for master in [path_style, query_style] {
            let walk = play(&proxy, &master, variants, segments).await;
            for text in &walk.playlists {
                if let Some(leak) = find_leak(text, &[PASSWORD, KEY_HEX, "api_password="]) {
                    failures.push(format!("{manifest}: {leak}"));
                }
            }
            for link in &walk.links {
                match open_token(link) {
                    Err(e) => failures.push(format!("{manifest}: {e}: {link}")),
                    Ok(child) => {
                        if (child.exp, child.ip.as_deref()) != (original.exp, ip) {
                            failures.push(format!(
                                "{manifest}: child has exp={:?} ip={:?}, original exp={:?} ip={ip:?}: {link}",
                                child.exp, child.ip, original.exp
                            ));
                        }
                    }
                }
            }
            // Live players re-fetch the playlist and match segments by URI.
            let again = play(&proxy, &master, variants, segments).await;
            if again.links != walk.links {
                failures.push(format!("{manifest}: child URLs change between two fetches"));
            }
        }
    }
    assert_no_failures(failures);
}

/// LiveTV is an extractor that works against any host, so it runs offline.
fn livetv_origin() -> Mock {
    Mock::start(|hit| {
        match hit.path() {
        "/watch" => {
            let host = hit.header("host").unwrap();
            ok(format!("player({{source: 'http://{host}/live.m3u8'}})"))
        }
        "/live.m3u8" => ok("#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:4\n#EXTINF:4.0,\none.ts\n#EXT-X-ENDLIST\n"),
        "/one.ts" => ok("TS ONE"),
        _ => Reply::Full(404, "text/plain", Vec::new()),
    }
    })
}

/// Follow the 302 of `/extractor/video?…&redirect_stream=true` to the media.
async fn follow_extractor(url: &str) -> String {
    let resp = client().get(url).send().await.expect("extractor request");
    assert_eq!(resp.status(), 302, "extractor did not redirect");
    let location = resp.headers()["location"].to_str().unwrap().to_string();
    let (status, body) = get(&location).await.unwrap();
    let playlist = String::from_utf8(body).unwrap();
    assert_eq!(status, 200, "{playlist}");
    let links = playlist_links(&playlist);
    assert_eq!(links.len(), 1, "{playlist}");
    assert_eq!(get(&links[0]).await, Ok((200, b"TS ONE".to_vec())));
    location
}

#[tokio::test(flavor = "multi_thread")]
async fn bug03_extractor_redirect_does_not_leak_password() {
    let origin = livetv_origin();
    let proxy = Proxy::start(PASSWORD).await;
    let link = generate_link(
        &proxy,
        "/extractor/video",
        &origin.url("/watch"),
        serde_json::json!({"host": "LiveTV", "redirect_stream": "true"}),
        Some(3600),
        Some("127.0.0.1"),
    )
    .await;
    let location = follow_extractor(&link).await;
    assert_eq!(find_leak(&location, &[PASSWORD, "api_password="]), None);
    let (original, child) = (open_token(&link).unwrap(), open_token(&location).unwrap());
    assert_eq!((child.exp, child.ip), (original.exp, original.ip));
}

/// Links generated for callers with other kinds of access must keep working,
/// in particular no tokens in no-password mode (the server rejects them there).
#[tokio::test(flavor = "multi_thread")]
async fn guard_dash_and_extractor_links_work_with_password_and_without_auth() {
    for password in [PASSWORD, ""] {
        let origin = dash_origin();
        let live_tv = livetv_origin();
        let proxy = Proxy::start(password).await;
        let auth = if password.is_empty() {
            String::new()
        } else {
            format!("&api_password={}", enc(password))
        };
        for (manifest, variants, segments) in MANIFESTS {
            let master = proxy.url(&format!(
                "/proxy/mpd/manifest.m3u8?d={}&key_id={KID_HEX}&key={KEY_HEX}&h_referer={}{auth}",
                enc(&origin.url(manifest)),
                enc(REFERER)
            ));
            play(&proxy, &master, *variants, *segments).await;
        }
        follow_extractor(&proxy.url(&format!(
            "/extractor/video?host=LiveTV&redirect_stream=true&d={}{auth}",
            enc(&live_tv.url("/watch"))
        )))
        .await;
    }
}

// ===========================================================================
// Bugs 4 and 5 — malformed MP4 / failing init with DRM keys
// ===========================================================================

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
    let result = async {
        let resp = client()
            .get(proxy.url(target))
            .send()
            .await
            .map_err(|e| format!("no HTTP response: {e:?}"))?;
        let status = resp.status().as_u16();
        let body = resp.bytes().await;
        if let Err(e) = body {
            if e.is_timeout() || !target.contains("segment_range=") {
                return Err(format!("body incomplete: {e:?}"));
            }
        }
        Ok(status)
    }
    .await;
    let panics = proxy.panics();
    if panics.len() > before {
        return Err(format!("proxy {}", panics[before]));
    }
    if !proxy.is_alive() {
        return Err("proxy process died".to_string());
    }
    result
}

#[tokio::test(flavor = "multi_thread")]
async fn bug04_malformed_mp4_with_drm_keys_never_panics() {
    let good_init = init_segment();
    let good_segment = cenc_segment(&plaintext("s"), 8, true);
    let ftyp = mp4_box(b"ftyp", &[b"iso6\0\0\0\0iso6"]);

    let inits: Vec<(&str, Vec<u8>)> = vec![
        (
            "empty tkhd",
            init_segment_with(b"cenc", 8, &mp4_box(b"tkhd", &[])),
        ),
        (
            "version 1 tkhd cut short",
            init_segment_with(b"cenc", 8, &mp4_box(b"tkhd", &[&[1, 0, 0, 0]])),
        ),
        (
            "64-bit size after ftyp",
            [ftyp.clone(), huge_box(b"moov")].concat(),
        ),
        (
            "64-bit size inside moov",
            [
                ftyp.clone(),
                mp4_box(
                    b"moov",
                    &[&mp4_box(b"mvhd", &[&[0; 4]]), &huge_box(b"trak")],
                ),
            ]
            .concat(),
        ),
        ("truncated init", good_init[..good_init.len() / 2].to_vec()),
        ("header cut in half", good_init[..ftyp.len() + 5].to_vec()),
        ("empty init", Vec::new()),
    ];
    let segments: Vec<(&str, Vec<u8>)> = vec![
        (
            "64-bit size after a valid fragment",
            [good_segment.clone(), huge_box(b"free")].concat(),
        ),
        (
            "64-bit size inside moof",
            [
                mp4_box(
                    b"moof",
                    &[&full_box_u32(b"mfhd", &[0, 1]), &huge_box(b"traf")],
                ),
                mp4_box(b"mdat", &[&[0; 64]]),
            ]
            .concat(),
        ),
        (
            "truncated segment",
            good_segment[..good_segment.len() - 30].to_vec(),
        ),
        (
            "empty tfhd, trun and senc",
            segment_from(
                &mp4_box(b"tfhd", &[]),
                &mp4_box(b"trun", &[]),
                &mp4_box(b"senc", &[]),
                &[0; 64],
            ),
        ),
        ("empty segment", Vec::new()),
    ];

    let (serve_inits, serve_segments) = (inits.clone(), segments.clone());
    let origin = Mock::start(move |hit| {
        let mut parts = hit.path().trim_start_matches('/').split('/');
        let kind = parts.next().unwrap();
        let index = parts.next().and_then(|i| i.parse::<usize>().ok());
        match (kind, index) {
            ("i", Some(i)) => ok(serve_inits[i].1.clone()),
            ("s", Some(i)) => ok(serve_segments[i].1.clone()),
            ("s", None) => ok(cenc_segment(&plaintext("s"), 8, true)),
            _ => ok(init_segment()),
        }
    });
    let proxy = Proxy::start("").await;
    let mut failures = Vec::new();

    for (i, (name, _)) in inits.iter().enumerate() {
        let query = drm_query(&origin, &format!("/i/{i}"), "/s", "");
        if let Err(e) = probe(&proxy, &format!("/proxy/mpd/init.mp4?{query}")).await {
            failures.push(format!("init.mp4, {name}: {e}"));
        }
        for mode in SEGMENT_MODES {
            let target = format!("/proxy/mpd/segment.mp4?{query}{mode}");
            if let Err(e) = probe(&proxy, &target).await {
                failures.push(format!("segment.mp4{mode}, {name}: {e}"));
            }
        }
    }
    for (i, (name, _)) in segments.iter().enumerate() {
        for mode in SEGMENT_MODES {
            let query = drm_query(&origin, "/good", &format!("/s/{i}"), mode);
            if let Err(e) = probe(&proxy, &format!("/proxy/mpd/segment.mp4?{query}")).await {
                failures.push(format!("segment.mp4{mode}, {name}: {e}"));
            }
        }
    }
    assert_no_failures(failures);
}

/// Property: whatever single field of a valid file is corrupted, and wherever
/// it is cut, the proxy answers and does not panic.
#[tokio::test(flavor = "multi_thread")]
async fn bug04_corrupting_any_mp4_field_never_panics() {
    let init = init_segment();
    let segment = cenc_segment(&plaintext("s"), 8, true);
    let file = [init.clone(), segment].concat();
    // Huge entry counts are resource problems with tests of their own.
    let counts = [b"trun", b"stsd"].map(|tag| find(&file, tag).unwrap() + 8);

    let mut variants: Vec<Vec<u8>> = Vec::new();
    for at in (0..file.len() - 4).step_by(2) {
        for value in [0u32, 1, 8, u32::MAX] {
            if value == u32::MAX && counts.iter().any(|c| at.abs_diff(*c) < 4) {
                continue;
            }
            let mut bad = file.clone();
            bad[at..at + 4].copy_from_slice(&value.to_be_bytes());
            variants.push(bad);
        }
    }
    variants.extend((0..file.len()).step_by(3).map(|n| file[..n].to_vec()));

    let total = variants.len();
    let split = init.len();
    let origin = Mock::start(move |hit| {
        let mut parts = hit.path().trim_start_matches('/').split('/');
        let is_init = parts.next() == Some("i");
        let bad = &variants[parts.next().unwrap().parse::<usize>().unwrap()];
        let cut = split.min(bad.len());
        ok(if is_init { &bad[..cut] } else { &bad[cut..] })
    });
    let proxy = Proxy::start("").await;

    let http = client();
    let results: Vec<(usize, Result<(), String>)> = futures::stream::iter(0..total)
        .map(|i| {
            let query = drm_query(&origin, &format!("/i/{i}"), &format!("/s/{i}"), "");
            let request = http.get(proxy.url(&format!("/proxy/mpd/segment.mp4?{query}")));
            async move {
                let result = async { request.send().await?.bytes().await.map(|_| ()) }.await;
                (i, result.map_err(|e| format!("{e:?}")))
            }
        })
        .buffer_unordered(8)
        .collect()
        .await;
    let dropped: Vec<String> = results
        .into_iter()
        .filter_map(|(i, r)| r.err().map(|e| format!("variant {i}: {e}")))
        .collect();
    let panics: HashSet<String> = proxy.panics().into_iter().collect();
    assert!(
        dropped.is_empty() && panics.is_empty(),
        "{} of {total} variants got no HTTP response, e.g. {:?}\npanics: {panics:#?}",
        dropped.len(),
        dropped.first()
    );
}

/// Request `target` from a fresh proxy; fail unless it answers within 4 s
/// while staying below 512 MiB.  A misbehaving process is killed right away,
/// to protect the machine running the tests.
async fn expect_cheap(target: &str) -> Result<(), String> {
    const LIMIT_MIB: u64 = 512;
    let proxy = Arc::new(Proxy::start("").await);
    let done = Arc::new(AtomicBool::new(false));
    let peak = Arc::new(AtomicU64::new(0));
    let watchdog = {
        let (proxy, done, peak) = (proxy.clone(), done.clone(), peak.clone());
        std::thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                peak.fetch_max(proxy.rss_mib().unwrap_or(0), Ordering::SeqCst);
                if peak.load(Ordering::SeqCst) > LIMIT_MIB {
                    proxy.kill();
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        })
    };
    let started = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(4), probe(&proxy, target)).await;
    let elapsed = started.elapsed();
    done.store(true, Ordering::SeqCst);
    watchdog.join().unwrap();
    proxy.kill();

    let peak = peak.load(Ordering::SeqCst);
    if peak > LIMIT_MIB {
        return Err(format!("used {peak} MiB for a tiny file ({elapsed:?})"));
    }
    match result {
        Err(_) => Err(format!("no answer within 4 s (peak {peak} MiB)")),
        Ok(result) => result.map(|_| ()),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bug04_trun_with_absurd_sample_count_is_cheap() {
    let origin = Mock::start(|hit| match hit.path() {
        "/init" => ok(init_segment()),
        path => {
            // Sample count u32::MAX, no per-sample data.  Second variant also
            // claims (absent) per-sample sizes.
            let flags = if path == "/sized" { 0x200 } else { 0 };
            ok(segment_from(
                &full_box_u32(b"tfhd", &[0, 1]),
                &full_box_u32(b"trun", &[flags, u32::MAX]),
                &full_box_u32(b"senc", &[0, 1, 7, 7]),
                &[0; 64],
            ))
        }
    });
    let mut failures = Vec::new();
    for segment in ["/plain", "/sized"] {
        for mode in ["&use_map=true", "&segment_range=0-"] {
            let query = drm_query(&origin, "/init", segment, mode);
            let target = format!("/proxy/mpd/segment.mp4?{query}");
            if let Err(e) = expect_cheap(&target).await {
                failures.push(format!("{segment}{mode}: {e}"));
            }
        }
    }
    assert_no_failures(failures);
}

/// The same attack through the other two counted tables: stsd entries, and
/// senc samples when a constant IV means that samples occupy no bytes.
#[tokio::test(flavor = "multi_thread")]
async fn bug04_other_absurd_counts_are_cheap() {
    let origin = Mock::start(|hit| match hit.path() {
        "/huge-stsd" => {
            let mut init = init_segment();
            let count = find(&init, b"stsd").unwrap() + 8;
            init[count..count + 4].copy_from_slice(&u32::MAX.to_be_bytes());
            ok(init)
        }
        "/constant-iv" => {
            let mut tenc = vec![1, 0, 0, 0, 0, 0x19, 1, 0];
            tenc.extend(hex::decode(KID_HEX).unwrap());
            tenc.push(16);
            tenc.extend([7; 16]);
            ok(init_segment_with_tenc(b"cbcs", &tkhd(), &tenc))
        }
        "/huge-senc" => ok(segment_from(
            &full_box_u32(b"tfhd", &[0, 1]),
            &full_box_u32(b"trun", &[0x201, 1, 0, 64]),
            &full_box_u32(b"senc", &[0, u32::MAX]),
            &[0; 64],
        )),
        _ => ok(cenc_segment(&plaintext("s"), 8, true)),
    });
    let mut failures = Vec::new();
    for (init, segment) in [("/huge-stsd", "/ok"), ("/constant-iv", "/huge-senc")] {
        let query = drm_query(&origin, init, segment, "&use_map=true");
        if let Err(e) = expect_cheap(&format!("/proxy/mpd/segment.mp4?{query}")).await {
            failures.push(format!("{init} + {segment}: {e}"));
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn guard_valid_cenc_segments_still_decrypt() {
    let origin = Mock::start(|hit| match hit.path() {
        "/init8" => ok(init_segment_with(b"cenc", 8, &tkhd())),
        "/init16" => ok(init_segment_with(b"cenc", 16, &tkhd())),
        "/seg8" => ok(cenc_segment(&plaintext("x"), 8, true)),
        "/seg16" => ok(cenc_segment(&plaintext("x"), 16, true)),
        // A trun without per-sample data is legal: sizes come from tfhd.
        "/default-size" => ok(cenc_segment(&plaintext("x"), 8, false)),
        _ => Reply::Full(404, "text/plain", Vec::new()),
    });
    let proxy = Proxy::start("").await;
    for (init, segment) in [
        ("/init8", "/seg8"),
        ("/init16", "/seg16"),
        ("/init8", "/default-size"),
    ] {
        for mode in SEGMENT_MODES {
            let query = drm_query(&origin, init, segment, mode);
            let (status, body) = get(&proxy.url(&format!("/proxy/mpd/segment.mp4?{query}")))
                .await
                .unwrap();
            assert_eq!(status, 200, "{segment}{mode}");
            assert_eq!(
                top_level_box(&body, b"mdat"),
                Some(plaintext("x")),
                "{segment}{mode}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bug05_failing_init_with_drm_keys_is_an_error_status() {
    let origin = Mock::start(|hit| match hit.path() {
        "/iv8" => ok(cenc_segment(&plaintext("s"), 8, true)),
        "/iv16" => ok(cenc_segment(&plaintext("s"), 16, true)),
        _ => Reply::Full(500, "text/plain", b"boom".to_vec()),
    });
    let proxy = Proxy::start("").await;
    let mut failures = Vec::new();
    for segment in ["/iv8", "/iv16"] {
        for mode in SEGMENT_MODES {
            let query = drm_query(&origin, "/broken-init", segment, mode);
            match probe(&proxy, &format!("/proxy/mpd/segment.mp4?{query}")).await {
                Ok(status) if status >= 500 => {}
                other => failures.push(format!("{segment}{mode}: expected >=500, got {other:?}")),
            }
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn bug05_oversized_subsamples_never_panic() {
    const SCHEMES: &[&[u8; 4]] = &[b"cenc", b"cens", b"cbc1", b"cbcs"];
    // (clear, encrypted) byte counts for a 40-byte sample.
    const SUBSAMPLES: &[&[(u16, u32)]] = &[
        &[(41, 0)],
        &[(60_000, 100_000)],
        &[(0, u32::MAX), (0, 1)],
        &[(8, 32), (1, 1)],
        &[(40, 1), (u16::MAX, u32::MAX)],
    ];
    let origin = Mock::start(|hit| {
        let mut parts = hit.path().trim_start_matches('/').split('/');
        let kind = parts.next().unwrap();
        let index: usize = parts.next().unwrap().parse().unwrap();
        if kind == "i" {
            return ok(init_segment_with(SCHEMES[index], 8, &tkhd()));
        }
        let subs = SUBSAMPLES[index];
        let mut senc = vec![0, 0, 0, 2, 0, 0, 0, 1];
        senc.extend([0xA0; 8]);
        senc.extend((subs.len() as u16).to_be_bytes());
        for (clear, encrypted) in subs {
            senc.extend(clear.to_be_bytes());
            senc.extend(encrypted.to_be_bytes());
        }
        ok(segment_from(
            &full_box_u32(b"tfhd", &[0, 1]),
            &full_box_u32(b"trun", &[0x201, 1, 0, SAMPLE as u32]),
            &mp4_box(b"senc", &[&senc]),
            &[0x55; SAMPLE],
        ))
    });
    let proxy = Proxy::start("").await;
    let mut failures = Vec::new();
    for (s, scheme) in SCHEMES.iter().enumerate() {
        for (i, subs) in SUBSAMPLES.iter().enumerate() {
            for mode in ["&use_map=true", "&segment_range=0-"] {
                let query = drm_query(&origin, &format!("/i/{s}"), &format!("/s/{i}"), mode);
                if let Err(e) = probe(&proxy, &format!("/proxy/mpd/segment.mp4?{query}")).await {
                    let scheme = String::from_utf8_lossy(*scheme);
                    failures.push(format!("{scheme} {subs:?}{mode}: {e}"));
                }
            }
        }
    }
    assert_no_failures(failures);
}

// ===========================================================================
// Bug 6 — Telegram data centre validation
// ===========================================================================

/// Encode a Bot API file_id: LE fields, zero runs as `00 <count>`, base64url.
#[cfg(feature = "telegram")]
fn telegram_file_id(dc: i32, file_reference: Option<&[u8]>) -> String {
    const REFERENCE_FLAG: i32 = 1 << 25;
    let mut data = Vec::new();
    data.extend((5 | file_reference.map_or(0, |_| REFERENCE_FLAG)).to_le_bytes());
    data.extend(dc.to_le_bytes());
    if let Some(reference) = file_reference {
        data.push(reference.len() as u8);
        data.extend(reference);
        while (data.len() - 8) % 4 != 0 {
            data.push(0);
        }
    }
    data.extend(0x1122_3344_5566_7788i64.to_le_bytes());
    data.extend((-42i64).to_le_bytes());

    let mut rle = Vec::new();
    let mut bytes = data.into_iter().peekable();
    while let Some(b) = bytes.next() {
        rle.push(b);
        if b == 0 {
            let mut run = 1u8;
            while bytes.next_if_eq(&0).is_some() {
                run += 1;
            }
            rle.push(run);
        }
    }
    URL_SAFE_NO_PAD.encode(rle)
}

#[cfg(feature = "telegram")]
#[test]
fn bug06_file_id_with_invalid_data_centre_is_rejected() {
    use mediaflow_proxy_light::telegram::media_ref::decode_file_id;

    for dc in 1..=5 {
        for reference in [None, Some(&b"\x01\x02\x03\x04\x05"[..])] {
            let decoded = decode_file_id(&telegram_file_id(dc, reference))
                .unwrap_or_else(|| panic!("valid dc {dc} rejected"));
            assert_eq!(decoded.dc_id, dc);
            assert_eq!(decoded.type_id, 5);
            assert_eq!(decoded.id, 0x1122_3344_5566_7788);
            assert_eq!(decoded.access_hash, -42);
            assert_eq!(decoded.file_reference, reference.unwrap_or_default());
        }
    }

    let mut accepted = Vec::new();
    for dc in [0, 6, 99, -1, 256 + 2, i32::MIN, i32::MAX] {
        for reference in [None, Some(&b"\x01\x02\x03\x04\x05"[..])] {
            if decode_file_id(&telegram_file_id(dc, reference)).is_some() {
                accepted.push(dc);
            }
        }
    }
    assert_eq!(accepted, Vec::<i32>::new(), "invalid data centres accepted");
    assert!(
        decode_file_id("BQADYwADEREREREREREREREREQ").is_none(),
        "sample file_id for dc 99 accepted"
    );
}

#[cfg(feature = "telegram")]
#[test]
fn bug06_session_with_invalid_data_centre_is_rejected() {
    use mediaflow_proxy_light::telegram::session::parse_telethon_session;

    let session = |dc: u8| {
        let mut data = vec![dc, 149, 154, 167, 50, 0x01, 0xBB];
        data.extend((0..256).map(|i| i as u8));
        format!("1{}", URL_SAFE_NO_PAD.encode(data))
    };
    for dc in 1..=5u8 {
        let (id, addr, key) = parse_telethon_session(&session(dc)).expect("valid session");
        assert_eq!(id, i32::from(dc));
        assert_eq!(addr, "149.154.167.50:443".parse().unwrap());
        assert_eq!((key[0], key[255]), (0, 255));
    }
    let accepted: Vec<u8> = [0, 6, 99, 255]
        .into_iter()
        .filter(|dc| parse_telethon_session(&session(*dc)).is_some())
        .collect();
    assert_eq!(accepted, Vec::<u8>::new(), "invalid data centres accepted");
}

// ===========================================================================
// Bugs 7 and 8 — Xtream
// ===========================================================================

const LIVE_FIRST: &[u8] = b"LIVE-FIRST-PACKET";

/// Movie larger than anything a proxy should buffer.
const HUGE_MOVIE: u64 = 5_000_000_000;

fn movie_bytes() -> Vec<u8> {
    (0..1000u32).map(|i| (i % 251) as u8).collect()
}

/// Panel for user `alice` / `pw`; anything else is 404.
fn xtream_origin() -> Mock {
    Mock::start(|hit| {
        let query = hit.target.split_once('?').map_or("", |q| q.1);
        let args: HashSet<&str> = query.split('&').collect();
        let user_ok = args.contains("username=alice") && args.contains("password=pw");
        match hit.path() {
            "/player_api.php" if user_ok => Reply::Full(
                200,
                "application/json",
                br#"{"user_info":{"username":"alice","auth":1}}"#.to_vec(),
            ),
            "/xmltv.php" if user_ok => ok("<tv></tv>"),
            "/live/alice/pw/1.ts" => Reply::Endless {
                content_type: "video/mp2t",
                length: None,
                first: LIVE_FIRST.to_vec(),
                chunk: vec![0x47; 188],
                interval: Duration::from_millis(100),
            },
            "/live/alice/pw/2.ts" => ok("SHORT LIVE"),
            "/movie/alice/pw/1.mp4" => Reply::Full(200, "video/mp4", movie_bytes()),
            "/movie/alice/pw/2.mp4" => Reply::Endless {
                content_type: "video/mp4",
                length: Some(HUGE_MOVIE),
                first: Vec::new(),
                chunk: vec![0; 64],
                interval: Duration::from_millis(100),
            },
            _ => Reply::Full(404, "text/plain", Vec::new()),
        }
    })
}

fn xtream_user(origin: &Mock, api_password: Option<&str>) -> String {
    let plain = match api_password {
        Some(p) => format!("http://{}:alice:{p}", origin.addr),
        None => format!("http://{}:alice", origin.addr),
    };
    URL_SAFE_NO_PAD.encode(plain)
}

fn xtream_targets(user: &str) -> Vec<String> {
    vec![
        format!("/player_api.php?username={user}&password=pw"),
        format!("/xmltv.php?username={user}&password=pw"),
        format!("/live/{user}/pw/2.ts"),
        format!("/movie/{user}/pw/1.mp4"),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn bug07_xtream_works_with_embedded_password() {
    let origin = xtream_origin();
    let proxy = Proxy::start(PASSWORD).await;
    let mut failures = Vec::new();
    for target in xtream_targets(&xtream_user(&origin, Some(PASSWORD))) {
        let result = get(&proxy.url(&target)).await;
        let good = match &result {
            Ok((200, body)) if target.starts_with("/player_api") => {
                serde_json::from_slice::<serde_json::Value>(body)
                    .is_ok_and(|v| v["user_info"]["auth"] == 1)
            }
            Ok((200, body)) if target.starts_with("/xmltv") => body == b"<tv></tv>",
            Ok((200, body)) if target.starts_with("/live") => body == b"SHORT LIVE",
            Ok((200, body)) => *body == movie_bytes(),
            _ => false,
        };
        if !good {
            let shown = result.map(|(s, b)| (s, String::from_utf8_lossy(&b).into_owned()));
            failures.push(format!("{target}: {shown:?}"));
        }
    }
    assert_no_failures(failures);
}

#[tokio::test(flavor = "multi_thread")]
async fn guard_xtream_refuses_wrong_or_missing_password() {
    let origin = xtream_origin();
    let proxy = Proxy::start(PASSWORD).await;
    for embedded in [None, Some("wrong"), Some("")] {
        let user = xtream_user(&origin, embedded);
        let mut targets = xtream_targets(&user);
        targets.extend([
            format!("/get.php?username={user}&password=pw"),
            format!("/panel_api.php?username={user}&password=pw"),
            format!("/movie/{user}/pw/1.jpg"),
            format!("/live/{user}/pw/1.html"),
            format!("/timeshift/{user}/pw/60/2024-01-01/1.ts"),
            format!("/{user}/pw/1"),
        ]);
        for target in targets {
            for method in ["GET", "HEAD"] {
                if method == "HEAD" && target.contains(".php") {
                    continue; // no HEAD routes there
                }
                let status = raw_status(proxy.addr, method, &target).await;
                assert!(
                    matches!(status, Ok(401 | 403)),
                    "{method} {target} (password {embedded:?}): {status:?}"
                );
                assert_eq!(origin.hits().len(), 0, "{method} {target} hit the upstream");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn guard_other_routes_stay_closed_without_credentials() {
    let origin = Mock::constant(b"SECRET MEDIA");
    let proxy = Proxy::start(PASSWORD).await;
    let d = enc(&origin.url("/x.ts"));
    // A caller who knows the Xtream URL shape but not the password.
    let user = xtream_user(&origin, Some("wrong"));
    let xtream_query = format!("&username={user}&password=pw");
    for path in [
        "/proxy/stream",
        "/proxy/stream/x.ts",
        "/proxy/hls/manifest.m3u8",
        "/proxy/hls/segment.ts",
        "/proxy/mpd/manifest.m3u8",
        "/proxy/mpd/playlist.m3u8",
        "/proxy/mpd/segment.mp4",
        "/proxy/mpd/init.mp4",
        "/proxy/acestream/segment.ts",
        "/proxy/acestream/status",
        "/proxy/telegram/status",
        "/proxy/epg",
        "/proxy/forward",
        "/proxy/ip",
        "/extractor/video",
        "/metrics",
    ] {
        for extra in ["", "&api_password=wrong", &xtream_query] {
            let target = format!("{path}?d={d}&url={d}&init_url={d}&segment_url={d}{extra}");
            let status = raw_status(proxy.addr, "GET", &target).await;
            assert_eq!(status, Ok(401), "GET {target}");
            assert_eq!(origin.hits().len(), 0, "GET {target} hit the upstream");
        }
    }
    // Paths dressed up as Xtream ones.
    for target in [
        format!("/live/../proxy/stream?d={d}"),
        format!("/live/..%2Fproxy/x/stream?d={d}"),
        format!("//proxy/acestream/segment.ts?d={d}"),
        format!("/proxy/acestream/segment.ts/player_api.php?d={d}"),
    ] {
        let status = raw_status(proxy.addr, "GET", &target).await;
        assert!(
            matches!(status, Ok(400..=499)),
            "GET {target} not refused: {status:?}"
        );
        assert_eq!(origin.hits().len(), 0, "GET {target} hit the upstream");
    }
    let metrics = proxy.url(&format!("/metrics?api_password={}", enc(PASSWORD)));
    assert_eq!(get(&metrics).await.unwrap().0, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn bug08_xtream_live_delivers_first_bytes_immediately() {
    let origin = xtream_origin();
    // No-password mode first: independent of the authentication bug.
    for password in ["", PASSWORD] {
        let proxy = Proxy::start(password).await;
        let user = xtream_user(&origin, Some(password).filter(|p| !p.is_empty()));
        let url = proxy.url(&format!("/live/{user}/pw/1.ts"));
        let first = tokio::time::timeout(Duration::from_secs(3), async {
            let resp = client().get(url).send().await.expect("live response");
            assert_eq!(resp.status(), 200);
            assert_eq!(resp.headers()["content-type"], "video/mp2t");
            let mut stream = resp.bytes_stream();
            let mut got = Vec::new();
            while got.len() < LIVE_FIRST.len() {
                got.extend_from_slice(&stream.next().await.expect("open stream").unwrap());
            }
            got
        })
        .await;
        let first = first.expect("no live bytes within 3 s from an endless upstream");
        assert_eq!(&first[..LIVE_FIRST.len()], LIVE_FIRST);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bug08_xtream_movie_supports_range() {
    let origin = xtream_origin();
    let movie = movie_bytes();
    for password in ["", PASSWORD] {
        let proxy = Proxy::start(password).await;
        let user = xtream_user(&origin, Some(password).filter(|p| !p.is_empty()));
        let url = proxy.url(&format!("/movie/{user}/pw/1.mp4"));
        for (range, content_range, start, end) in [
            ("bytes=10-19", "bytes 10-19/1000", 10, 20),
            ("bytes=0-0", "bytes 0-0/1000", 0, 1),
            ("bytes=990-", "bytes 990-999/1000", 990, 1000),
        ] {
            let resp = client()
                .get(&url)
                .header("Range", range)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 206, "{range}");
            let headers = resp.headers().clone();
            let header = |n: &str| headers.get(n).map(|v| v.to_str().unwrap().to_string());
            assert_eq!(header("content-range").as_deref(), Some(content_range));
            assert_eq!(header("content-type").as_deref(), Some("video/mp4"));
            assert_eq!(resp.bytes().await.unwrap(), movie[start..end], "{range}");
        }
        assert_eq!(get(&url).await, Ok((200, movie.clone())), "without Range");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bug08_xtream_movie_head_reports_length_without_body() {
    let origin = xtream_origin();
    for password in ["", PASSWORD] {
        let proxy = Proxy::start(password).await;
        let user = xtream_user(&origin, Some(password).filter(|p| !p.is_empty()));
        for (id, length) in [(1, 1000), (2, HUGE_MOVIE)] {
            let request = format!(
                "HEAD /movie/{user}/pw/{id}.mp4 HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                proxy.addr
            );
            let out = raw(proxy.addr, request)
                .await
                .unwrap_or_else(|e| panic!("HEAD of a {length}-byte movie: {e}"));
            let end = find(&out, b"\r\n\r\n").expect("complete response head");
            let head = String::from_utf8_lossy(&out[..end]).to_lowercase();
            assert!(head.starts_with("http/1.1 200"), "{head}");
            let lengths: Vec<&str> = head
                .lines()
                .filter_map(|l| l.strip_prefix("content-length:"))
                .map(str::trim)
                .collect();
            assert_eq!(lengths, [length.to_string()], "{head}");
            assert_eq!(out.len(), end + 4, "HEAD response carries a body");
        }
    }
}

// ===========================================================================
// Bug 9 — long-lived streams starving the per-host limit
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn bug09_endless_streams_do_not_starve_other_requests_to_the_host() {
    let origin = Mock::start(|hit| match hit.path() {
        "/slow" => Reply::Endless {
            content_type: "video/mp2t",
            length: None,
            first: LIVE_FIRST.to_vec(),
            chunk: vec![0x47; 188],
            interval: Duration::from_millis(50),
        },
        "/flood" => Reply::Endless {
            content_type: "video/mp2t",
            length: None,
            first: Vec::new(),
            chunk: vec![0x47; 64 * 1024],
            interval: Duration::ZERO,
        },
        _ => ok("SMALL"),
    });
    let proxy = Proxy::start_with("", &[("APP__PROXY__MAX_CONCURRENT_PER_HOST", "2")]).await;
    let target = |path: &str| format!("/proxy/stream?d={}", enc(&origin.url(path)));
    let small = proxy.url(&target("/small"));

    // Prompt while the host has capacity: no stream open, then one.
    let mut open = Vec::new();
    for path in ["/slow", "/flood"] {
        let started = Instant::now();
        assert_eq!(get(&small).await, Ok((200, b"SMALL".to_vec())));
        let took = started.elapsed();
        assert!(
            took < Duration::from_secs(3),
            "took {took:?} below the limit"
        );

        let mut conn = tokio::net::TcpStream::connect(proxy.addr).await.unwrap();
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\n\r\n",
            target(path),
            proxy.addr
        );
        conn.write_all(request.as_bytes()).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !origin.hits().iter().any(|h| h.path() == path) {
            assert!(
                Instant::now() < deadline,
                "SETUP: {path} never reached upstream"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        open.push(conn);
    }
    // "/flood" stays open but is never read; "/slow" is a viewer that reads.
    let _stalled = open.pop().unwrap();
    let mut viewer = open.pop().unwrap();
    let received = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&received);
    let reader = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(n) = viewer.read(&mut buf).await {
            if n == 0 {
                break;
            }
            counter.fetch_add(n as u64, Ordering::SeqCst);
        }
    });

    let third = tokio::time::timeout(Duration::from_secs(12), client_with(15).get(&small).send())
        .await
        .expect("third request to the host still blocked after 12 s")
        .expect("third request failed");
    assert_eq!(third.status(), 200);
    assert_eq!(third.bytes().await.unwrap(), "SMALL");

    // Capacity must not come from cutting off the active viewer.
    let before = received.load(Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(3);
    while received.load(Ordering::SeqCst) < before + 1000 {
        assert!(
            Instant::now() < deadline && !reader.is_finished(),
            "active stream was cut off"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    reader.abort();
}

fn client_with(timeout_secs: u64) -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .unwrap()
}

/// The configured limit must keep limiting bursts of short requests.
#[tokio::test(flavor = "multi_thread")]
async fn guard_per_host_limit_still_applies_to_bursts() {
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let (a, p) = (active.clone(), peak.clone());
    let origin = Mock::start(move |hit| {
        if hit.path() == "/burst" {
            p.fetch_max(a.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(200));
            a.fetch_sub(1, Ordering::SeqCst);
        }
        ok("X")
    });
    let proxy = Proxy::start_with("", &[("APP__PROXY__MAX_CONCURRENT_PER_HOST", "2")]).await;
    let url = |path: &str| proxy.url(&format!("/proxy/stream?d={}", enc(&origin.url(path))));
    assert_eq!(get(&url("/warm")).await, Ok((200, b"X".to_vec())));

    let burst = url("/burst");
    let results = futures::future::join_all((0..8).map(|_| get(&burst))).await;
    for result in results {
        assert_eq!(result, Ok((200, b"X".to_vec())));
    }
    assert_eq!(peak.load(Ordering::SeqCst), 2, "peak upstream concurrency");
}

// ===========================================================================
// Bug 10 — Heroku deployment
// ===========================================================================

fn repo_file(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

/// Non-comment lines with `\` continuations joined.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut continued = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let body = line.strip_suffix('\\').unwrap_or(line).trim_end();
        match out.last_mut() {
            Some(last) if continued => {
                last.push(' ');
                last.push_str(body);
            }
            _ => out.push(body.to_string()),
        }
        continued = line.ends_with('\\');
    }
    out
}

/// Split a shell line at `;`, `&`, `|` and `$(` outside quotes.
fn shell_commands(line: &str) -> Vec<String> {
    let mut commands = vec![String::new()];
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            None if c == '"' || c == '\'' => quote = Some(c),
            None if ";&|".contains(c) => {
                commands.push(String::new());
                continue;
            }
            None if c == '$' && chars.peek() == Some(&'(') => {
                chars.next();
                commands.push(String::new());
                continue;
            }
            _ => {}
        }
        commands.last_mut().unwrap().push(c);
    }
    commands.iter().map(|c| c.trim().to_string()).collect()
}

struct WorkflowText {
    /// Scripts of all `run:` steps with their line number.
    scripts: Vec<(usize, String)>,
    /// Lines inside `env:` mappings.
    env: Vec<String>,
}

fn parse_workflow(text: &str) -> WorkflowText {
    let indent = |l: &str| l.len() - l.trim_start().len();
    let lines: Vec<&str> = text.lines().collect();
    let mut parsed = WorkflowText {
        scripts: Vec::new(),
        env: Vec::new(),
    };
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let key = trimmed.trim_start_matches("- ");
        let column = indent(line) + (trimmed.len() - key.len());
        let block: Vec<&str> = lines[i + 1..]
            .iter()
            .copied()
            .take_while(|l| l.trim().is_empty() || indent(l) > column)
            .collect();
        if let Some(inline) = key.strip_prefix("run:") {
            let inline = inline.trim();
            let script = if inline.starts_with('|') {
                block.join("\n")
            } else if inline.starts_with('>') {
                block.join(" ")
            } else {
                inline.to_string()
            };
            parsed.scripts.push((i, script));
        } else if key.trim_end() == "env:" {
            parsed
                .env
                .extend(block.iter().map(|l| l.trim().to_string()));
        }
    }
    parsed
}

#[test]
fn bug10_heroku_image_is_built_from_this_repository() {
    let text = std::fs::read_to_string(repo_file("Dockerfile.heroku")).unwrap();
    let lines = logical_lines(&text);

    for line in &lines {
        let lower = line.to_lowercase();
        assert!(
            !lower.contains("releases/download") && !lower.contains("releases/latest"),
            "Dockerfile.heroku downloads a prebuilt release: {line}"
        );
        assert!(
            !lower.starts_with("add http"),
            "Dockerfile.heroku adds a remote file: {line}"
        );
    }

    let build = lines
        .iter()
        // With a dependency-only prebuild the real build is the last one.
        .rposition(|l| {
            l.starts_with("RUN ") && l.contains("cargo build") && l.contains("--release")
        })
        .expect("Dockerfile.heroku never runs `cargo build --release`");
    let copied: HashSet<&str> = lines[..build]
        .iter()
        .filter(|l| l.starts_with("COPY ") && !l.contains("--from="))
        .flat_map(|l| {
            let words: Vec<&str> = l.split_whitespace().skip(1).collect();
            words[..words.len().saturating_sub(1)].to_vec()
        })
        .map(|w| w.trim_start_matches("./").trim_end_matches('/'))
        .collect();
    // `static` is embedded at compile time, `crates` holds a patched dependency.
    for needed in ["Cargo.toml", "Cargo.lock", "src", "static", "crates"] {
        assert!(
            copied.contains(needed) || copied.contains(".") || copied.contains(""),
            "Dockerfile.heroku builds without copying {needed}: {copied:?}"
        );
    }
    assert!(
        lines[build..]
            .iter()
            .any(|l| l.starts_with("COPY --from=") && l.contains("mediaflow-proxy-light"))
            || !lines[build..].iter().any(|l| l.starts_with("FROM ")),
        "the runtime stage does not use the binary built from source"
    );
}

#[test]
fn bug10_heroku_workflow_releases_the_image_and_hides_the_key() {
    let text = std::fs::read_to_string(repo_file(".github/workflows/heroku-deploy.yml")).unwrap();
    let workflow = parse_workflow(&text);

    let releases = |script: &str| {
        logical_lines(script).iter().any(|line| {
            shell_commands(line).iter().any(|command| {
                let program = command.split_whitespace().next().unwrap_or("");
                let printed = ["echo", "printf", "cat", ":"].contains(&program);
                let cli = command.contains("container:release");
                let api = command.contains("/formation") && command.contains("PATCH");
                !printed && (cli || api)
            })
        })
    };
    let release_line = workflow
        .scripts
        .iter()
        .filter(|(_, script)| releases(script))
        .map(|(line, _)| *line)
        .max()
        .expect("no workflow step executes a Heroku release (container:release or formation API)");
    let push_line = text
        .lines()
        .position(|l| l.trim() == "push: true" || l.contains("docker push") || l.contains("--push"))
        .expect("workflow pushes no image");
    assert!(
        release_line > push_line,
        "release runs before the image push"
    );

    // `${{ secrets.X }}` and `${{ env.NAME_OF_SECRET }}` both paste the value
    // into the script text.
    let secret_names: Vec<String> = workflow
        .env
        .iter()
        .filter(|l| l.contains("secrets."))
        .filter_map(|l| l.split_once(':'))
        .map(|(name, _)| format!("env.{}", name.trim()))
        .collect();
    for (line, script) in &workflow.scripts {
        for command in logical_lines(script) {
            for expression in command.split("${{").skip(1) {
                let expression = expression.split("}}").next().unwrap();
                assert!(
                    !expression.contains("secrets.")
                        && !secret_names.iter().any(|n| expression.trim() == n),
                    "secret interpolated into the script at line {}: {command}",
                    line + 1
                );
            }
        }
    }
    assert!(
        workflow
            .env
            .iter()
            .any(|l| l.contains("secrets.HEROKU_API_KEY")),
        "HEROKU_API_KEY is not provided through env"
    );
}

// ===========================================================================
// Behaviour that must not change
// ===========================================================================

#[tokio::test(flavor = "multi_thread")]
async fn guard_proxy_stream_access_with_password_token_and_no_auth() {
    let origin = Mock::start(|_| Reply::Full(200, "video/mp4", movie_bytes()));
    let movie = movie_bytes();
    let proxy = Proxy::start(PASSWORD).await;
    let destination = origin.url("/movie.mp4");
    let d = enc(&destination);

    assert_eq!(get(&proxy.url("/health")).await, Ok((200, b"OK".to_vec())));

    let link = generate_link(
        &proxy,
        "/proxy/stream",
        &destination,
        serde_json::json!({}),
        Some(3600),
        Some("127.0.0.1"),
    )
    .await;
    let by_query = proxy.url(&format!("/proxy/stream?token={}", token_of(&link).unwrap()));
    let by_password = proxy.url(&format!(
        "/proxy/stream?d={d}&api_password={}",
        enc(PASSWORD)
    ));
    for url in [&link, &by_query, &by_password] {
        assert_eq!(get(url).await, Ok((200, movie.clone())), "{url}");
        let part = client()
            .get(url)
            .header("Range", "bytes=5-9")
            .send()
            .await
            .unwrap();
        assert_eq!(part.status(), 206, "{url}");
        assert_eq!(part.headers()["content-range"], "bytes 5-9/1000");
        assert_eq!(part.bytes().await.unwrap(), movie[5..10]);
    }

    // Tokens that must be refused: other password, expired, other client IP.
    origin.take_hits();
    let token = |password: &str, exp: Option<u64>, ip: Option<&str>| {
        EncryptionHandler::new(password.as_bytes())
            .unwrap()
            .encrypt(&ProxyData {
                destination: destination.clone(),
                query_params: None,
                request_headers: None,
                response_headers: None,
                exp,
                ip: ip.map(String::from),
            })
            .unwrap()
    };
    for bad in [
        token("other password", None, None),
        token(PASSWORD, Some(1), None),
        token(PASSWORD, None, Some("203.0.113.9")),
    ] {
        for target in [
            format!("/_token_{bad}/proxy/stream"),
            format!("/proxy/stream?token={bad}"),
        ] {
            assert_eq!(get(&proxy.url(&target)).await.unwrap().0, 401, "{target}");
        }
    }
    assert_eq!(origin.hits().len(), 0, "refused token reached the upstream");

    let open = Proxy::start("").await;
    let origin_ts = Mock::constant(b"TS");
    let ts = enc(&origin_ts.url("/x.ts"));
    for (path, expected) in [
        (format!("/proxy/stream?d={d}"), &movie[..]),
        (format!("/proxy/stream/cover.jpg?d={ts}"), b"TS"),
        (format!("/proxy/acestream/segment.ts?d={ts}"), b"TS"),
        ("/health".to_string(), b"OK"),
    ] {
        assert_eq!(
            get(&open.url(&path)).await,
            Ok((200, expected.to_vec())),
            "{path}"
        );
    }
}
