//! Harness for `tests/warp_mode.rs`: drives the real binary next to a fake
//! `usque` and a mock upstream that can tell how a connection reached it.
//!
//! The mock upstream has three listeners:
//!
//! * `canary` - its address is what the tests put in URLs.  It works, so a
//!   request that bypasses the tunnel succeeds *and is recorded as a leak*.
//! * `tunnel` - only the fake usque knows it; it maps canary targets to it.
//! * `trap`   - a working plain HTTP proxy, used wherever a test configures
//!   "some other proxy".  In WARP mode nothing may ever connect to it.
//!
//! No test needs the real network: the fake refuses every target that is not
//! mapped, and the trap answers anything that honours the proxy variables.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

pub const EXIT_IP: &str = "198.51.100.7";
pub const COLO: &str = "TST";
/// A name no resolver can answer: reachable only if the SOCKS server gets it.
pub const NAMED_HOST: &str = "media.warp.invalid";

pub fn trace(warp: &str, ip: &str) -> String {
    format!("fl=1f1\nh=probe\nip={ip}\nts=1.2\nvisit_scheme=http\ncolo={COLO}\nwarp={warp}\ngateway=off\n")
}

pub fn video() -> Vec<u8> {
    (0..300_000u32).map(|i| (i % 251) as u8).collect()
}

/// Poll `f` until it returns a value; panic with `what` at the deadline.
pub fn eventually<T>(what: &str, secs: u64, mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(
            Instant::now() < deadline,
            "timed out after {secs}s waiting: {what}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Ports below the usual ephemeral ranges, so that no outgoing connection of a
/// parallel test can take one between the check and its use.
pub fn free_port() -> u16 {
    static NEXT: OnceLock<AtomicU16> = OnceLock::new();
    let next = NEXT.get_or_init(|| AtomicU16::new((std::process::id() % 120) as u16 * 100));
    loop {
        let port = 20_000 + next.fetch_add(1, Ordering::Relaxed) % 12_000;
        // Not checked with bind(): on macOS a listening socket can leak into a
        // process that another test starts at the same moment, which would keep
        // the port busy for good.
        if TcpStream::connect(("127.0.0.1", port)).is_err() {
            return port;
        }
    }
}

// ---------------------------------------------------------------------------
// Mock upstream
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Canary,
    Tunnel,
    Trap,
}

#[derive(Clone, Debug)]
pub struct Hit {
    pub via: Via,
    /// Request target, or `<connect>` for the TCP connection itself.
    pub path: String,
    /// The `Range` request header.
    pub range: Option<String>,
    /// Seconds since the mock started.
    pub at: f64,
}

struct MockState {
    started: Instant,
    canary: u16,
    hits: Mutex<Vec<Hit>>,
    trace: Mutex<String>,
    /// Answers for the next probes; when empty, `trace` is used.
    trace_queue: Mutex<Vec<String>>,
    probes: AtomicUsize,
}

pub struct Mock {
    state: Arc<MockState>,
    pub canary: u16,
    pub tunnel: u16,
    pub trap: u16,
}

impl Mock {
    fn start() -> Mock {
        let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
        let (canary, tunnel, trap) = (bind(), bind(), bind());
        let port = |l: &TcpListener| l.local_addr().unwrap().port();
        let state = Arc::new(MockState {
            started: Instant::now(),
            canary: port(&canary),
            hits: Mutex::default(),
            trace: Mutex::new(trace("on", EXIT_IP)),
            trace_queue: Mutex::default(),
            probes: AtomicUsize::new(0),
        });
        let mock = Mock {
            canary: port(&canary),
            tunnel: port(&tunnel),
            trap: port(&trap),
            state: state.clone(),
        };
        for (listener, via) in [
            (canary, Via::Canary),
            (tunnel, Via::Tunnel),
            (trap, Via::Trap),
        ] {
            let state = state.clone();
            std::thread::spawn(move || {
                for conn in listener.incoming().flatten() {
                    state.record(via, "<connect>", None);
                    let state = state.clone();
                    std::thread::spawn(move || {
                        let _ = state.serve(conn, via);
                    });
                }
            });
        }
        mock
    }

    pub fn set_trace(&self, body: &str) {
        *self.state.trace.lock().unwrap() = body.to_string();
    }

    /// The next `n` probes get `body`, later ones the normal answer again.
    pub fn next_probes(&self, n: usize, body: &str) {
        *self.state.trace_queue.lock().unwrap() = vec![body.to_string(); n];
    }

    pub fn probes(&self) -> usize {
        self.state.probes.load(Ordering::SeqCst)
    }

    pub fn hits(&self) -> Vec<Hit> {
        self.state.hits.lock().unwrap().clone()
    }

    pub fn tunnel_saw(&self, path: &str) -> bool {
        self.hits()
            .iter()
            .any(|h| h.via == Via::Tunnel && h.path == path)
    }

    /// When each probe arrived, in seconds since the mock started.
    pub fn probe_times(&self) -> Vec<f64> {
        let hits = self.hits();
        hits.iter()
            .filter(|h| h.path.ends_with("/trace"))
            .map(|h| h.at)
            .collect()
    }

    pub fn leaks(&self) -> Vec<Hit> {
        self.hits()
            .into_iter()
            .filter(|h| h.via != Via::Tunnel)
            .collect()
    }

    #[track_caller]
    pub fn assert_no_leak(&self) {
        let leaks = self.leaks();
        assert!(leaks.is_empty(), "traffic bypassed WARP: {leaks:?}");
    }
}

impl MockState {
    fn record(&self, via: Via, path: &str, range: Option<String>) {
        self.hits.lock().unwrap().push(Hit {
            via,
            path: path.to_string(),
            range,
            at: self.started.elapsed().as_secs_f64(),
        });
    }

    fn serve(&self, mut conn: TcpStream, via: Via) -> std::io::Result<()> {
        conn.set_nodelay(true)?;
        loop {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if conn.read(&mut byte)? == 0 {
                    return Ok(());
                }
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).to_string();
            let mut words = head.split_whitespace();
            let method = words.next().unwrap_or("").to_string();
            let target = words.next().unwrap_or("").to_string();
            let range = head.lines().find_map(|l| {
                let (name, value) = l.split_once(':')?;
                (name.eq_ignore_ascii_case("range")).then(|| value.trim().to_string())
            });
            self.record(via, &target, range.clone());
            if method == "CONNECT" {
                return conn.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            }
            // The trap gets absolute-form targets; serve them all the same.
            let path = target
                .strip_prefix("http://")
                .and_then(|r| r.find('/').map(|i| r[i..].to_string()))
                .unwrap_or(target);
            self.respond(&mut conn, &method, &path, range.as_deref())?;
        }
    }

    fn respond(
        &self,
        conn: &mut TcpStream,
        method: &str,
        path: &str,
        range: Option<&str>,
    ) -> std::io::Result<()> {
        let canary = self.canary;
        let path = path.split('?').next().unwrap();
        let (dir, file) = path.rsplit_once('/').unwrap_or(("", path));
        let (mut status, mut extra, mut body): (&str, String, Vec<u8>) = match file {
            "trace" => {
                self.probes.fetch_add(1, Ordering::SeqCst);
                let mut queue = self.trace_queue.lock().unwrap();
                let body = queue
                    .pop()
                    .unwrap_or_else(|| self.trace.lock().unwrap().clone());
                ("200 OK", String::new(), body.into())
            }
            "video.bin" => (
                "200 OK",
                "Content-Type: application/octet-stream\r\n".into(),
                video(),
            ),
            "live.m3u8" => (
                "200 OK",
                "Content-Type: application/vnd.apple.mpegurl\r\n".into(),
                format!(
                    "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:4\n#EXT-X-MEDIA-SEQUENCE:0\n\
                     #EXTINF:4,\nseg0.ts\n#EXTINF:4,\nhttp://127.0.0.1:{canary}{dir}/seg1.ts\n\
                     #EXTINF:4,\nseg2.ts\n#EXT-X-ENDLIST\n"
                )
                .into(),
            ),
            f if f.starts_with("seg") => (
                "200 OK",
                "Content-Type: video/mp2t\r\n".into(),
                format!("segment {f}").into(),
            ),
            "redirect" => (
                "302 Found",
                format!("Location: http://127.0.0.1:{canary}{dir}/video.bin\r\n"),
                vec![],
            ),
            // hop-3 -> hop-2 -> hop-1 -> hop-0 -> video.bin
            f if f.starts_with("hop-") => {
                let next = match f[4..].parse::<u32>().unwrap() {
                    0 => "video.bin".to_string(),
                    n => format!("hop-{}", n - 1),
                };
                ("302 Found", format!("Location: {next}\r\n"), vec![])
            }
            "loop" => ("302 Found", "Location: loop\r\n".into(), vec![]),
            // Every segment, and the init section, is a part of one file.
            "ranges.m3u8" => (
                "200 OK",
                "Content-Type: application/vnd.apple.mpegurl\r\n".into(),
                "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:4\n#EXT-X-MEDIA-SEQUENCE:0\n\
                 #EXT-X-MAP:URI=\"video.bin\",BYTERANGE=\"1000@0\"\n\
                 #EXTINF:4,\n#EXT-X-BYTERANGE:50000@1000\nvideo.bin\n\
                 #EXTINF:4,\n#EXT-X-BYTERANGE:50000\nvideo.bin\n\
                 #EXTINF:4,\n#EXT-X-BYTERANGE:50000\nvideo.bin\n#EXT-X-ENDLIST\n"
                    .into(),
            ),
            "redirect-named" => (
                "302 Found",
                format!("Location: http://{NAMED_HOST}{dir}/video.bin\r\n"),
                vec![],
            ),
            "endless" => {
                conn.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")?;
                loop {
                    conn.write_all(&[7u8; 4096])?;
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            "manifest.mpd" => (
                "200 OK",
                "Content-Type: application/dash+xml\r\n".into(),
                b"<?xml version=\"1.0\"?><MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\" type=\"static\" \
                  mediaPresentationDuration=\"PT8S\"><Period><AdaptationSet mimeType=\"video/mp4\">\
                  <SegmentTemplate media=\"s$Number$.m4s\" initialization=\"i.mp4\" duration=\"4\" \
                  startNumber=\"1\"/><Representation id=\"v\" bandwidth=\"1000\" codecs=\"avc1.64001f\" \
                  width=\"64\" height=\"64\"/></AdaptationSet></Period></MPD>"
                    .to_vec(),
            ),
            "epg.xml" => ("200 OK", String::new(), b"<tv/>".to_vec()),
            "list.m3u" => (
                "200 OK",
                String::new(),
                b"#EXTM3U\n#EXTINF:-1,x\nhttp://media.warp.invalid/x.ts\n".to_vec(),
            ),
            "page.html" => (
                "200 OK",
                "Content-Type: text/html\r\n".into(),
                format!("file:\"http://127.0.0.1:{canary}{dir}/v.mp4\", res: 1").into(),
            ),
            "echo" => ("200 OK", String::new(), b"echo".to_vec()),
            _ => ("404 Not Found", String::new(), vec![]),
        };
        let bounds = range.and_then(|r| r.strip_prefix("bytes=")?.split_once('-'));
        if let (Some((first, last)), "200 OK") = (bounds, status) {
            let total = body.len();
            let first: usize = first.parse().unwrap_or(0);
            let last = last.parse().unwrap_or(usize::MAX).min(total - 1);
            body = body[first..=last].to_vec();
            status = "206 Partial Content";
            extra += &format!("Content-Range: bytes {first}-{last}/{total}\r\n");
        }
        write!(
            conn,
            "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\n\r\n",
            body.len()
        )?;
        if method != "HEAD" {
            conn.write_all(&body)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// HTTP client
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct Resp {
    /// 0 when no complete response arrived.
    pub status: u16,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("not JSON ({e}), status {}: {}", self.status, self.text()))
    }
}

pub fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| tokio::runtime::Runtime::new().unwrap())
}

pub fn client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(0)
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(45))
            .build()
            .unwrap()
    })
}

/// For polling: reuses connections, because one per poll and test would use up
/// the machine's ephemeral ports.
fn polling_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap()
    })
}

pub fn http_get(url: &str) -> Resp {
    fetch(client(), url, None)
}

pub fn http_get_range(url: &str, range: Option<&str>) -> Resp {
    fetch(client(), url, range)
}

fn fetch(client: &reqwest::Client, url: &str, range: Option<&str>) -> Resp {
    runtime().block_on(async {
        let mut attempts = 0;
        let sent = loop {
            let mut request = client.get(url);
            if let Some(range) = range {
                request = request.header("range", range);
            }
            let sent = request.send().await;
            attempts += 1;
            // Busy machines lose a loopback SYN now and then.  Nothing has been
            // sent yet, so only the connection itself is tried again.
            match &sent {
                Err(e) if e.is_connect() && e.is_timeout() && attempts < 5 => continue,
                _ => break sent,
            }
        };
        let Ok(resp) = sent else {
            return Resp {
                status: 0,
                body: format!("{sent:?}").into(),
            };
        };
        let status = resp.status().as_u16();
        match resp.bytes().await {
            Ok(body) => Resp {
                status,
                body: body.to_vec(),
            },
            Err(e) => Resp {
                status: 0,
                body: e.to_string().into(),
            },
        }
    })
}

// ---------------------------------------------------------------------------
// World: temp dir + fake usque + mock upstream
// ---------------------------------------------------------------------------

pub struct World {
    pub mock: Mock,
    pub password: String,
    pub usque: PathBuf,
    control: Mutex<Value>,
    launches: AtomicUsize,
    dir: tempfile::TempDir,
}

impl World {
    pub fn new() -> World {
        let dir = tempfile::Builder::new()
            .prefix("warp-mode-")
            .tempdir()
            .unwrap();
        let mock = Mock::start();
        std::fs::create_dir_all(dir.path().join("fake/ctl")).unwrap();
        let world = World {
            password: format!("pw-{}", uuid::Uuid::new_v4()),
            usque: dir.path().join("fake/usque"),
            control: Mutex::new(json!({
                "register": ["ok"],
                "tunnel": {},
                "map": {
                    format!("127.0.0.1:{}", mock.canary): format!("127.0.0.1:{}", mock.tunnel),
                    format!("::1:{}", mock.canary): format!("127.0.0.1:{}", mock.tunnel),
                    format!("canary.localhost:{}", mock.canary): format!("127.0.0.1:{}", mock.tunnel),
                    format!("{NAMED_HOST}:80"): format!("127.0.0.1:{}", mock.tunnel),
                },
            })),
            launches: AtomicUsize::new(0),
            mock,
            dir,
        };
        world.write_control();
        world.install_usque();
        world
    }

    /// The child's environment is cleared, so `#!/usr/bin/env python3` cannot be
    /// relied on; write the interpreter's absolute path into the copy.
    pub fn install_usque(&self) {
        static PYTHON: OnceLock<String> = OnceLock::new();
        let python = PYTHON.get_or_init(|| {
            let out = Command::new("python3")
                .args(["-c", "import sys; print(sys.executable)"])
                .output()
                .expect("these tests need python3");
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        });
        let script = include_str!("fake_usque.py");
        let (_, rest) = script.split_once('\n').unwrap();
        let new = self.usque.with_extension("new");
        std::fs::write(&new, format!("#!{python} -ISu\n{rest}")).unwrap();
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&new, &self.usque).unwrap();
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    pub fn state_file(&self) -> PathBuf {
        self.path("var/warp/config.json")
    }

    fn write_control(&self) {
        let ctl = self.path("fake/ctl");
        let new = ctl.join("control.new");
        std::fs::write(&new, self.control.lock().unwrap().to_string()).unwrap();
        std::fs::rename(new, ctl.join("control.json")).unwrap();
    }

    pub fn set(&self, key: &str, value: Value) {
        self.control.lock().unwrap()[key] = value;
        self.write_control();
    }

    /// Same behaviour for every transport.
    pub fn tunnel(&self, mode: &str) {
        self.set(
            "tunnel",
            json!({"quic": mode, "http2": mode, "quic6": mode}),
        );
    }

    /// Everything the fake recorded under the given event name.
    pub fn events(&self, name: &str) -> Vec<Value> {
        let raw = std::fs::read_to_string(self.path("fake/ctl/events.jsonl")).unwrap_or_default();
        raw.lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["ev"] == name)
            .collect()
    }

    pub fn transports(&self) -> Vec<String> {
        self.events("socks")
            .iter()
            .map(|e| e["transport"].as_str().unwrap().to_string())
            .collect()
    }

    pub fn last_socks(&self) -> Value {
        self.events("socks").pop().expect("no tunnel was started")
    }

    /// Kill the running tunnel process the hard way.
    pub fn kill_tunnel(&self) {
        signal("KILL", self.last_socks()["pid"].as_u64().unwrap() as u32);
    }

    /// Make the running tunnel process end with this status.
    pub fn exit_tunnel(&self, status: i32) {
        std::fs::write(self.path("fake/ctl/exit_new"), status.to_string()).unwrap();
        std::fs::rename(
            self.path("fake/ctl/exit_new"),
            self.path("fake/ctl/exit_now"),
        )
        .unwrap();
    }

    /// URL on the canary listener.
    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.mock.canary)
    }

    /// Environment of a WARP-enabled server that otherwise uses defaults.
    /// The proxy variables point at the trap: they must neither be used by the
    /// server nor reach the child.
    pub fn server(&self) -> Launch<'_> {
        let trap = format!("http://127.0.0.1:{}", self.mock.trap);
        let mut launch = self
            .plain_server()
            .env("APP__WARP__ENABLED", "true")
            .env("APP__WARP__BINARY", self.usque.to_str().unwrap())
            .env(
                "APP__WARP__STATE_DIR",
                self.path("var/warp").to_str().unwrap(),
            )
            .env("APP__WARP__PROBE_URL", &self.url("/cdn-cgi/trace"))
            .env("APP__WARP__PROBE_INTERVAL", "1");
        for var in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            launch = launch.env(var, &trap).env(&var.to_lowercase(), &trap);
        }
        launch
    }

    /// Environment without any WARP or proxy variable.
    pub fn plain_server(&self) -> Launch<'_> {
        let launch = Launch {
            world: self,
            port: free_port(),
            env: BTreeMap::new(),
        };
        let port = launch.port.to_string();
        launch
            // No directory with a real usque, ever.
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.dir.path().to_str().unwrap())
            .env("TMPDIR", self.dir.path().to_str().unwrap())
            .env("APP__SERVER__HOST", "127.0.0.1")
            .env("APP__SERVER__PORT", &port)
            .env("APP__SERVER__WORKERS", "2")
            .env("APP__AUTH__API_PASSWORD", &self.password)
            // `/proxy/forward` refuses local names unless they are listed.
            .env(
                "APP__FORWARD__ALLOWED_HOSTS",
                &format!("127.0.0.1,canary.localhost,{NAMED_HOST}"),
            )
            .env("APP__PROXY__CONNECT_TIMEOUT", "10")
            .env("APP__PROXY__REQUEST_TIMEOUT_FACTOR", "1")
    }
}

// ---------------------------------------------------------------------------
// The server under test
// ---------------------------------------------------------------------------

pub struct Launch<'w> {
    world: &'w World,
    port: u16,
    env: BTreeMap<String, String>,
}

impl<'w> Launch<'w> {
    pub fn env(mut self, key: &str, value: &str) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    pub fn unset(mut self, key: &str) -> Self {
        self.env.remove(key);
        self
    }

    pub fn spawn(self) -> Server<'w> {
        let n = self.world.launches.fetch_add(1, Ordering::Relaxed);
        let log = self.world.path(&format!("server-{n}.log"));
        let out = std::fs::File::create(&log).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_mediaflow-proxy-light"))
            .env_clear()
            .envs(&self.env)
            .current_dir(self.world.dir.path())
            .stdin(Stdio::null())
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .spawn()
            .unwrap();
        Server {
            world: self.world,
            port: self.port,
            child: Mutex::new(child),
            spawned: Instant::now(),
            log,
        }
    }

    /// Spawn and wait until the port answers `/health`.
    pub fn listening(self) -> Server<'w> {
        let server = self.spawn();
        server.wait_listening(45);
        server
    }

    /// Spawn and wait until the tunnel is up.
    pub fn connected(self) -> Server<'w> {
        let server = self.listening();
        server.wait_state("connected", 45);
        server
    }
}

pub struct Server<'w> {
    world: &'w World,
    pub port: u16,
    child: Mutex<Child>,
    pub spawned: Instant,
    log: PathBuf,
}

impl Server<'_> {
    pub fn log(&self) -> String {
        String::from_utf8_lossy(&std::fs::read(&self.log).unwrap()).to_string()
    }

    pub fn exited(&self) -> Option<ExitStatus> {
        self.child.lock().unwrap().try_wait().unwrap()
    }

    pub fn wait_exit(&self, what: &str, secs: u64) -> ExitStatus {
        eventually(what, secs, || self.exited())
    }

    pub fn terminate(&self) {
        signal("TERM", self.child.lock().unwrap().id());
    }

    pub fn is_listening(&self) -> bool {
        TcpStream::connect(("127.0.0.1", self.port)).is_ok()
    }

    pub fn wait_listening(&self, secs: u64) {
        eventually("the server listens and /health is 200", secs, || {
            if let Some(status) = self.exited() {
                panic!("the server exited during startup: {status}");
            }
            (self.poll("/health").status == 200).then_some(())
        });
    }

    pub fn raw(&self, path_and_query: &str) -> Resp {
        http_get(&format!("http://127.0.0.1:{}{path_and_query}", self.port))
    }

    fn poll(&self, path_and_query: &str) -> Resp {
        let url = format!("http://127.0.0.1:{}{path_and_query}", self.port);
        fetch(polling_client(), &url, None)
    }

    /// GET with the API password and percent-encoded parameters.
    pub fn get(&self, path: &str, params: &[(&str, &str)]) -> Resp {
        self.raw(&self.query(path, params))
    }

    pub fn query(&self, path: &str, params: &[(&str, &str)]) -> String {
        let mut target = format!("{path}?api_password={}", self.world.password);
        for (k, v) in params {
            target += &format!("&{k}={}", urlencoding::encode(v));
        }
        target
    }

    pub fn status(&self) -> Value {
        let resp = self.poll(&self.query("/warp/status", &[]));
        assert_eq!(
            resp.status,
            200,
            "GET /warp/status with the API password must answer 200, got: {}",
            resp.text()
        );
        resp.json()
    }

    pub fn wait_state(&self, state: &str, secs: u64) -> Value {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            let status = self.status();
            if status["state"] == state {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "WARP state is not `{state}` after {secs}s: {status}; tunnels tried: {:?}, \
                 their exits: {:?}, registrations: {}",
                self.world.transports(),
                self.world.events("exit"),
                self.world.events("register").len(),
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn wait_not_connected(&self, secs: u64) -> Value {
        eventually("WARP is reported as not connected", secs, || {
            let status = self.status();
            (status["state"] != "connected").then_some(status)
        })
    }

    #[track_caller]
    pub fn assert_streams(&self, url: &str) {
        let resp = self.get("/proxy/stream", &[("d", url)]);
        assert_eq!(resp.status, 200, "streaming {url}: {}", resp.text());
        assert!(resp.body == video(), "body of {url} is not what was sent");
    }

    #[track_caller]
    pub fn assert_stream_fails(&self, url: &str) {
        let resp = self.get("/proxy/stream", &[("d", url)]);
        assert!(
            resp.status >= 500,
            "streaming {url} with WARP down must answer an error, got {} with {} bytes",
            resp.status,
            resp.body.len()
        );
    }
}

impl Drop for Server<'_> {
    fn drop(&mut self) {
        let mut child = self.child.lock().unwrap();
        let _ = child.kill();
        let _ = child.wait();
        // The fake ends by itself as soon as `World` removes its directory.
        if std::thread::panicking() {
            let log = std::fs::read_to_string(&self.log).unwrap_or_default();
            let lines: Vec<_> = log.lines().collect();
            eprintln!("--- end of {}", self.log.display());
            for line in &lines[lines.len().saturating_sub(25)..] {
                eprintln!("{line}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Processes and files
// ---------------------------------------------------------------------------

pub fn signal(name: &str, pid: u32) {
    let _ = Command::new("kill")
        .args([&format!("-{name}"), &pid.to_string()])
        .stderr(Stdio::null())
        .status();
}

pub fn is_running(pid: u32) -> bool {
    // A zombie nobody reaps (pid 1 in some containers) is not running.
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        return !stat.rsplit(") ").next().unwrap_or("").starts_with('Z');
    }
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

pub fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// A complete identity, as usque writes it, with unique secrets.
pub fn identity(label: &str) -> Value {
    let secret = |kind: &str| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(format!(
            "{label}-{kind}-{}{}",
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4()
        ))
    };
    json!({
        "private_key": secret("private"),
        "endpoint_v4": "162.159.198.1",
        "endpoint_v6": "2606:4700:103::1",
        "endpoint_h2_v4": "162.159.198.2",
        "endpoint_h2_v6": "2606:4700:103::2",
        "endpoint_pub_key": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE6mUNDbp16fo85VyyC+I4Gn511xcH\nAp8kebN5o3CANp9a1A05ICBH2wDfbvHPYan0Drzs6J12TTI7uveRkCR0bA==\n-----END PUBLIC KEY-----\n",
        "id": uuid::Uuid::new_v4().to_string(),
        "access_token": secret("access"),
        "ipv4": "172.16.0.2",
        "ipv6": "2606:4700:110:8a36:df92:102a:9602:fa18",
    })
}
