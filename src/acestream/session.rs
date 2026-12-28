//! Acestream session registry.
//!
//! Manages sessions with the local Acestream engine. Each session is started
//! by calling `/ace/manifest.m3u8?format=json&pid=<uuid>` which returns the
//! engine-assigned `playback_url` (containing the `access_token`) plus
//! `stat_url` and `command_url` for lifecycle management.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use futures::Stream;
use serde::Deserialize;
use tokio::sync::watch;
use uuid::Uuid;

const DEFAULT_GRACE: Duration = Duration::from_secs(30);
const SESSION_STALE_TTL: Duration = Duration::from_secs(300);

// ---------------------------------------------------------------------------
// Engine JSON response
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct EngineJsonResponse {
    response: Option<EngineResponse>,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EngineResponse {
    playback_url: Option<String>,
    stat_url: Option<String>,
    command_url: Option<String>,
    #[serde(default)]
    is_live: u8,
    playback_session_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Session data
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct AcestreamSession {
    pub infohash: String,
    pub pid: String,
    /// Full playback URL. In premium/JSON mode contains `access_token`.
    /// In free mode this is just `http://127.0.0.1:<port>/ace/manifest.m3u8?id=<id>`.
    pub playback_url: String,
    pub command_url: Option<String>,
    pub stat_url: Option<String>,
    pub playback_session_id: Option<String>,
    pub is_live: bool,
    /// True when the engine's JSON API was unavailable (premium required).
    /// In free mode only HLS manifest works; getstream returns 500.
    pub is_free_mode: bool,
    pub created_at: Instant,
    pub last_access: Instant,
    /// Number of active streaming clients sharing this engine session.
    pub client_count: Arc<AtomicUsize>,
}

impl AcestreamSession {
    pub fn touch(&mut self) {
        self.last_access = Instant::now();
    }

    pub fn is_stale(&self, ttl: Duration) -> bool {
        self.last_access.elapsed() > ttl
    }

    fn has_viewers(&self) -> bool {
        self.client_count.load(Ordering::SeqCst) > 0
    }
}

enum InitError {
    /// The engine's own `error` field.
    Engine(String),
    Transport(String),
}

/// Releases the creation slot even if the creating request is dropped.
struct CreationSlot {
    inner: Arc<Inner>,
    key: String,
    _done: watch::Sender<()>,
}

impl Drop for CreationSlot {
    fn drop(&mut self) {
        self.inner.creating.remove(&self.key);
    }
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

struct Inner {
    sessions: DashMap<String, AcestreamSession>,
    /// One in-flight creation per infohash. Waiters hold the receiver; it
    /// closes when the creator finishes or is cancelled.
    creating: DashMap<String, watch::Receiver<()>>,
    /// Short-lived HTTP client for engine control calls (stat, stop, session init).
    client: reqwest::Client,
    /// Streaming HTTP client for /ace/getstream — NO overall timeout so a live
    /// MPEG-TS connection is never killed by the request_timeout_factor limit.
    stream_client: reqwest::Client,
    grace: Duration,
    stale_ttl: Duration,
}

#[derive(Clone)]
pub struct AcestreamSessionManager {
    inner: Arc<Inner>,
}

impl Default for AcestreamSessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AcestreamSessionManager {
    pub fn new() -> Self {
        let manager = Self::with_limits(DEFAULT_GRACE, SESSION_STALE_TTL);
        manager.spawn_reaper();
        manager
    }

    pub(crate) fn with_limits(grace: Duration, stale_ttl: Duration) -> Self {
        Self {
            inner: Arc::new(Inner {
                sessions: DashMap::new(),
                creating: DashMap::new(),
                client: reqwest::Client::builder()
                    .timeout(Duration::from_secs(30))
                    .build()
                    .unwrap_or_default(),
                stream_client: reqwest::Client::builder()
                    .connect_timeout(Duration::from_secs(30))
                    // Deliberately no .timeout() — live MPEG-TS streams run indefinitely.
                    .no_gzip()
                    .no_deflate()
                    .no_brotli()
                    .build()
                    .unwrap_or_default(),
                grace,
                stale_ttl,
            }),
        }
    }

    pub(crate) fn spawn_reaper(&self) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let manager = self.clone();
        let grace = self.inner.grace;
        let interval = (grace / 4).clamp(Duration::from_millis(25), Duration::from_secs(5));
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip the immediate first tick.
            interval.tick().await;
            loop {
                interval.tick().await;
                manager.reap_idle_once().await;
            }
        });
    }

    fn lookup_valid(&self, infohash: &str) -> Option<AcestreamSession> {
        let mut entry = self.inner.sessions.get_mut(infohash)?;
        let has_viewers = entry.has_viewers();
        if has_viewers || !entry.is_stale(self.inner.stale_ttl) {
            entry.touch();
            return Some(entry.clone());
        }
        None
    }

    fn take_stale_idle(&self, infohash: &str) -> Option<AcestreamSession> {
        match self.inner.sessions.entry(infohash.to_string()) {
            Entry::Occupied(entry)
                if !entry.get().has_viewers() && entry.get().is_stale(self.inner.stale_ttl) =>
            {
                Some(entry.remove())
            }
            _ => None,
        }
    }

    /// Get an existing live session or start a new one with the engine.
    ///
    /// Concurrent first requests for the same id are coalesced so only one
    /// engine session is created.
    pub async fn get_or_create(
        &self,
        engine_host: &str,
        engine_port: u16,
        infohash: &str,
        content_id: Option<&str>,
        access_token: Option<&str>,
    ) -> Result<AcestreamSession, String> {
        loop {
            if let Some(session) = self.lookup_valid(infohash) {
                return Ok(session);
            }

            let slot = match self.inner.creating.entry(infohash.to_string()) {
                Entry::Vacant(vacant) => {
                    let (tx, rx) = watch::channel(());
                    vacant.insert(rx);
                    Ok(CreationSlot {
                        inner: Arc::clone(&self.inner),
                        key: infohash.to_string(),
                        _done: tx,
                    })
                }
                Entry::Occupied(occupied) => Err(occupied.get().clone()),
            };

            let _slot = match slot {
                Ok(slot) => slot,
                Err(mut rx) => {
                    // Errors once the creator drops its slot.
                    let _ = rx.changed().await;
                    continue;
                }
            };

            // Re-check after claiming in case a creator just finished.
            if let Some(session) = self.lookup_valid(infohash) {
                return Ok(session);
            }
            if let Some(old) = self.take_stale_idle(infohash) {
                self.spawn_stop_task(old.command_url, old.infohash);
            }
            let session = self
                .create_session(engine_host, engine_port, infohash, content_id, access_token)
                .await?;
            self.inner
                .sessions
                .insert(infohash.to_string(), session.clone());
            return Ok(session);
        }
    }

    async fn create_session(
        &self,
        engine_host: &str,
        engine_port: u16,
        infohash: &str,
        content_id: Option<&str>,
        access_token: Option<&str>,
    ) -> Result<AcestreamSession, String> {
        let pid = Uuid::new_v4().to_string();

        // Append static access_token if configured (required on some Android engine builds)
        let token_suffix = access_token
            .filter(|t| !t.is_empty())
            .map(|t| format!("&token={}", urlencoding::encode(t)))
            .unwrap_or_default();

        // Mirror Python's parameter name choice:
        //   content_id provided (user sent ?id=xxx)  → use `id=`
        //   no content_id (user sent ?infohash=xxx)  → use `infohash=`
        let (id_key, id_param) = match content_id {
            Some(cid) => ("id", cid),
            None => ("infohash", infohash),
        };
        let id_param = urlencoding::encode(id_param);

        let json_url = format!(
            "http://{engine_host}:{engine_port}/ace/manifest.m3u8\
             ?format=json&pid={pid}&{id_key}={id_param}{token_suffix}"
        );

        tracing::debug!("Acestream JSON init for {}:{engine_port}", engine_host);

        let (playback_url, command_url, stat_url, is_free_mode) = match self
            .try_json_session(&json_url, engine_host, engine_port)
            .await
        {
            Ok((url, cmd, stat)) => (url, cmd, stat, false),
            Err(InitError::Transport(e)) => return Err(e),
            Err(InitError::Engine(e)) => {
                tracing::warn!("Acestream JSON init error: {e}");
                if is_premium_error(&e) {
                    tracing::info!(
                        "Acestream engine requires premium for JSON API — \
                         falling back to direct HLS mode (free tier)"
                    );
                    let url = format!(
                        "http://{engine_host}:{engine_port}/ace/manifest.m3u8?{id_key}={id_param}{token_suffix}"
                    );
                    let cmd = Some(format!(
                        "http://{engine_host}:{engine_port}/ace/cmd?pid={pid}"
                    ));
                    let stat = Some(format!("http://{engine_host}:{engine_port}/ace/stat/{pid}"));
                    (url, cmd, stat, true)
                } else {
                    return Err(e);
                }
            }
        };

        Ok(AcestreamSession {
            infohash: infohash.to_string(),
            pid,
            playback_url,
            command_url,
            stat_url,
            playback_session_id: None,
            is_live: true,
            is_free_mode,
            created_at: Instant::now(),
            last_access: Instant::now(),
            client_count: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Try the JSON session init endpoint, returning (playback_url, command_url, stat_url).
    async fn try_json_session(
        &self,
        url: &str,
        engine_host: &str,
        engine_port: u16,
    ) -> Result<(String, Option<String>, Option<String>), InitError> {
        let resp = self.inner.client.get(url).send().await.map_err(|e| {
            InitError::Transport(format!("Engine request failed: {}", e.without_url()))
        })?;

        if !resp.status().is_success() {
            return Err(InitError::Transport(format!(
                "Engine returned HTTP {}",
                resp.status()
            )));
        }

        let body: EngineJsonResponse = resp.json().await.map_err(|e| {
            InitError::Transport(format!("Engine JSON parse error: {}", e.without_url()))
        })?;

        if let Some(err) = body.error {
            // Keep the engine's own error text; only is_premium_error() decides
            // whether this is a premium restriction.
            return Err(InitError::Engine(err));
        }

        let engine = body.response.ok_or_else(|| {
            InitError::Transport("Engine response missing 'response' field".to_string())
        })?;

        let playback_url = engine.playback_url.ok_or_else(|| {
            InitError::Transport("Engine response missing playback_url".to_string())
        })?;

        Ok((
            rewrite_engine_host(playback_url, engine_host, engine_port),
            engine
                .command_url
                .map(|s| rewrite_engine_host(s, engine_host, engine_port)),
            engine
                .stat_url
                .map(|s| rewrite_engine_host(s, engine_host, engine_port)),
        ))
    }

    /// Open a raw MPEG-TS stream from the Acestream engine's getstream endpoint.
    pub async fn open_ts_stream(
        &self,
        ts_url: &str,
    ) -> Result<impl Stream<Item = Result<Bytes, String>>, String> {
        let response = self
            .inner
            .stream_client
            .get(ts_url)
            .send()
            .await
            .map_err(|e| format!("Acestream getstream connect failed: {}", e.without_url()))?;

        if !response.status().is_success() {
            return Err(format!(
                "Acestream getstream returned HTTP {}",
                response.status()
            ));
        }

        use futures::StreamExt;
        Ok(response
            .bytes_stream()
            .map(|r| r.map_err(|e| format!("Acestream stream read error: {}", e.without_url()))))
    }

    /// Increment the client count for a specific session instance.
    pub fn increment_client(&self, session: &AcestreamSession) {
        session.client_count.fetch_add(1, Ordering::SeqCst);
        self.touch_session(&session.infohash);
    }

    /// Decrement the viewer count. An idle session stays registered so that a
    /// reconnect reuses it; the reaper stops it after the grace time. A session
    /// that was already replaced is stopped when its last viewer leaves.
    pub fn release_client(&self, session: &AcestreamSession) {
        let Ok(prev) = session
            .client_count
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        else {
            return;
        };
        if prev != 1 {
            return;
        }
        match self.inner.sessions.get_mut(&session.infohash) {
            Some(mut entry) if entry.pid == session.pid => entry.touch(),
            _ => self.spawn_stop_task(session.command_url.clone(), session.infohash.clone()),
        }
    }

    fn spawn_stop_task(&self, command_url: Option<String>, infohash: String) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let manager = self.clone();
        tokio::spawn(async move {
            manager.send_stop_command(&infohash, command_url).await;
        });
    }

    /// Update last-access for an existing session (e.g. manifest segment fetch).
    pub fn touch_session(&self, infohash: &str) {
        if let Some(mut entry) = self.inner.sessions.get_mut(infohash) {
            entry.touch();
        }
    }

    /// Remove this exact session instance from the registry, stopping it at
    /// the engine if nobody is watching it.
    pub fn invalidate_session(&self, session: &AcestreamSession) {
        let removed = match self.inner.sessions.entry(session.infohash.clone()) {
            Entry::Occupied(entry) if entry.get().pid == session.pid => Some(entry.remove()),
            _ => None,
        };
        if let Some(old) = removed.filter(|s| !s.has_viewers()) {
            self.spawn_stop_task(old.command_url, old.infohash);
        }
    }

    async fn send_stop_command(&self, infohash: &str, command_url: Option<String>) {
        if let Some(url) = command_url {
            let stop_url = if url.contains('?') {
                format!("{url}&method=stop")
            } else {
                format!("{url}?method=stop")
            };
            tracing::info!("Acestream: stopping session {infohash:.16}");
            let _ = self
                .inner
                .client
                .get(&stop_url)
                .timeout(Duration::from_secs(5))
                .send()
                .await;
        }
    }

    /// Stop and remove idle sessions (no viewers, no access for the grace period).
    pub async fn reap_idle_once(&self) {
        let now = Instant::now();
        let mut idle: Vec<(String, String)> = Vec::new();
        {
            for entry in self.inner.sessions.iter() {
                if !entry.has_viewers()
                    && now.saturating_duration_since(entry.last_access) >= self.inner.grace
                {
                    idle.push((entry.infohash.clone(), entry.pid.clone()));
                }
            }
        }
        for (infohash, pid) in idle {
            let removed = match self.inner.sessions.entry(infohash.clone()) {
                Entry::Occupied(entry)
                    if entry.get().pid == pid
                        && !entry.get().has_viewers()
                        && entry.get().last_access.elapsed() >= self.inner.grace =>
                {
                    Some(entry.remove())
                }
                _ => None,
            };
            if let Some(session) = removed {
                tracing::info!("Acestream reaping idle session {:.16}", session.infohash);
                self.send_stop_command(&session.infohash, session.command_url)
                    .await;
            }
        }
    }

    /// Status snapshot for `/proxy/acestream/status`.
    pub fn list_sessions(&self) -> Vec<serde_json::Value> {
        let mut out: Vec<serde_json::Value> = self
            .inner
            .sessions
            .iter()
            .map(|entry| {
                let count = entry.client_count.load(Ordering::SeqCst);
                serde_json::json!({
                    "infohash": entry.infohash,
                    "pid": entry.pid,
                    "client_count": count,
                    "age_seconds": entry.created_at.elapsed().as_secs(),
                    "is_live": entry.is_live,
                    "is_free_mode": entry.is_free_mode,
                })
            })
            .collect();
        out.sort_by(|a, b| {
            a.get("infohash")
                .and_then(|v| v.as_str())
                .cmp(&b.get("infohash").and_then(|v| v.as_str()))
        });
        out
    }
}

/// Returns true only when the engine's own error text indicates premium.
pub(crate) fn is_premium_error(e: &str) -> bool {
    e.to_lowercase().contains("premium")
}

/// Rewrite the host:port in a URL returned by the acestream engine.
fn rewrite_engine_host(url: String, engine_host: &str, engine_port: u16) -> String {
    let host_is_local = matches!(engine_host, "localhost" | "127.0.0.1" | "::1");
    if host_is_local {
        return url;
    }
    let replacement = format!("{engine_host}:{engine_port}");
    url.replace(&format!("localhost:{engine_port}"), &replacement)
        .replace(&format!("127.0.0.1:{engine_port}"), &replacement)
        .replace(&format!("[::1]:{engine_port}"), &replacement)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    pub(crate) struct MockEngine {
        pub(crate) port: u16,
        hits: Arc<Mutex<Vec<String>>>,
        delay: Duration,
    }

    impl MockEngine {
        pub(crate) async fn start(delay: Duration) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock engine");
            let port = listener.local_addr().expect("addr").port();
            let hits = Arc::new(Mutex::new(Vec::new()));
            let hits_clone = Arc::clone(&hits);
            let playback_hits = Arc::new(AtomicUsize::new(0));
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let hits = Arc::clone(&hits_clone);
                    let playback_hits = Arc::clone(&playback_hits);
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                        let target = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/")
                            .to_string();
                        hits.lock().unwrap().push(target.clone());

                        if delay > Duration::ZERO {
                            tokio::time::sleep(delay).await;
                        }

                        let (status, body) = if target.starts_with("/ace/manifest.m3u8") {
                            if target.contains("format=json") {
                                if target.contains("id=err") {
                                    ("200 OK", r#"{"error":"engine busy"}"#.to_string())
                                } else if target.contains("id=prem") {
                                    ("200 OK", r#"{"error":"premium required"}"#.to_string())
                                } else {
                                    let pid = target
                                        .split("pid=")
                                        .nth(1)
                                        .and_then(|s| s.split('&').next())
                                        .unwrap_or("p");
                                    (
                                        "200 OK",
                                        format!(
                                            r#"{{"response":{{"playback_url":"http://127.0.0.1:{port}/ace/m/{pid}.m3u8?access_token=tok","command_url":"http://127.0.0.1:{port}/ace/cmd?pid={pid}","stat_url":"http://127.0.0.1:{port}/ace/stat/{pid}","is_live":1}}}}"#
                                        ),
                                    )
                                }
                            } else {
                                (
                                    "200 OK",
                                    "#EXTM3U\n#EXTINF:4,\nhttp://127.0.0.1:9999/seg.ts\n"
                                        .to_string(),
                                )
                            }
                        } else if target.starts_with("/ace/m/") {
                            // The first playback URL is dead.
                            if playback_hits.fetch_add(1, Ordering::SeqCst) == 0 {
                                ("403 Forbidden", String::new())
                            } else {
                                (
                                    "200 OK",
                                    format!(
                                        "#EXTM3U\n#EXTINF:4,\nhttp://127.0.0.1:{port}/seg.ts\n"
                                    ),
                                )
                            }
                        } else if target.starts_with("/seg.ts") {
                            ("200 OK", "segment-bytes".to_string())
                        } else if target.starts_with("/ace/cmd") {
                            ("200 OK", "{}".to_string())
                        } else {
                            ("404 Not Found", String::new())
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    });
                }
            });
            Self { port, hits, delay }
        }

        pub(crate) fn count_start(&self) -> usize {
            self.hits
                .lock()
                .unwrap()
                .iter()
                .filter(|t| t.starts_with("/ace/manifest.m3u8") && t.contains("format=json"))
                .count()
        }

        pub(crate) fn count_stop(&self) -> usize {
            self.hits
                .lock()
                .unwrap()
                .iter()
                .filter(|t| t.starts_with("/ace/cmd") && t.contains("method=stop"))
                .count()
        }
    }

    /// Wait for stop commands to arrive; loopback connects can be slow.
    async fn wait_for_stops(engine: &MockEngine, n: usize) {
        for _ in 0..500 {
            if engine.count_stop() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[test]
    fn premium_error_only_matches_engine_premium_text() {
        assert!(is_premium_error("premium required"));
        assert!(is_premium_error("Please activate Premium"));
        assert!(!is_premium_error("engine busy"));
        assert!(!is_premium_error("Engine returned HTTP 500"));
        assert!(!is_premium_error("Engine response missing playback_url"));
    }

    #[tokio::test]
    async fn singleflight_creates_one_engine_session_across_clones() {
        let engine = MockEngine::start(Duration::from_millis(60)).await;
        let mgr =
            AcestreamSessionManager::with_limits(Duration::from_secs(5), Duration::from_secs(5));
        let mgr2 = mgr.clone();
        let host = "127.0.0.1";
        let port = engine.port;
        let (a, b) = tokio::join!(
            mgr.get_or_create(host, port, "abc123", Some("abc123"), None),
            mgr2.get_or_create(host, port, "abc123", Some("abc123"), None)
        );
        let a = a.expect("first session");
        let b = b.expect("second session");
        assert_eq!(a.pid, b.pid, "simultaneous requests must share one session");
        assert_eq!(engine.count_start(), 1);
        assert_eq!(mgr.list_sessions().len(), 1);
    }

    #[tokio::test]
    async fn viewer_session_is_never_stale_and_one_leaving_keeps_other() {
        let engine = MockEngine::start(Duration::ZERO).await;
        let mgr = AcestreamSessionManager::with_limits(
            Duration::from_millis(60),
            Duration::from_millis(30),
        );
        let session = mgr
            .get_or_create("127.0.0.1", engine.port, "viewer", Some("viewer"), None)
            .await
            .expect("session");

        mgr.increment_client(&session);
        mgr.increment_client(&session);
        tokio::time::sleep(Duration::from_millis(80)).await; // beyond stale TTL
        let again = mgr
            .get_or_create("127.0.0.1", engine.port, "viewer", Some("viewer"), None)
            .await
            .expect("existing session");
        assert_eq!(
            again.pid, session.pid,
            "session with viewers must not be stale"
        );
        assert_eq!(engine.count_start(), 1);

        mgr.spawn_reaper();
        mgr.release_client(&session);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            engine.count_stop(),
            0,
            "one viewer leaving must not stop the stream"
        );
        assert_eq!(mgr.list_sessions().len(), 1);
        assert_eq!(mgr.list_sessions()[0]["client_count"], 1);

        mgr.release_client(&session);
        // A reconnect within the grace time reuses the engine session.
        let back = mgr
            .get_or_create("127.0.0.1", engine.port, "viewer", Some("viewer"), None)
            .await
            .expect("session");
        assert_eq!(back.pid, session.pid);
        wait_for_stops(&engine, 1).await;
        assert_eq!(
            engine.count_stop(),
            1,
            "last viewer leaving stops after grace"
        );
        assert!(mgr.list_sessions().is_empty());
    }

    #[tokio::test]
    async fn cancelled_creator_does_not_wedge_the_id() {
        let engine = MockEngine::start(Duration::from_millis(80)).await;
        let mgr =
            AcestreamSessionManager::with_limits(Duration::from_secs(5), Duration::from_secs(5));
        let port = engine.port;
        let first = tokio::time::timeout(
            Duration::from_millis(20),
            mgr.get_or_create("127.0.0.1", port, "c", Some("c"), None),
        )
        .await;
        assert!(first.is_err(), "first creator is cancelled");
        tokio::time::timeout(
            Duration::from_secs(5),
            mgr.get_or_create("127.0.0.1", port, "c", Some("c"), None),
        )
        .await
        .expect("must not hang")
        .expect("session");
    }

    #[tokio::test]
    async fn replaced_session_is_stopped_when_its_last_viewer_leaves() {
        let engine = MockEngine::start(Duration::ZERO).await;
        let mgr =
            AcestreamSessionManager::with_limits(Duration::from_secs(5), Duration::from_secs(5));
        let old = mgr
            .get_or_create("127.0.0.1", engine.port, "r", Some("r"), None)
            .await
            .expect("session");
        mgr.increment_client(&old);
        mgr.invalidate_session(&old);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(engine.count_stop(), 0, "still watched");
        mgr.release_client(&old);
        wait_for_stops(&engine, 1).await;
        assert_eq!(engine.count_stop(), 1);
    }

    #[tokio::test]
    async fn idle_manifest_only_session_is_reaped_after_grace() {
        let engine = MockEngine::start(Duration::ZERO).await;
        let mgr =
            AcestreamSessionManager::with_limits(Duration::from_millis(50), Duration::from_secs(5));
        mgr.get_or_create("127.0.0.1", engine.port, "idle", Some("idle"), None)
            .await
            .expect("session");
        tokio::time::sleep(Duration::from_millis(80)).await;
        mgr.reap_idle_once().await;
        assert!(mgr.list_sessions().is_empty());
        assert_eq!(engine.count_stop(), 1);
        mgr.reap_idle_once().await;
        assert_eq!(engine.count_stop(), 1, "reaper must not stop twice");
    }

    #[tokio::test]
    async fn generic_engine_error_is_not_premium_fallback() {
        let engine = MockEngine::start(Duration::ZERO).await;
        let mgr =
            AcestreamSessionManager::with_limits(Duration::from_secs(5), Duration::from_secs(5));
        let err = mgr
            .get_or_create("127.0.0.1", engine.port, "x", Some("err"), None)
            .await
            .expect_err("generic error must fail");
        assert_eq!(err, "engine busy");

        let prem = mgr
            .get_or_create("127.0.0.1", engine.port, "y", Some("prem"), None)
            .await
            .expect("premium error falls back to free mode");
        assert!(prem.is_free_mode);
    }
}
