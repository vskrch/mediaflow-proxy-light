/// HLS segment pre-buffer.
///
/// When a client fetches a playlist, the pre-buffer background-fetches the next
/// N segments after the one being played so they are warm in the local cache
/// when the player requests them.
///
/// Design:
/// - One `PlaylistPrefetcher` per unique playlist URL (shared across clients)
///   with an eager, byte-bounded segment cache and a shared in-flight map so a
///   segment is fetched from upstream only once even when a player asks for it
///   while it is being prefetched.
/// - All upstream requests go through the shared `StreamManager` (proxy,
///   routes, verify_ssl, User-Agent and per-host limiter).
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::{mapref::entry::Entry, DashMap};
use futures::future::{BoxFuture, Shared};
use futures::{FutureExt, StreamExt};
use moka::future::Cache;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::str::FromStr;
use tokio::sync::{Mutex, Semaphore, SemaphorePermit};
use tokio::time::timeout;

#[cfg(test)]
use crate::config::ProxyConfig;
use crate::error::AppError;
use crate::proxy::stream::StreamManager;

/// Total byte budget for cached HLS segment bodies.
pub const MAX_TOTAL_CACHE_BYTES: u64 = 128 * 1024 * 1024;
/// Segments larger than this are never cached.
pub const MAX_CACHED_SEGMENT_BYTES: usize = 32 * 1024 * 1024;
/// Bytes that unfinished prefetches may hold together. A prefetch that would
/// exceed it is dropped, and the player's own request fetches the segment.
const MAX_IN_FLIGHT_BYTES: usize = 128 * 1024 * 1024;
const SEGMENT_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a player waits for an unfinished prefetch before its own request
/// streams the segment. Players give up after about 10 s without a byte.
const IN_FLIGHT_WAIT: Duration = Duration::from_secs(7);

/// Configuration for the global HLS pre-buffer pool.
#[derive(Debug, Clone)]
pub struct PrebufferConfig {
    /// Number of segments to pre-fetch ahead.
    pub segments_ahead: usize,
    /// Maximum number of prefetchers held simultaneously.
    pub max_prefetchers: usize,
    /// Evict a prefetcher if idle for this duration.
    pub inactivity_timeout: Duration,
    /// TTL for cached segment bytes.
    pub segment_cache_ttl: Duration,
}

impl Default for PrebufferConfig {
    fn default() -> Self {
        Self {
            segments_ahead: 5,
            max_prefetchers: 50,
            inactivity_timeout: Duration::from_secs(60),
            segment_cache_ttl: Duration::from_secs(300),
        }
    }
}

/// A cached segment body plus its upstream content type.
#[derive(Clone, Debug)]
pub struct CachedSegment {
    pub bytes: Bytes,
    pub content_type: Option<String>,
    expires_at: Instant,
}

#[derive(Clone)]
struct SegmentCache {
    inner: Cache<String, CachedSegment>,
}

impl SegmentCache {
    fn new() -> Self {
        let inner = Cache::builder()
            .max_capacity(MAX_TOTAL_CACHE_BYTES)
            .weigher(|_key: &String, value: &CachedSegment| -> u32 {
                value.bytes.len().min(u32::MAX as usize) as u32
            })
            .build();
        Self { inner }
    }

    async fn get(&self, key: &str) -> Option<CachedSegment> {
        let segment = self.inner.get(key).await?;
        if Instant::now() < segment.expires_at {
            Some(segment)
        } else {
            self.inner.remove(key).await;
            None
        }
    }

    async fn set(&self, key: String, mut segment: CachedSegment, ttl: Duration) {
        if ttl.is_zero() || segment.bytes.len() > MAX_CACHED_SEGMENT_BYTES {
            return;
        }
        segment.expires_at = Instant::now().checked_add(ttl).unwrap_or_else(Instant::now);
        self.inner.insert(key, segment).await;
        // Evict now; left alone, the cache overshoots its bound for a while.
        self.inner.run_pending_tasks().await;
    }
}

type PrefetchResult = Result<CachedSegment, ()>;
type BoxFetch = BoxFuture<'static, PrefetchResult>;
type SharedFetch = Shared<BoxFetch>;

/// A single prefetcher instance for one playlist URL and set of headers.
struct PlaylistPrefetcher {
    /// Ordered playlist segment list and headers, updated per playlist refresh.
    state: Mutex<PrefetcherState>,
    /// Updated each time the player actively fetches a segment.
    last_active: Mutex<Instant>,
}

struct PrefetcherState {
    urls: Vec<String>,
    headers: HashMap<String, String>,
    live_window: Option<Duration>,
    current_url: Option<String>,
}

struct PrefetchWindow {
    urls: Vec<String>,
    headers: HashMap<String, String>,
    live_window: Option<Duration>,
}

impl PlaylistPrefetcher {
    fn new(
        urls: Vec<String>,
        headers: HashMap<String, String>,
        live_window: Option<Duration>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(PrefetcherState {
                urls,
                headers,
                live_window,
                current_url: None,
            }),
            last_active: Mutex::new(Instant::now()),
        })
    }

    async fn update(
        &self,
        urls: Vec<String>,
        headers: HashMap<String, String>,
        live_window: Option<Duration>,
    ) {
        {
            let mut state = self.state.lock().await;
            state.urls = urls;
            state.headers = headers;
            state.live_window = live_window;
        }
        *self.last_active.lock().await = Instant::now();
    }

    async fn prefetch_window(&self, ahead: usize) -> PrefetchWindow {
        let state = self.state.lock().await;
        let urls = compute_prefetch_targets(&state, ahead);
        let window = PrefetchWindow {
            urls,
            headers: state.headers.clone(),
            live_window: state.live_window,
        };
        drop(state);
        window
    }

    async fn prefetch_window_after_request(
        &self,
        segment_url: &str,
        ahead: usize,
    ) -> PrefetchWindow {
        let window = {
            let mut state = self.state.lock().await;
            state.current_url = Some(segment_url.to_string());
            let urls = match state.urls.iter().position(|u| u == segment_url) {
                Some(idx) if ahead > 0 => state
                    .urls
                    .iter()
                    .skip(idx + 1)
                    .take(ahead)
                    .cloned()
                    .collect(),
                _ => Vec::new(),
            };
            PrefetchWindow {
                urls,
                headers: state.headers.clone(),
                live_window: state.live_window,
            }
        };
        *self.last_active.lock().await = Instant::now();
        window
    }

    async fn is_idle(&self, timeout_duration: Duration) -> bool {
        let last = *self.last_active.lock().await;
        last.elapsed() >= timeout_duration
    }

    #[cfg(test)]
    async fn queue_snapshot(&self) -> Vec<String> {
        self.state.lock().await.urls.clone()
    }

    async fn headers_snapshot(&self) -> HashMap<String, String> {
        self.state.lock().await.headers.clone()
    }
}

fn compute_prefetch_targets(state: &PrefetcherState, ahead: usize) -> Vec<String> {
    if ahead == 0 || state.urls.is_empty() {
        return Vec::new();
    }
    let start = match state.current_url.as_deref() {
        Some(current) => match state.urls.iter().position(|u| u == current) {
            Some(idx) => idx + 1,
            None if state.live_window.is_some() => state.urls.len().saturating_sub(ahead),
            None => 0,
        },
        // Players join a live stream near its end.
        None if state.live_window.is_some() => state.urls.len().saturating_sub(ahead),
        None => 0,
    };
    state.urls.iter().skip(start).take(ahead).cloned().collect()
}

/// Global pool of playlist prefetchers.
pub struct HlsPrebuffer {
    prefetchers: Arc<DashMap<String, Arc<PlaylistPrefetcher>>>,
    config: PrebufferConfig,
    /// Shared byte-bounded segment cache (same instance used by the handler).
    cache: SegmentCache,
    /// Shared in-flight downloads keyed by cache key.
    in_flight: Arc<DashMap<String, SharedFetch>>,
    /// One permit per byte an unfinished prefetch may hold.
    in_flight_bytes: Arc<Semaphore>,
    /// Shared streaming client.
    stream_manager: StreamManager,
    #[cfg(test)]
    worker_starts: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(test)]
fn default_proxy_config() -> ProxyConfig {
    ProxyConfig {
        connect_timeout: 5,
        buffer_size: 8192,
        follow_redirects: true,
        proxy_url: None,
        all_proxy: false,
        transport_routes: HashMap::new(),
        request_timeout_factor: 8,
        max_concurrent_per_host: 10,
        pool_idle_timeout: 90,
        pool_max_idle_per_host: 100,
        body_read_timeout: 60,
    }
}

impl HlsPrebuffer {
    /// Construct with a private default `StreamManager`.
    #[cfg(test)]
    pub fn new(config: PrebufferConfig) -> Self {
        Self::new_with_stream_manager(config, StreamManager::new(default_proxy_config()))
    }

    /// Construct using the process-wide shared `StreamManager`.
    pub fn new_with_stream_manager(config: PrebufferConfig, stream_manager: StreamManager) -> Self {
        Self {
            prefetchers: Arc::new(DashMap::new()),
            config,
            cache: SegmentCache::new(),
            in_flight: Arc::new(DashMap::new()),
            in_flight_bytes: Arc::new(Semaphore::new(MAX_IN_FLIGHT_BYTES)),
            stream_manager,
            #[cfg(test)]
            worker_starts: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// Register or update a playlist's segment queue.
    pub async fn register_playlist(
        &self,
        playlist_url: &str,
        segment_urls: Vec<String>,
        headers: HashMap<String, String>,
    ) {
        self.register_playlist_with_meta(playlist_url, segment_urls, headers, None)
            .await;
    }

    /// Register or update a playlist with an optional live window duration.
    pub async fn register_playlist_with_meta(
        &self,
        playlist_url: &str,
        segment_urls: Vec<String>,
        headers: HashMap<String, String>,
        live_window: Option<Duration>,
    ) {
        if self.config.max_prefetchers == 0 {
            return;
        }
        let live_window = live_window.filter(|d| !d.is_zero());
        // Viewers with other credentials get a prefetcher of their own.
        let playlist_key = segment_cache_key(playlist_url, &headers);
        let existing = self
            .prefetchers
            .get(&playlist_key)
            .map(|entry| entry.value().clone());
        if let Some(prefetcher) = existing {
            prefetcher.update(segment_urls, headers, live_window).await;
            self.schedule_window(&prefetcher).await;
            return;
        }

        if self.prefetchers.len() >= self.config.max_prefetchers {
            return;
        }

        let prefetcher =
            PlaylistPrefetcher::new(segment_urls.clone(), headers.clone(), live_window);
        let mut is_new = false;
        let mut raced: Option<Arc<PlaylistPrefetcher>> = None;
        match self.prefetchers.entry(playlist_key.clone()) {
            Entry::Occupied(entry) => {
                raced = Some(entry.get().clone());
            }
            Entry::Vacant(entry) => {
                entry.insert(prefetcher.clone());
                is_new = true;
            }
        }

        if let Some(existing) = raced {
            existing.update(segment_urls, headers, live_window).await;
            self.schedule_window(&existing).await;
            return;
        }
        if !is_new {
            return;
        }
        // Concurrent registrations may all have passed the length check above.
        if self.prefetchers.len() > self.config.max_prefetchers {
            self.prefetchers.remove(&playlist_key);
            return;
        }

        let inactivity = self.config.inactivity_timeout;
        let prefetchers = self.prefetchers.clone();
        let reaper = prefetcher.clone();
        #[cfg(test)]
        self.worker_starts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        tokio::spawn(async move {
            let interval = inactivity
                .min(Duration::from_secs(1))
                .max(Duration::from_millis(20));
            loop {
                tokio::time::sleep(interval).await;
                if reaper.is_idle(inactivity).await {
                    prefetchers.remove(&playlist_key);
                    break;
                }
            }
        });

        self.schedule_window(&prefetcher).await;
    }

    async fn schedule_window(&self, prefetcher: &PlaylistPrefetcher) {
        let window = prefetcher.prefetch_window(self.config.segments_ahead).await;
        if window.urls.is_empty() {
            return;
        }
        let headers = Arc::new(window.headers);
        let ttl = window.live_window.unwrap_or(self.config.segment_cache_ttl);
        for url in window.urls {
            self.schedule_fetch(url, headers.clone(), ttl).await;
        }
    }

    async fn schedule_fetch(
        &self,
        url: String,
        headers: Arc<HashMap<String, String>>,
        ttl: Duration,
    ) {
        if ttl.is_zero() {
            return;
        }
        let cache_key = segment_cache_key(&url, &headers);
        if self.cache.get(&cache_key).await.is_some() {
            return;
        }

        let stream_manager = self.stream_manager.clone();
        let cache = self.cache.clone();
        let budget = self.in_flight_bytes.clone();
        let url_for_fetch = url;
        let headers_for_fetch = headers;
        let key_for_fetch = cache_key.clone();
        let fut = async move {
            fetch_segment_bounded(
                &stream_manager,
                url_for_fetch,
                headers_for_fetch,
                &cache,
                &key_for_fetch,
                ttl,
                &budget,
            )
            .await
        }
        .boxed()
        .shared();
        let task = fut.clone();

        match self.in_flight.entry(cache_key.clone()) {
            Entry::Occupied(_) => return,
            Entry::Vacant(entry) => {
                entry.insert(fut);
            }
        }

        let in_flight = self.in_flight.clone();
        tokio::spawn(async move {
            let _ = task.await;
            in_flight.remove(&cache_key);
        });
    }

    /// Notify the prefetcher that the player requested `segment_url`.
    ///
    /// Enqueues the N segments AFTER `segment_url`, never the requested one.
    pub async fn on_segment_request(
        &self,
        playlist_url: &str,
        headers: &HashMap<String, String>,
        segment_url: &str,
    ) {
        let Some(prefetcher) = self
            .prefetchers
            .get(&segment_cache_key(playlist_url, headers))
            .map(|entry| entry.value().clone())
        else {
            return;
        };
        let window = prefetcher
            .prefetch_window_after_request(segment_url, self.config.segments_ahead)
            .await;
        if window.urls.is_empty() {
            return;
        }
        let headers = Arc::new(window.headers);
        let ttl = window.live_window.unwrap_or(self.config.segment_cache_ttl);
        for url in window.urls {
            self.schedule_fetch(url, headers.clone(), ttl).await;
        }
    }

    /// Try to retrieve a pre-fetched segment from cache.
    pub async fn get_cached_segment(
        &self,
        url: &str,
        headers: &HashMap<String, String>,
    ) -> Option<Bytes> {
        self.get_cached_segment_with_meta(url, headers)
            .await
            .map(|segment| segment.bytes)
    }

    /// Retrieve a cached segment with its content type, waiting for an
    /// in-flight prefetch of the same segment if there is one.
    pub async fn get_cached_segment_with_meta(
        &self,
        url: &str,
        headers: &HashMap<String, String>,
    ) -> Option<CachedSegment> {
        let cache_key = segment_cache_key(url, headers);
        if let Some(segment) = self.cache.get(&cache_key).await {
            return Some(segment);
        }
        let in_flight = self
            .in_flight
            .get(&cache_key)
            .map(|entry| entry.value().clone());
        if let Some(fetch) = in_flight {
            if let Ok(Ok(segment)) = timeout(IN_FLIGHT_WAIT, fetch).await {
                return Some(segment);
            }
        }
        self.cache.get(&cache_key).await
    }

    /// Number of active prefetchers.
    pub fn active_count(&self) -> usize {
        self.prefetchers.len()
    }

    #[cfg(test)]
    fn worker_start_count(&self) -> usize {
        self.worker_starts
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub async fn queue_snapshot(&self, playlist_url: &str) -> Option<Vec<String>> {
        let entry = self
            .prefetchers
            .get(playlist_url)
            .map(|entry| entry.value().clone())?;
        Some(entry.queue_snapshot().await)
    }
}

pub fn segment_cache_key(url: &str, headers: &HashMap<String, String>) -> String {
    if headers.is_empty() {
        return url.to_string();
    }

    let mut entries = headers
        .iter()
        .map(|(key, value)| (key.to_ascii_lowercase(), value.as_str()))
        .collect::<Vec<_>>();
    entries.sort_unstable_by(|(left_key, left_value), (right_key, right_value)| {
        left_key
            .cmp(right_key)
            .then_with(|| left_value.cmp(right_value))
    });

    let mut composite = String::with_capacity(url.len() + entries.len() * 32);
    composite.push_str(url);
    for (key, value) in entries {
        composite.push('\n');
        composite.push_str(&urlencoding::encode(&key));
        composite.push('=');
        composite.push_str(&urlencoding::encode(value));
    }
    composite
}

async fn fetch_segment_bounded(
    stream_manager: &StreamManager,
    url: String,
    headers: Arc<HashMap<String, String>>,
    cache: &SegmentCache,
    cache_key: &str,
    ttl: Duration,
    budget: &Semaphore,
) -> PrefetchResult {
    let mut header_map = HeaderMap::new();
    for (k, v) in headers.iter() {
        let bare = k.strip_prefix("h_").unwrap_or(k);
        if bare.eq_ignore_ascii_case("accept-encoding") {
            continue;
        }
        if let (Ok(name), Ok(value)) = (HeaderName::from_str(k), HeaderValue::from_str(v)) {
            header_map.insert(name, value);
        }
    }

    let (status, response_headers, stream_opt) = stream_manager
        .create_stream(url, header_map, false)
        .await
        .map_err(|_| ())?;
    if !status.is_success() {
        return Err(());
    }
    let content_type = response_headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let length = response_headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if length > MAX_CACHED_SEGMENT_BYTES {
        return Err(());
    }
    let Some(stream) = stream_opt else {
        return Err(());
    };
    let (body, _held) = timeout(
        SEGMENT_READ_TIMEOUT,
        read_capped_stream(stream, length, MAX_CACHED_SEGMENT_BYTES, budget),
    )
    .await
    .map_err(|_| ())??;

    let segment = CachedSegment {
        bytes: Bytes::from(body),
        content_type,
        expires_at: Instant::now(),
    };
    cache.set(cache_key.to_string(), segment.clone(), ttl).await;
    Ok(segment)
}

/// Read a body of `expected` bytes (0 = unknown), taking its bytes from
/// `budget` for as long as the returned permit lives.
async fn read_capped_stream<S>(
    stream: S,
    expected: usize,
    limit: usize,
    budget: &Semaphore,
) -> Result<(Vec<u8>, SemaphorePermit<'_>), ()>
where
    S: futures::Stream<Item = Result<Bytes, AppError>>,
{
    futures::pin_mut!(stream);
    let take = |bytes: usize| {
        let bytes = u32::try_from(bytes).map_err(|_| ())?;
        budget.try_acquire_many(bytes).map_err(|_| ())
    };
    let mut held = take(expected)?;
    let mut buf: Vec<u8> = Vec::with_capacity(expected);
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| ())?;
        let size = buf.len().saturating_add(chunk.len());
        if size > limit {
            return Err(());
        }
        if size > held.num_permits() {
            held.merge(take(size - held.num_permits())?);
        }
        buf.extend_from_slice(&chunk);
    }
    // A grown buffer can hold twice its content.
    buf.shrink_to_fit();
    Ok((buf, held))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn test_config(segments_ahead: usize) -> PrebufferConfig {
        PrebufferConfig {
            segments_ahead,
            max_prefetchers: 10,
            inactivity_timeout: Duration::from_secs(60),
            segment_cache_ttl: Duration::from_secs(60),
        }
    }

    async fn wait_for_cache(
        prebuffer: &HlsPrebuffer,
        url: &str,
        headers: &HashMap<String, String>,
    ) -> Bytes {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(bytes) = prebuffer.get_cached_segment(url, headers).await {
                return bytes;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for cached segment {url}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn start_test_server(
        response_delay: Duration,
    ) -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));

        let active_server = active.clone();
        let max_active_server = max_active.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let active = active_server.clone();
                let max_active = max_active_server.clone();
                tokio::spawn(async move {
                    let now_active = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_active.fetch_max(now_active, Ordering::SeqCst);

                    let mut buf = [0_u8; 1024];
                    let _ = socket.read(&mut buf).await;
                    tokio::time::sleep(response_delay).await;
                    let body = b"segment";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.write_all(body).await;
                    let _ = socket.shutdown().await;
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        (format!("http://{addr}"), active, max_active)
    }

    async fn start_fixture_server(root: PathBuf) -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));

        let active_server = active.clone();
        let max_active_server = max_active.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let root = root.clone();
                let active = active_server.clone();
                let max_active = max_active_server.clone();
                tokio::spawn(async move {
                    let now_active = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_active.fetch_max(now_active, Ordering::SeqCst);

                    let mut buf = [0_u8; 2048];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let path = request
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let relative = path.trim_start_matches('/').split('?').next().unwrap_or("");
                    let file_path = root.join(relative);

                    let (status, body) = match tokio::fs::read(&file_path).await {
                        Ok(bytes) => ("200 OK", bytes),
                        Err(_) => ("404 Not Found", b"not found".to_vec()),
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.write_all(&body).await;
                    let _ = socket.shutdown().await;
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        (format!("http://{addr}"), active, max_active)
    }

    fn fixture_root() -> (Option<TempDir>, PathBuf) {
        if let Some(path) = std::env::var_os("MEDIAFLOW_HLS_FIXTURE_DIR") {
            return (None, PathBuf::from(path));
        }

        let temp_dir = tempfile::tempdir().expect("fixture tempdir");
        generate_test_fixture(temp_dir.path());
        let fixture_path = temp_dir.path().to_path_buf();
        (Some(temp_dir), fixture_path)
    }

    fn fixture_segment_urls(root: &Path, base_url: &str, count: usize) -> Vec<String> {
        let playlist =
            std::fs::read_to_string(root.join("0640_vod.m3u8")).expect("fixture playlist");
        playlist
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .take(count)
            .map(|line| format!("{base_url}/{line}"))
            .collect()
    }

    fn generate_test_fixture(root: &Path) {
        const SEGMENT_COUNT: usize = 5;
        const VARIANTS: [&str; 8] = [
            "0150_vod.m3u8",
            "0240_vod.m3u8",
            "0440_vod.m3u8",
            "0640_vod.m3u8",
            "1240_vod.m3u8",
            "1840_vod.m3u8",
            "2540_vod.m3u8",
            "3340_vod.m3u8",
        ];

        std::fs::create_dir_all(root.join("segments")).expect("segments dir");

        let master = concat!(
            "#EXTM3U\n",
            "#EXT-X-STREAM-INF:BANDWIDTH=165135,RESOLUTION=416x234,CODECS=\"avc1.42e00d,mp4a.40.2\"\n",
            "0150_vod.m3u8\n",
            "#EXT-X-STREAM-INF:BANDWIDTH=262346,RESOLUTION=480x270,CODECS=\"avc1.42e015,mp4a.40.2\"\n",
            "0240_vod.m3u8\n",
            "#EXT-X-STREAM-INF:BANDWIDTH=481677,RESOLUTION=640x360,CODECS=\"avc1.4d401e,mp4a.40.2\"\n",
            "0440_vod.m3u8\n",
            "#EXT-X-STREAM-INF:BANDWIDTH=688301,RESOLUTION=640x360,CODECS=\"avc1.4d401e,mp4a.40.2\"\n",
            "0640_vod.m3u8\n",
            "#EXT-X-STREAM-INF:BANDWIDTH=1308077,RESOLUTION=960x540,CODECS=\"avc1.4d401f,mp4a.40.2\"\n",
            "1240_vod.m3u8\n",
            "#EXT-X-STREAM-INF:BANDWIDTH=1927853,RESOLUTION=1280x720,CODECS=\"avc1.4d401f,mp4a.40.2\"\n",
            "1840_vod.m3u8\n",
            "#EXT-X-STREAM-INF:BANDWIDTH=2650941,RESOLUTION=1920x1080,CODECS=\"avc1.640028,mp4a.40.2\"\n",
            "2540_vod.m3u8\n",
            "#EXT-X-STREAM-INF:BANDWIDTH=3477293,RESOLUTION=1920x1080,CODECS=\"avc1.640028,mp4a.40.2\"\n",
            "3340_vod.m3u8\n",
        );
        std::fs::write(root.join("sl.m3u8"), master).expect("master fixture");

        let mut variant = String::from(
            "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:4\n#EXT-X-MEDIA-SEQUENCE:0\n",
        );
        for idx in 0..SEGMENT_COUNT {
            variant.push_str(&format!("#EXTINF:4.000,\nsegments/seg{idx:03}.ts\n"));
        }
        variant.push_str("#EXT-X-ENDLIST\n");

        for variant_name in VARIANTS {
            std::fs::write(root.join(variant_name), &variant).expect("variant fixture");
        }

        for idx in 0..SEGMENT_COUNT {
            std::fs::write(
                root.join(format!("segments/seg{idx:03}.ts")),
                synthetic_ts_segment(idx as u8),
            )
            .expect("segment fixture");
        }
    }

    fn synthetic_ts_segment(seed: u8) -> Vec<u8> {
        const PACKET_SIZE: usize = 188;
        const PACKET_COUNT: usize = 64;

        let mut bytes = vec![0_u8; PACKET_SIZE * PACKET_COUNT];
        for (packet_index, packet) in bytes.chunks_exact_mut(PACKET_SIZE).enumerate() {
            packet[0] = 0x47;
            packet[1] = 0x40 | ((packet_index as u8) & 0x1f);
            packet[2] = (packet_index as u8).wrapping_add(seed);
            packet[3] = 0x10;
            for (offset, byte) in packet[4..].iter_mut().enumerate() {
                *byte = seed
                    .wrapping_add(offset as u8)
                    .wrapping_add(packet_index as u8);
            }
        }
        bytes
    }

    #[tokio::test]
    async fn duplicate_registration_uses_one_prefetcher_worker() {
        let prebuffer = HlsPrebuffer::new(test_config(0));
        let playlist = "http://example.test/live.m3u8";

        prebuffer
            .register_playlist(
                playlist,
                vec!["http://example.test/one.ts".to_string()],
                HashMap::new(),
            )
            .await;
        prebuffer
            .register_playlist(
                playlist,
                vec!["http://example.test/two.ts".to_string()],
                HashMap::new(),
            )
            .await;

        assert_eq!(prebuffer.active_count(), 1);
        assert_eq!(prebuffer.worker_start_count(), 1);
    }

    #[tokio::test]
    async fn repeated_registration_replaces_the_queue_per_set_of_headers() {
        let prebuffer = HlsPrebuffer::new(test_config(0));
        let playlist = "http://example.test/live.m3u8";
        let mut first_headers = HashMap::new();
        first_headers.insert("referer".to_string(), "first".to_string());
        let mut second_headers = HashMap::new();
        second_headers.insert("referer".to_string(), "second".to_string());

        prebuffer
            .register_playlist(
                playlist,
                vec!["http://example.test/one.ts".to_string()],
                first_headers.clone(),
            )
            .await;
        prebuffer
            .register_playlist(
                playlist,
                vec![
                    "http://example.test/two.ts".to_string(),
                    "http://example.test/three.ts".to_string(),
                ],
                first_headers.clone(),
            )
            .await;

        let entry = prebuffer
            .prefetchers
            .get(&segment_cache_key(playlist, &first_headers))
            .map(|entry| entry.value().clone())
            .unwrap();
        let queue = entry.queue_snapshot().await;
        assert_eq!(
            queue,
            vec![
                "http://example.test/two.ts".to_string(),
                "http://example.test/three.ts".to_string(),
            ]
        );

        let headers = entry.headers_snapshot().await;
        assert_eq!(headers.get("referer").map(String::as_str), Some("first"));
        assert_eq!(prebuffer.worker_start_count(), 1);

        // Another viewer's credentials must not replace the first viewer's.
        prebuffer
            .register_playlist(
                playlist,
                vec!["http://example.test/four.ts".to_string()],
                second_headers,
            )
            .await;
        assert_eq!(prebuffer.active_count(), 2);
        let headers = entry.headers_snapshot().await;
        assert_eq!(headers.get("referer").map(String::as_str), Some("first"));
    }

    #[tokio::test]
    async fn initial_warmup_fetches_segments_in_parallel() {
        let (base_url, _active, max_active) = start_test_server(Duration::from_millis(250)).await;
        let prebuffer = HlsPrebuffer::new(test_config(5));
        let urls = (0..5)
            .map(|idx| format!("{base_url}/seg-{idx}.ts"))
            .collect::<Vec<_>>();

        prebuffer
            .register_playlist(
                "http://example.test/live.m3u8",
                urls.clone(),
                HashMap::new(),
            )
            .await;

        for url in &urls {
            assert_eq!(
                wait_for_cache(&prebuffer, url, &HashMap::new()).await,
                Bytes::from_static(b"segment")
            );
        }
        assert_eq!(prebuffer.worker_start_count(), 1);
        assert!(
            max_active.load(Ordering::SeqCst) > 1,
            "expected more than one concurrent prefetch request"
        );
    }

    #[tokio::test]
    async fn burst_skips_already_cached_segments() {
        let (base_url, _active, max_active) = start_test_server(Duration::from_millis(50)).await;
        let prebuffer = HlsPrebuffer::new(test_config(2));
        let cached_url = format!("{base_url}/cached.ts");
        let uncached_url = format!("{base_url}/uncached.ts");
        prebuffer
            .cache
            .set(
                segment_cache_key(&cached_url, &HashMap::new()),
                CachedSegment {
                    bytes: Bytes::from_static(b"already cached"),
                    content_type: None,
                    expires_at: Instant::now(),
                },
                Duration::from_secs(60),
            )
            .await;

        prebuffer
            .register_playlist(
                "http://example.test/live.m3u8",
                vec![cached_url.clone(), uncached_url.clone()],
                HashMap::new(),
            )
            .await;

        assert_eq!(
            wait_for_cache(&prebuffer, &uncached_url, &HashMap::new()).await,
            Bytes::from_static(b"segment")
        );
        assert_eq!(
            prebuffer
                .get_cached_segment(&cached_url, &HashMap::new())
                .await,
            Some(Bytes::from_static(b"already cached"))
        );
        assert_eq!(max_active.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn generated_hls_fixture_prefetches_segments_locally() {
        let (_fixture_guard, fixture_dir) = fixture_root();
        let (base_url, _active, max_active) = start_fixture_server(fixture_dir.clone()).await;
        let segment_urls = fixture_segment_urls(&fixture_dir, &base_url, 5);
        assert_eq!(segment_urls.len(), 5);

        let prebuffer = HlsPrebuffer::new(test_config(5));
        prebuffer
            .register_playlist(
                &format!("{base_url}/0640_vod.m3u8"),
                segment_urls.clone(),
                HashMap::new(),
            )
            .await;

        for url in &segment_urls {
            let bytes = wait_for_cache(&prebuffer, url, &HashMap::new()).await;
            assert_eq!(bytes.len(), 188 * 64, "unexpected segment fixture size");
        }
        assert_eq!(prebuffer.worker_start_count(), 1);
        assert!(
            max_active.load(Ordering::SeqCst) > 1,
            "expected real fixture segments to be prefetched concurrently"
        );
    }

    #[tokio::test]
    async fn cache_key_separates_header_contexts() {
        let prebuffer = HlsPrebuffer::new(test_config(1));
        let url = "http://example.test/seg.ts";
        let mut first = HashMap::new();
        first.insert("Authorization".to_string(), "Bearer first".to_string());
        let mut second = HashMap::new();
        second.insert("authorization".to_string(), "Bearer second".to_string());

        prebuffer
            .cache
            .set(
                segment_cache_key(url, &first),
                CachedSegment {
                    bytes: Bytes::from_static(b"first payload"),
                    content_type: None,
                    expires_at: Instant::now(),
                },
                Duration::from_secs(60),
            )
            .await;

        assert_eq!(
            prebuffer.get_cached_segment(url, &first).await,
            Some(Bytes::from_static(b"first payload"))
        );
        assert_eq!(prebuffer.get_cached_segment(url, &second).await, None);
    }

    #[tokio::test]
    async fn segment_request_prefetches_next_segments_not_the_requested_one() {
        let (base_url, _active, max_active) = start_test_server(Duration::from_millis(5)).await;
        let prebuffer = HlsPrebuffer::new(test_config(2));
        let playlist = "http://example.test/live.m3u8";
        let urls: Vec<String> = (0..5)
            .map(|idx| format!("{base_url}/seg-{idx}.ts"))
            .collect();
        prebuffer
            .register_playlist(playlist, urls.clone(), HashMap::new())
            .await;

        // Initial prefetch covers the first two (before any segment request).
        wait_for_cache(&prebuffer, &urls[0], &HashMap::new()).await;
        wait_for_cache(&prebuffer, &urls[1], &HashMap::new()).await;

        // Player asks for segment 1: prefetch 2 and 3 (never 1).
        prebuffer
            .on_segment_request(playlist, &HashMap::new(), &urls[1])
            .await;
        wait_for_cache(&prebuffer, &urls[2], &HashMap::new()).await;
        wait_for_cache(&prebuffer, &urls[3], &HashMap::new()).await;
        assert_eq!(
            prebuffer
                .get_cached_segment(&urls[4], &HashMap::new())
                .await,
            None
        );
        assert!(max_active.load(Ordering::SeqCst) <= 2);
        assert_eq!(prebuffer.worker_start_count(), 1);
    }

    async fn upstream(
        status: &'static str,
        length: usize,
        delay: Duration,
    ) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut buf = [0_u8; 2048];
                    let _ = socket.read(&mut buf).await;
                    counter.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(delay).await;
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
                    );
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(&vec![b'x'; length]).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        (base, hits)
    }

    async fn settle(prebuffer: &HlsPrebuffer) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        while !prebuffer.in_flight.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn register(prebuffer: &HlsPrebuffer, playlist: &str, urls: &[String]) {
        prebuffer
            .register_playlist(playlist, urls.to_vec(), HashMap::new())
            .await;
    }

    #[tokio::test]
    async fn player_waits_for_the_in_flight_download() {
        let (base, hits) = upstream("200 OK", 7, Duration::from_millis(200)).await;
        let prebuffer = HlsPrebuffer::new(test_config(1));
        let urls = vec![format!("{base}/a.ts")];
        register(&prebuffer, "p", &urls).await;
        register(&prebuffer, "p", &urls).await;
        let bytes = prebuffer
            .get_cached_segment(&urls[0], &HashMap::new())
            .await;
        assert_eq!(bytes.map(|b| b.len()), Some(7));
        register(&prebuffer, "p", &urls).await;
        settle(&prebuffer).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn oversized_segments_and_errors_are_not_cached() {
        for (status, length) in [
            ("200 OK", MAX_CACHED_SEGMENT_BYTES + 1),
            ("404 Not Found", 3),
            ("500 Internal Server Error", 3),
        ] {
            let (base, _) = upstream(status, length, Duration::ZERO).await;
            let prebuffer = HlsPrebuffer::new(test_config(1));
            let url = format!("{base}/a.ts");
            register(&prebuffer, "p", std::slice::from_ref(&url)).await;
            settle(&prebuffer).await;
            assert_eq!(
                prebuffer.get_cached_segment(&url, &HashMap::new()).await,
                None
            );
        }
    }

    #[tokio::test]
    async fn cache_and_prefetcher_count_are_bounded() {
        let cache = SegmentCache::new();
        let body = Bytes::from(vec![0_u8; 30 * 1024 * 1024]);
        for index in 0..5 {
            let segment = CachedSegment {
                bytes: body.clone(),
                content_type: None,
                expires_at: Instant::now(),
            };
            cache
                .set(index.to_string(), segment, Duration::from_secs(60))
                .await;
        }
        cache.inner.run_pending_tasks().await;
        assert!(cache.inner.weighted_size() <= MAX_TOTAL_CACHE_BYTES);

        let prebuffer = HlsPrebuffer::new(PrebufferConfig {
            max_prefetchers: 2,
            ..test_config(0)
        });
        for index in 0..5 {
            register(&prebuffer, &index.to_string(), &[]).await;
        }
        assert_eq!(prebuffer.active_count(), 2);
    }

    #[tokio::test]
    async fn live_prefetch_starts_at_the_live_edge_and_expires_with_the_window() {
        let (base, hits) = upstream("200 OK", 3, Duration::ZERO).await;
        let prebuffer = HlsPrebuffer::new(test_config(1));
        let urls: Vec<String> = (0..3).map(|i| format!("{base}/{i}.ts")).collect();
        prebuffer
            .register_playlist_with_meta(
                "p",
                urls.clone(),
                HashMap::new(),
                Some(Duration::from_millis(400)),
            )
            .await;
        settle(&prebuffer).await;
        assert!(prebuffer
            .get_cached_segment(&urls[2], &HashMap::new())
            .await
            .is_some());
        assert!(prebuffer
            .get_cached_segment(&urls[0], &HashMap::new())
            .await
            .is_none());
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(prebuffer
            .get_cached_segment(&urls[2], &HashMap::new())
            .await
            .is_none());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn prefetch_goes_through_the_shared_stream_manager_proxy() {
        let (proxy, hits) = upstream("200 OK", 3, Duration::ZERO).await;
        let manager = StreamManager::new(ProxyConfig {
            proxy_url: Some(proxy),
            all_proxy: true,
            ..default_proxy_config()
        });
        let prebuffer = HlsPrebuffer::new_with_stream_manager(test_config(1), manager);
        let url = "http://segment.invalid/a.ts".to_string();
        register(&prebuffer, "p", std::slice::from_ref(&url)).await;
        settle(&prebuffer).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(prebuffer
            .get_cached_segment(&url, &HashMap::new())
            .await
            .is_some());
    }

    #[tokio::test]
    async fn no_map_guard_is_held_while_waiting_for_a_prefetcher() {
        let prebuffer = HlsPrebuffer::new(test_config(0));
        let no_headers = HashMap::new();
        let key = segment_cache_key("p", &no_headers);
        register(&prebuffer, "p", &[]).await;
        let prefetcher = prebuffer.prefetchers.get(&key).unwrap().value().clone();
        let state = prefetcher.state.lock().await;

        // Both calls now park on the state lock; neither may keep the shard.
        let refresh = register(&prebuffer, "p", &[]);
        let request = prebuffer.on_segment_request("p", &no_headers, "a");
        futures::pin_mut!(refresh, request);
        assert!(futures::poll!(refresh.as_mut()).is_pending());
        assert!(!prebuffer.prefetchers.try_get_mut(&key).is_locked());
        assert!(futures::poll!(request.as_mut()).is_pending());
        assert!(!prebuffer.prefetchers.try_get_mut(&key).is_locked());

        drop(state);
        // The state lock is fair, so both have to be driven together.
        futures::join!(refresh, request);
    }
}
