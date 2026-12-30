use actix_web::web::Bytes;
use dashmap::DashMap;
use futures::{Stream, StreamExt};
use reqwest::{Client, Proxy, Response};
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::time::{timeout, Duration};
use tracing::error;

use crate::{
    config::{ProxyConfig, ProxyRouteConfig, ProxyRouter},
    error::{AppError, AppResult},
};

/// Maximum time a streaming response may hold a per-host permit after its
/// response headers arrived (whichever comes first with the body ending or
/// the stream being dropped).
const MAX_PERMIT_HOLD: Duration = Duration::from_secs(5);

/// Whether the process environment sends outbound requests through a proxy.
fn env_proxy_configured() -> bool {
    ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"]
        .iter()
        .any(|name| {
            [name.to_string(), name.to_ascii_lowercase()]
                .iter()
                .any(|n| std::env::var_os(n).is_some_and(|v| !v.is_empty()))
        })
}

/// DNS resolver that refuses names with any non-public address. It closes the
/// gap between the forward guard's own lookup and the connection: a name that
/// changes its answer in between still cannot reach a private address.
struct PublicOnlyResolver;

impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            if addrs
                .iter()
                .any(|a| crate::proxy::handler::ip_is_non_public(&a.ip()))
            {
                return Err("destination resolves to a non-public address".into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[derive(Clone)]
pub struct StreamManager {
    /// Fallback shared client (used if per-thread lookup fails).
    shared_client: Client,
    /// Per-thread clients — each actix-web worker thread gets its own reqwest
    /// Client and connection pool.  This eliminates pool contention at high
    /// concurrency: c=50 across 8 workers becomes c≈6 per pool instead of
    /// one shared pool serialising 50 simultaneous checkout/connect operations.
    per_thread_clients: Arc<DashMap<std::thread::ThreadId, Client>>,
    /// Per-route client cache — keyed by a hash of the route config so we
    /// never create more than one client per unique (proxy_url, verify_ssl)
    /// combination, even under high concurrency.
    route_clients: Arc<DashMap<String, Client>>,
    /// Per-host concurrency limiter — caps simultaneous in-flight upstream
    /// requests to the same origin.  Forces HTTP/1.1 keep-alive reuse when
    /// many requests target the same host, which dramatically reduces
    /// per-request latency for bursts to a single upstream.
    per_host_semaphores: Arc<DashMap<String, Arc<Semaphore>>>,
    config: ProxyConfig,
    proxy_router: ProxyRouter,
}

impl StreamManager {
    pub fn new(config: ProxyConfig) -> Self {
        let proxy_router = ProxyRouter::from_config(&config);
        let shared_client = Self::create_default_client(&config, &proxy_router);

        Self {
            shared_client,
            per_thread_clients: Arc::new(DashMap::new()),
            route_clients: Arc::new(DashMap::new()),
            per_host_semaphores: Arc::new(DashMap::new()),
            config,
            proxy_router,
        }
    }

    /// Get or create the semaphore limiting concurrent in-flight upstream
    /// requests to a given host.  Returns `None` when the limiter is disabled
    /// (config value 0).
    fn host_semaphore(&self, host: &str) -> Option<Arc<Semaphore>> {
        if self.config.max_concurrent_per_host == 0 {
            return None;
        }
        if let Some(s) = self.per_host_semaphores.get(host) {
            return Some(s.clone());
        }
        let sem = Arc::new(Semaphore::new(self.config.max_concurrent_per_host));
        self.per_host_semaphores
            .insert(host.to_string(), sem.clone());
        Some(sem)
    }

    /// Get or create the reqwest Client for the current worker thread.
    fn thread_client(&self) -> Client {
        let tid = std::thread::current().id();
        if let Some(c) = self.per_thread_clients.get(&tid) {
            return c.clone();
        }
        let c = Self::create_default_client(&self.config, &self.proxy_router);
        self.per_thread_clients.insert(tid, c.clone());
        c
    }

    /// Build the default shared client used when no transport route matches.
    ///
    /// Connection pooling is ENABLED (up to 100 idle connections per host).
    /// This is the most important performance lever: re-using TCP connections
    /// eliminates per-request handshake latency and dramatically reduces
    /// overhead at high concurrency.
    fn create_default_client(config: &ProxyConfig, proxy_router: &ProxyRouter) -> Client {
        Self::build_default_client(config, proxy_router, config.follow_redirects).unwrap_or_else(
            |e| {
                error!("Failed to create default HTTP client: {e}");
                // Fail closed: a client that cannot use the configured proxy
                // must not connect directly. Port 0 is never connectable.
                let mut fallback = Client::builder();
                if let Ok(dead) = Proxy::all("http://127.0.0.1:0") {
                    fallback = fallback.proxy(dead);
                }
                fallback
                    .build()
                    .expect("Failed to create fallback HTTP client")
            },
        )
    }

    fn build_default_client(
        config: &ProxyConfig,
        proxy_router: &ProxyRouter,
        follow_redirects: bool,
    ) -> AppResult<Client> {
        let mut builder = Client::builder()
            // TCP connect timeout (handshake only — does NOT include pool-acquisition wait).
            .connect_timeout(Duration::from_secs(config.connect_timeout))
            // NO .timeout() here — a client-level timeout applies to the full request
            // lifecycle including body streaming, which would kill live streams after
            // connect_timeout × request_timeout_factor seconds.  Instead, a timeout is
            // applied only around send() in make_request_raw (headers phase), so that
            // stalled connections are detected without ever capping a live body stream.
            .pool_idle_timeout(Duration::from_secs(config.pool_idle_timeout))
            // Cap idle connections retained per upstream host.
            .pool_max_idle_per_host(config.pool_max_idle_per_host)
            // Use a browser-like User-Agent so CDNs (e.g. Akamai) don't block the request.
            .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")
            // Disable auto-decompression so we stream the raw bytes unchanged.
            .no_brotli()
            .no_deflate()
            .no_gzip()
            .redirect(reqwest::redirect::Policy::custom(move |attempt| {
                if !follow_redirects {
                    attempt.stop()
                } else if attempt.previous().len() >= 10 {
                    attempt.error("too many redirects")
                } else {
                    attempt.follow()
                }
            }));

        // `proxy_url` is only the global proxy when `all_proxy` is enabled (or
        // WARP forced it on). When `all_proxy=false` it is only a default for
        // transport routes that explicitly opt in (`proxy = true`).
        if proxy_router.all_proxy() {
            let Some(default_proxy) = proxy_router.default_proxy() else {
                return Err(AppError::Internal(
                    "proxy.all_proxy is true but proxy.proxy_url is not set".to_string(),
                ));
            };
            let proxy = Proxy::all(default_proxy).map_err(|e| {
                AppError::Internal(format!(
                    "Failed to create default proxy client for {}: {}",
                    crate::utils::url::url_host_only(default_proxy),
                    e
                ))
            })?;
            builder = builder.proxy(proxy);
        }

        builder
            .build()
            .map_err(|e| AppError::Internal(format!("Failed to build HTTP client: {e}")))
    }

    /// Build a client for a specific transport route config.
    fn build_route_client(
        config: &ProxyConfig,
        route_config: &ProxyRouteConfig,
    ) -> AppResult<Client> {
        Self::build_route_client_with_follow(config, route_config, config.follow_redirects)
    }

    fn build_route_client_with_follow(
        config: &ProxyConfig,
        route_config: &ProxyRouteConfig,
        follow_redirects: bool,
    ) -> AppResult<Client> {
        Self::route_client_builder(config, route_config, follow_redirects)?
            .build()
            .map_err(|e| AppError::Internal(format!("Failed to build route client: {}", e)))
    }

    fn route_client_builder(
        config: &ProxyConfig,
        route_config: &ProxyRouteConfig,
        follow_redirects: bool,
    ) -> AppResult<reqwest::ClientBuilder> {
        let mut builder = Client::builder()
            .connect_timeout(Duration::from_secs(config.connect_timeout))
            // No client-level timeout — see build_default_client for rationale.
            .pool_idle_timeout(Duration::from_secs(config.pool_idle_timeout))
            .pool_max_idle_per_host(config.pool_max_idle_per_host)
            .no_brotli()
            .no_deflate()
            .no_gzip()
            .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")
            .redirect(reqwest::redirect::Policy::custom(move |attempt| {
                if !follow_redirects {
                    attempt.stop()
                } else if attempt.previous().len() >= 10 {
                    attempt.error("too many redirects")
                } else {
                    attempt.follow()
                }
            }));

        if route_config.proxy {
            let Some(proxy_url) = route_config
                .proxy_url
                .as_deref()
                .filter(|u| !u.trim().is_empty())
            else {
                // A route that opts into a proxy must never silently connect
                // directly when no proxy URL is configured.
                return Err(AppError::Internal(
                    "Route sets proxy=true but has no proxy URL".to_string(),
                ));
            };
            match Proxy::all(proxy_url) {
                Ok(proxy) => {
                    tracing::info!(
                        "Building route client with proxy {}",
                        crate::utils::url::url_host_only(proxy_url)
                    );
                    builder = builder.proxy(proxy);
                }
                Err(e) => {
                    error!(
                        "Failed to create proxy for route {}: {}",
                        crate::utils::url::url_host_only(proxy_url),
                        e
                    );
                    return Err(AppError::Internal(format!(
                        "Failed to create route proxy client for {}: {}",
                        crate::utils::url::url_host_only(proxy_url),
                        e
                    )));
                }
            }
        }

        if !route_config.verify_ssl {
            tracing::warn!("SSL verification disabled for route");
            builder = builder.danger_accept_invalid_certs(true);
        }

        Ok(builder)
    }

    /// Return a client configured with the transport route / proxy settings
    /// for `url`. `follow_override` forces redirect handling (used by the
    /// forward proxy to validate every hop manually).
    pub fn client_for_url_with_redirects(
        &self,
        url: &str,
        follow_override: Option<bool>,
    ) -> AppResult<Client> {
        let follow = follow_override.unwrap_or(self.config.follow_redirects);
        let proxy_config = self.proxy_router.get_proxy_config(url);

        if let Some(route_config) = proxy_config {
            let cache_key = format!(
                "route|{}|{}|{}|{}",
                route_config.proxy,
                route_config.proxy_url.as_deref().unwrap_or(""),
                route_config.verify_ssl,
                follow
            );
            if let Some(cached) = self.route_clients.get(&cache_key) {
                return Ok(cached.clone());
            }
            let new_client =
                Self::build_route_client_with_follow(&self.config, &route_config, follow)?;
            self.route_clients.insert(cache_key, new_client.clone());
            return Ok(new_client);
        }

        // Default client: reuse the per-thread client when redirect policy matches.
        if follow == self.config.follow_redirects {
            return Ok(self.thread_client());
        }
        let cache_key = format!("default|{}", follow);
        if let Some(cached) = self.route_clients.get(&cache_key) {
            return Ok(cached.clone());
        }
        let new_client = Self::build_default_client(&self.config, &self.proxy_router, follow)?;
        self.route_clients.insert(cache_key, new_client.clone());
        Ok(new_client)
    }

    /// Public client lookup for callers (e.g. speed-test providers) that need
    /// the same transport-route/proxy settings as streaming traffic.
    pub fn client_for_url(&self, url: &str) -> AppResult<Client> {
        self.client_for_url_with_redirects(url, None)
    }

    /// Extract the host (and port) from a URL for per-host limiting.
    fn url_host_key(url: &str) -> String {
        url::Url::parse(url)
            .ok()
            .and_then(|u| {
                u.host_str().map(|h| match u.port() {
                    Some(p) => format!("{}:{}", h, p),
                    None => h.to_string(),
                })
            })
            .unwrap_or_else(|| "_unknown_".to_string())
    }

    pub async fn make_request(
        &self,
        url: String,
        headers: reqwest::header::HeaderMap,
    ) -> AppResult<Response> {
        // Hold the permit for the full call — when the returned Response is
        // consumed by the caller (e.g. `.bytes()` in fetch_bytes), the permit
        // still applies since we already acquired it here and it drops when
        // this function returns.  For streaming callers, prefer
        // `create_stream` which releases the permit after MAX_PERMIT_HOLD or
        // when the body stream is dropped.
        let _permit = self.acquire_host_permit(&url).await?;
        self.make_request_raw(url, headers).await
    }

    /// Acquire a permit from the per-host semaphore.  Returns an owned permit
    /// that can be carried by a streaming body, keeping the slot reserved
    /// while the response headers are in flight (streaming bodies release it
    /// through `create_stream`'s bounded hold).
    ///
    /// Waiting for a slot is bounded by the same header timeout used in
    /// `make_request_raw`; a timeout returns `AppError::Proxy`.
    /// Returns `Ok(None)` when the limiter is disabled (`max_concurrent_per_host = 0`).
    pub async fn acquire_host_permit(
        &self,
        url: &str,
    ) -> AppResult<Option<tokio::sync::OwnedSemaphorePermit>> {
        let host = Self::url_host_key(url);
        let Some(sem) = self.host_semaphore(&host) else {
            return Ok(None);
        };
        let header_timeout =
            Duration::from_secs(self.config.connect_timeout * self.config.request_timeout_factor);
        let permit = timeout(header_timeout, sem.acquire_owned())
            .await
            .map_err(|_| {
                AppError::Proxy(format!(
                    "Timed out after {} s waiting for a per-host concurrency slot for {host}",
                    header_timeout.as_secs()
                ))
            })?
            .map_err(|_| AppError::Proxy("Upstream semaphore closed".to_string()))?;
        Ok(Some(permit))
    }

    /// Inner request without the per-host limiter — used when the caller
    /// has already acquired a permit and wants to carry it with the body.
    async fn make_request_raw(
        &self,
        url: String,
        headers: reqwest::header::HeaderMap,
    ) -> AppResult<Response> {
        let response = self
            .request_raw(reqwest::Method::GET, url.clone(), headers, None)
            .await?;

        // Accept 2xx (including 206 Partial Content) and 3xx redirects that reqwest follows.
        // Reject only genuine error status codes (4xx, 5xx).
        if response.status().is_client_error() || response.status().is_server_error() {
            return Err(AppError::Upstream(format!(
                "Upstream returned error status: {}",
                response.status()
            )));
        }

        Ok(response)
    }

    async fn request_raw(
        &self,
        method: reqwest::Method,
        url: String,
        headers: reqwest::header::HeaderMap,
        follow_override: Option<bool>,
    ) -> AppResult<Response> {
        let client = self.client_for_url_with_redirects(&url, follow_override)?;

        // Apply timeout only to the connection + response-headers phase.
        // Once send() resolves the header timeout has been satisfied; body
        // streaming (create_stream) continues without a deadline so that
        // live MPEG-TS or other indefinite streams are never cut off.
        let header_timeout =
            Duration::from_secs(self.config.connect_timeout * self.config.request_timeout_factor);
        let host = Self::url_host_key(&url);
        let response = timeout(
            header_timeout,
            client.request(method, &url).headers(headers).send(),
        )
        .await
        .map_err(|_| {
            AppError::Proxy(format!(
                "Request timed out after {} s waiting for response headers from {host}",
                header_timeout.as_secs()
            ))
        })?
        .map_err(|e| {
            AppError::Proxy(format!(
                "Failed to connect to upstream {host}: {}",
                e.without_url()
            ))
        })?;

        Ok(response)
    }

    /// Forward an arbitrary HTTP request (any method + body) to `url` and return the full response.
    ///
    /// Unlike `make_request_raw` (GET-only, errors on 4xx/5xx), this method passes through any
    /// status code verbatim so the caller can relay it back to the client.
    pub async fn forward_request(
        &self,
        method: reqwest::Method,
        url: String,
        headers: reqwest::header::HeaderMap,
        body: bytes::Bytes,
    ) -> AppResult<Response> {
        let client = self.client_for_url(&url)?;
        self.send_forward(client, method, url, headers, body).await
    }

    /// Like [`forward_request`] but never follows redirects, so the caller can
    /// validate each redirect destination before connecting. With
    /// `public_only`, a direct connection is also limited to public addresses.
    pub async fn forward_request_no_redirect(
        &self,
        method: reqwest::Method,
        url: String,
        headers: reqwest::header::HeaderMap,
        body: bytes::Bytes,
        public_only: bool,
    ) -> AppResult<Response> {
        let client = self.no_redirect_client(&url, public_only)?;
        self.send_forward(client, method, url, headers, body).await
    }

    fn no_redirect_client(&self, url: &str, public_only: bool) -> AppResult<Client> {
        let route = self.proxy_router.get_proxy_config(url);
        let proxied = match route.as_ref() {
            Some(route) => route.proxy,
            None => self.proxy_router.all_proxy(),
        };
        // Behind a proxy the resolver would only see the proxy's own address.
        if !public_only || proxied || env_proxy_configured() {
            return self.client_for_url_with_redirects(url, Some(false));
        }
        let verify_ssl = route.as_ref().is_none_or(|r| r.verify_ssl);
        let cache_key = format!("public|{verify_ssl}");
        if let Some(cached) = self.route_clients.get(&cache_key) {
            return Ok(cached.clone());
        }
        let direct = ProxyRouteConfig {
            proxy: false,
            proxy_url: None,
            verify_ssl,
        };
        let client = Self::route_client_builder(&self.config, &direct, false)?
            .dns_resolver(Arc::new(PublicOnlyResolver))
            .build()
            .map_err(|e| AppError::Internal(format!("Failed to build forward client: {e}")))?;
        self.route_clients.insert(cache_key, client.clone());
        Ok(client)
    }

    async fn send_forward(
        &self,
        client: Client,
        method: reqwest::Method,
        url: String,
        headers: reqwest::header::HeaderMap,
        body: bytes::Bytes,
    ) -> AppResult<Response> {
        let header_timeout =
            Duration::from_secs(self.config.connect_timeout * self.config.request_timeout_factor);
        let host = Self::url_host_key(&url);

        let mut req = client.request(method, &url).headers(headers);
        if !body.is_empty() {
            req = req.body(body);
        }

        let response = timeout(header_timeout, req.send())
            .await
            .map_err(|_| {
                AppError::Proxy(format!(
                    "Request timed out after {} s waiting for response headers from {host}",
                    header_timeout.as_secs()
                ))
            })?
            .map_err(|e| {
                AppError::Proxy(format!(
                    "Failed to connect to upstream {host}: {}",
                    e.without_url()
                ))
            })?;

        Ok(response)
    }

    /// Fetch all response bytes into memory (for small resources like M3U8 playlists / MPD manifests).
    ///
    /// A separate read timeout (`config.body_read_timeout`, default 60s) is
    /// applied to `.bytes()` so CDN throttling (e.g. Akamai drip-feeding a
    /// large MPD) doesn't hang the handler indefinitely.  The connection-
    /// level timeout in `make_request` only covers the TCP + TLS + response-
    /// headers phase; body reading has no built-in limit.
    pub async fn fetch_bytes(
        &self,
        url: String,
        headers: reqwest::header::HeaderMap,
    ) -> AppResult<bytes::Bytes> {
        self.fetch_bytes_with_final_url(url, headers)
            .await
            .map(|(bytes, _)| bytes)
    }

    /// Fetch all response bytes into memory and also return the effective
    /// response URL after reqwest has followed redirects.
    pub async fn fetch_bytes_with_final_url(
        &self,
        url: String,
        headers: reqwest::header::HeaderMap,
    ) -> AppResult<(bytes::Bytes, String)> {
        let body_timeout = Duration::from_secs(self.config.body_read_timeout);
        let response = self.make_request(url, headers).await?;
        let final_url = response.url().to_string();
        let bytes = timeout(body_timeout, response.bytes())
            .await
            .map_err(|_| {
                AppError::Proxy(format!(
                    "Body read timeout after {} s",
                    self.config.body_read_timeout
                ))
            })?
            .map_err(|e| {
                AppError::Proxy(format!("Failed to read response body: {}", e.without_url()))
            })?;

        Ok((bytes, final_url))
    }

    /// Read a manifest with a hard limit even if the origin omits Content-Length.
    #[cfg(feature = "mpd")]
    pub(crate) async fn fetch_manifest(
        &self,
        url: String,
        headers: reqwest::header::HeaderMap,
        limit: usize,
    ) -> AppResult<(bytes::Bytes, String)> {
        // Match the previous manifest fetch's permit lifetime: a slow body
        // must not reserve the last host slot until the body timeout.
        let mut response = self.make_request(url, headers).await?;
        let final_url = response.url().to_string();
        let too_large = || AppError::Upstream("MPD manifest too large".into());
        if response.content_length().is_some_and(|n| n > limit as u64) {
            return Err(too_large());
        }
        timeout(Duration::from_secs(self.config.body_read_timeout), async {
            let mut body = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|e| AppError::Proxy(format!("Failed to read MPD: {}", e.without_url())))?
            {
                if chunk.len() > limit - body.len() {
                    return Err(too_large());
                }
                body.extend_from_slice(&chunk);
            }
            Ok((bytes::Bytes::from(body), final_url))
        })
        .await
        .map_err(|_| AppError::Proxy("MPD body read timed out".into()))?
    }

    pub async fn create_stream(
        &self,
        url: String,
        headers: reqwest::header::HeaderMap,
        is_head: bool,
    ) -> AppResult<(
        reqwest::StatusCode,
        reqwest::header::HeaderMap,
        Option<impl Stream<Item = Result<Bytes, AppError>>>,
    )> {
        let method = if is_head {
            reqwest::Method::HEAD
        } else {
            reqwest::Method::GET
        };
        self.create_stream_inner(url, headers, method, false).await
    }

    /// Like [`create_stream`] but relays upstream 4xx/5xx status codes instead
    /// of turning them into a 502 error. Used by `/proxy/stream`, which maps
    /// 4xx statuses back to the client (except auth statuses).
    pub async fn create_stream_passthrough(
        &self,
        url: String,
        headers: reqwest::header::HeaderMap,
        method: reqwest::Method,
    ) -> AppResult<(
        reqwest::StatusCode,
        reqwest::header::HeaderMap,
        Option<impl Stream<Item = Result<Bytes, AppError>>>,
    )> {
        self.create_stream_inner(url, headers, method, true).await
    }

    async fn create_stream_inner(
        &self,
        url: String,
        headers: reqwest::header::HeaderMap,
        method: reqwest::Method,
        allow_error_status: bool,
    ) -> AppResult<(
        reqwest::StatusCode,
        reqwest::header::HeaderMap,
        Option<impl Stream<Item = Result<Bytes, AppError>>>,
    )> {
        // Acquire the per-host slot BEFORE dispatching.  This caps parallel
        // in-flight upstream connections per host at
        // `config.max_concurrent_per_host`, forcing HTTP/1.1 keep-alive reuse
        // when many requests target the same origin — eliminating repeated TCP
        // handshake + TLS cost for warm connections.
        //
        // For streaming responses the permit is handed to a spawned task that
        // drops it when the body stream is dropped (via `done_tx`) or after
        // MAX_PERMIT_HOLD, whichever comes first.  The timer runs even when
        // the client is paused and the stream is not being polled, so a live
        // stream cannot exhaust the host's slots indefinitely.
        let permit = self.acquire_host_permit(&url).await?;
        let is_head = method == reqwest::Method::HEAD;
        let response = self.request_raw(method, url, headers, None).await?;
        let status = response.status();
        let response_headers = response.headers().clone();

        if !allow_error_status && (status.is_client_error() || status.is_server_error()) {
            return Err(AppError::Upstream(format!(
                "Upstream returned error status: {status}"
            )));
        }

        if is_head {
            return Ok((status, response_headers, None));
        }

        let done_tx = match permit {
            Some(permit) => {
                let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
                tokio::spawn(async move {
                    let _ = timeout(MAX_PERMIT_HOLD, done_rx).await;
                    drop(permit);
                });
                Some(done_tx)
            }
            None => None,
        };

        // Zero-copy streaming: chunks from reqwest are forwarded directly to
        // actix-web without any intermediate buffering.  Memory usage stays
        // bounded regardless of response size or concurrency.  The stream
        // closure owns `done_tx`, so dropping the stream releases the permit
        // immediately; otherwise the spawned timer releases it after
        // MAX_PERMIT_HOLD.
        let stream = response.bytes_stream().map(move |result| {
            let _keep = &done_tx;
            result.map_err(|e| AppError::Proxy(format!("Stream error: {}", e.without_url())))
        });
        Ok((status, response_headers, Some(stream)))
    }

    /// Whether upstream redirects are followed according to config.
    pub fn follow_redirects(&self) -> bool {
        self.config.follow_redirects
    }

    /// Resolve the proxy URL (if any) that should be used for the given destination URL.
    ///
    /// Uses the already-built `ProxyRouter` stored in `self` — zero regex compilation
    /// or allocation on the hot path.  Returns `None` when no proxy applies.
    pub fn get_proxy_url_for(&self, url: &str) -> Option<String> {
        self.proxy_router
            .get_proxy_config(url)
            .filter(|pc| pc.proxy)
            .and_then(|pc| {
                pc.proxy_url
                    .clone()
                    .or_else(|| self.config.proxy_url.clone())
            })
    }

    /// Wrap a stream so that errors are logged with the byte offset.
    ///
    /// Not async — avoids a state-machine allocation.
    /// Does NOT Box::pin — the caller's ResponseStream::new() handles that.
    pub fn stream_with_progress<S>(&self, stream: S) -> impl Stream<Item = Result<Bytes, AppError>>
    where
        S: Stream<Item = Result<Bytes, AppError>>,
    {
        let mut total_bytes = 0usize;

        stream.map(move |chunk| match chunk {
            Ok(bytes) => {
                total_bytes += bytes.len();
                Ok(bytes)
            }
            Err(e) => {
                error!("Streaming error after {} bytes: {}", total_bytes, e);
                Err(e)
            }
        })
    }
}

pub struct ResponseStream<S> {
    inner: Pin<Box<S>>,
}

impl<S> ResponseStream<S>
where
    S: Stream<Item = Result<Bytes, AppError>>,
{
    pub fn new(stream: S) -> Self {
        Self {
            inner: Box::pin(stream),
        }
    }
}

impl<S> Stream for ResponseStream<S>
where
    S: Stream<Item = Result<Bytes, AppError>>,
{
    type Item = Result<Bytes, AppError>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn public_only_resolver_refuses_private_answers() {
        use reqwest::dns::Resolve;
        let refused = PublicOnlyResolver
            .resolve("localhost".parse().unwrap())
            .await
            .err()
            .expect("localhost must be refused at connect time");
        assert!(refused.to_string().contains("non-public"), "{refused}");
    }

    use reqwest::header::HeaderMap;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::sleep;

    fn test_proxy_config(max_concurrent_per_host: usize) -> ProxyConfig {
        ProxyConfig {
            connect_timeout: 5,
            buffer_size: 8192,
            follow_redirects: true,
            proxy_url: None,
            all_proxy: false,
            transport_routes: HashMap::new(),
            request_timeout_factor: 8,
            max_concurrent_per_host,
            pool_idle_timeout: 5,
            pool_max_idle_per_host: 5,
            body_read_timeout: 5,
        }
    }

    async fn spawn_upstream() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let path = request
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if path == "/endless" {
                        let headers = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: video/mp2t\r\n",
                            "Connection: close\r\n\r\n"
                        );
                        if socket.write_all(headers.as_bytes()).await.is_err() {
                            return;
                        }
                        loop {
                            if socket.write_all(b"chunk-data").await.is_err() {
                                break;
                            }
                            sleep(Duration::from_millis(50)).await;
                        }
                    } else {
                        let response = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: text/plain\r\n",
                            "Content-Length: 2\r\n",
                            "Connection: close\r\n\r\n",
                            "ok"
                        );
                        let _ = socket.write_all(response.as_bytes()).await;
                        let _ = socket.shutdown().await;
                    }
                });
            }
        });
        format!("http://{addr}")
    }

    #[cfg(feature = "mpd")]
    #[tokio::test]
    async fn manifest_limit_applies_without_content_length_and_releases_slot() {
        let base = spawn_upstream().await;
        let manager = StreamManager::new(test_proxy_config(1));
        let err = manager
            .fetch_manifest(format!("{base}/endless"), HeaderMap::new(), 12)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("too large"));
        let (body, _) = manager
            .fetch_manifest(format!("{base}/short"), HeaderMap::new(), 2)
            .await
            .unwrap();
        assert_eq!(&body[..], b"ok");
    }

    #[tokio::test]
    async fn second_request_completes_after_max_permit_hold_with_open_stream() {
        let base_url = spawn_upstream().await;
        let manager = StreamManager::new(test_proxy_config(1));

        let (status, _, stream) = manager
            .create_stream(format!("{base_url}/endless"), HeaderMap::new(), false)
            .await
            .unwrap();
        assert_eq!(status, reqwest::StatusCode::OK);
        let open_stream = stream.expect("expected a streaming body");

        let started = std::time::Instant::now();
        let (second_status, _, second_stream) = manager
            .create_stream(format!("{base_url}/short"), HeaderMap::new(), false)
            .await
            .unwrap();
        let elapsed = started.elapsed();

        assert_eq!(second_status, reqwest::StatusCode::OK);
        assert!(second_stream.is_some());
        assert!(
            elapsed >= MAX_PERMIT_HOLD - Duration::from_millis(500),
            "second request should wait for the permit hold to expire, took {elapsed:?}"
        );
        assert!(
            elapsed < MAX_PERMIT_HOLD + Duration::from_secs(2),
            "second request waited too long for the permit: {elapsed:?}"
        );

        drop(open_stream);
    }

    #[tokio::test]
    async fn redirect_loop_stops_with_error_after_limit() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
        let count = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_count = Arc::clone(&count);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let count = Arc::clone(&server_count);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    count.fetch_add(1, AtomicOrdering::SeqCst);
                    let response = concat!(
                        "HTTP/1.1 302 Found\r\n",
                        "Location: /loop\r\n",
                        "Content-Length: 0\r\n",
                        "Connection: close\r\n\r\n"
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        let manager = StreamManager::new(test_proxy_config(0));
        let result = manager
            .make_request(format!("http://{addr}/loop"), HeaderMap::new())
            .await;
        assert!(result.is_err(), "redirect loop should error");
        let requests = count.load(AtomicOrdering::SeqCst);
        assert!(
            requests <= 11,
            "redirect loop made too many requests: {requests}"
        );

        // follow_redirects = false still stops immediately.
        let before = count.load(AtomicOrdering::SeqCst);
        let mut cfg = test_proxy_config(0);
        cfg.follow_redirects = false;
        let manager = StreamManager::new(cfg);
        let result = manager
            .make_request(format!("http://{addr}/loop"), HeaderMap::new())
            .await;
        assert!(
            result.is_ok(),
            "follow_redirects=false should return the 302"
        );
        assert_eq!(count.load(AtomicOrdering::SeqCst), before + 1);
    }

    #[tokio::test]
    async fn dropped_stream_releases_permit_immediately() {
        let base_url = spawn_upstream().await;
        let manager = StreamManager::new(test_proxy_config(1));

        let (_, _, stream) = manager
            .create_stream(format!("{base_url}/endless"), HeaderMap::new(), false)
            .await
            .unwrap();
        let open_stream = stream.expect("expected a streaming body");

        let manager_clone = manager.clone();
        let second_url = format!("{base_url}/short");
        let second = tokio::spawn(async move {
            manager_clone
                .create_stream(second_url, HeaderMap::new(), false)
                .await
                .map(|_| ())
        });

        sleep(Duration::from_millis(200)).await;
        assert!(
            !second.is_finished(),
            "second request should be waiting for the host slot"
        );

        drop(open_stream);
        let result = timeout(Duration::from_secs(3), second)
            .await
            .expect("second request did not complete promptly after stream drop")
            .expect("second request task failed");
        assert!(result.is_ok(), "second request failed: {result:?}");
    }
    #[tokio::test]
    async fn all_proxy_false_does_not_use_configured_proxy_for_ordinary_traffic() {
        let base_url = spawn_upstream().await;
        let mut cfg = test_proxy_config(0);
        cfg.proxy_url = Some("http://127.0.0.1:1".to_string());
        cfg.all_proxy = false;
        let manager = StreamManager::new(cfg);
        // Before the fix the default client attached proxy_url even though
        // all_proxy=false, so this failed trying to reach 127.0.0.1:1.
        let response = manager
            .make_request(format!("{base_url}/short"), HeaderMap::new())
            .await;
        assert!(response.is_ok(), "ordinary request failed: {response:?}");
    }

    #[tokio::test]
    async fn route_opt_in_without_proxy_url_errors_instead_of_connecting_directly() {
        let base_url = spawn_upstream().await;
        let mut cfg = test_proxy_config(0);
        cfg.transport_routes.insert(
            "all://127.0.0.1*".to_string(),
            ProxyRouteConfig {
                proxy: true,
                proxy_url: None,
                verify_ssl: true,
            },
        );
        let manager = StreamManager::new(cfg);
        let result = manager
            .make_request(format!("{base_url}/short"), HeaderMap::new())
            .await;
        assert!(
            result.is_err(),
            "route with proxy=true and no URL must error"
        );
    }

    #[tokio::test]
    async fn passthrough_stream_preserves_upstream_error_status() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0_u8; 2048];
                    let _ = socket.read(&mut buf).await;
                    let response = concat!(
                        "HTTP/1.1 404 Not Found\r\n",
                        "Content-Type: text/plain\r\n",
                        "Content-Length: 4\r\n",
                        "Connection: close\r\n\r\n",
                        "nope"
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        let manager = StreamManager::new(test_proxy_config(0));
        let url = format!("http://{addr}/missing");
        let (status, _, stream) = manager
            .create_stream_passthrough(url.clone(), HeaderMap::new(), reqwest::Method::GET)
            .await
            .unwrap();
        assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
        assert!(stream.is_some());
        let result = manager.create_stream(url, HeaderMap::new(), false).await;
        assert!(
            result.is_err(),
            "ordinary create_stream still maps errors to 502"
        );
    }

    #[tokio::test]
    async fn unusable_global_proxy_never_falls_back_to_a_direct_connection() {
        let base_url = spawn_upstream().await;
        let mut cfg = test_proxy_config(0);
        cfg.proxy_url = Some("not a proxy url".to_string());
        cfg.all_proxy = true;
        let manager = StreamManager::new(cfg);
        let result = manager
            .make_request(format!("{base_url}/short"), HeaderMap::new())
            .await;
        assert!(result.is_err(), "connected directly: {result:?}");
    }

    #[tokio::test]
    async fn upstream_errors_do_not_repeat_the_url() {
        let manager = StreamManager::new(test_proxy_config(0));
        let error = manager
            .make_request(
                "http://127.0.0.1:0/secret-path?token=hunter2".to_string(),
                HeaderMap::new(),
            )
            .await
            .expect_err("port 0 is not connectable")
            .to_string();
        assert!(!error.contains("hunter2"), "{error}");
        assert!(!error.contains("secret-path"), "{error}");
    }
}
