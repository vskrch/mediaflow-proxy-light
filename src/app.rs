//! Application construction shared by the server binary and the FFI bridge, so
//! both serve the same routes for the same features.

use actix_cors::Cors;
use actix_web::body::MessageBody;
use actix_web::dev::{ServiceFactory, ServiceRequest, ServiceResponse};
use actix_web::middleware::Logger;
use actix_web::{web, App};
use std::sync::Arc;

#[cfg(feature = "acestream")]
use crate::acestream;
use crate::auth::middleware::AuthMiddleware;
use crate::config::{Config, ForwardConfig};
#[cfg(feature = "extractors")]
use crate::extractor;
#[cfg(feature = "hls")]
use crate::hls;
use crate::metrics::{self, AppMetrics};
use crate::proxy::{handler, stream::StreamManager};
#[cfg(feature = "telegram")]
use crate::telegram;
#[cfg(feature = "transcode")]
use crate::transcode;
#[cfg(feature = "web-ui")]
use crate::web_ui;
#[cfg(feature = "xtream")]
use crate::xtream;
#[cfg(feature = "mpd")]
use crate::{cache, mpd};
use crate::{epg, playlist_builder, speedtest, utils, warp};

/// Process-wide application state.  Build it once per server, outside the
/// worker factory, so every worker shares the same caches and sessions.
#[derive(Clone)]
pub struct AppState {
    config: Arc<Config>,
    auth_middleware: AuthMiddleware,
    stream_manager: StreamManager,
    metrics: Arc<AppMetrics>,
    forward_config: web::Data<ForwardConfig>,
    epg_cache: web::Data<epg::handler::EpgCache>,
    #[cfg(feature = "mpd")]
    mpd_bytes_cache: web::Data<cache::local::LocalCache>,
    #[cfg(feature = "hls")]
    hls_prebuffer: web::Data<hls::prebuffer::HlsPrebuffer>,
    #[cfg(feature = "acestream")]
    acestream_session_mgr: web::Data<acestream::session::AcestreamSessionManager>,
}

impl AppState {
    /// Must be called inside a tokio runtime: background tasks are spawned on it.
    pub fn new(config: &Config, forward_cfg: ForwardConfig) -> Self {
        let auth_middleware = AuthMiddleware::new(config.auth.api_password.clone());
        let stream_manager = StreamManager::new(config.proxy.clone());
        let forward_config = web::Data::new(forward_cfg);
        #[cfg(feature = "mpd")]
        if config.mpd.remux_to_ts {
            mpd::handler::warn_remux_unsupported_once();
        }

        // MPD bytes cache: avoid re-fetching the (often 1 MB+) MPD for every parallel
        // playlist request (mpv opens one per audio/video track simultaneously).
        // 30-second TTL balances freshness for live streams with CDN request reduction.
        #[cfg(feature = "mpd")]
        let mpd_bytes_cache = web::Data::new(cache::local::LocalCache::with_byte_budget(
            200,
            64 * 1024 * 1024,
            std::time::Duration::from_secs(30),
        ));

        #[cfg(feature = "hls")]
        let hls_prebuffer = web::Data::new(hls::prebuffer::HlsPrebuffer::new_with_stream_manager(
            hls::prebuffer::PrebufferConfig {
                segments_ahead: config.hls.prebuffer_segments,
                max_prefetchers: config.hls.prebuffer_cache_size,
                inactivity_timeout: std::time::Duration::from_secs(
                    config.hls.inactivity_timeout.max(1),
                ),
                segment_cache_ttl: std::time::Duration::from_secs(
                    config.hls.segment_cache_ttl.max(1),
                ),
            },
            stream_manager.clone(),
        ));

        // EPG cache: byte-bounded in-memory guide cache with per-request TTL checks.
        let epg_cache = web::Data::new(epg::handler::EpgCache::new());

        // Acestream session registry is process-wide so all workers share the same
        // engine sessions, viewer counts, and grace-period reaper.
        #[cfg(feature = "acestream")]
        let acestream_session_mgr =
            web::Data::new(acestream::session::AcestreamSessionManager::new());

        Self {
            config: Arc::new(config.clone()),
            auth_middleware,
            stream_manager,
            metrics: AppMetrics::new(),
            forward_config,
            epg_cache,
            #[cfg(feature = "mpd")]
            mpd_bytes_cache,
            #[cfg(feature = "hls")]
            hls_prebuffer,
            #[cfg(feature = "acestream")]
            acestream_session_mgr,
        }
    }
}

/// The application: middleware, shared state and every route.
pub fn build_app(
    state: &AppState,
) -> App<
    impl ServiceFactory<
        ServiceRequest,
        Config = (),
        Response = ServiceResponse<impl MessageBody>,
        Error = actix_web::Error,
        InitError = (),
    >,
> {
    // IMPORTANT: Specific /proxy/* sub-scopes MUST be registered before the
    // generic /proxy scope.  Actix-web matches services in registration order
    // using prefix matching, so a generic /proxy scope registered first would
    // swallow all /proxy/hls/*, /proxy/mpd/*, /proxy/telegram/* requests and
    // return 404 without reaching the more specific scopes.

    let cors = Cors::permissive();

    // Method and redacted path only: no query string, no `%r`.
    let access_logger = Logger::new("%a - \"%{METHOD}xi %{PATH}xi\" %s %Dms")
        .custom_request_replace("METHOD", |req| req.method().to_string())
        .custom_request_replace("PATH", |req| utils::url::sanitize_access_path(req.path()));

    // The last `wrap` runs first: refused requests must still be logged and
    // carry CORS headers, and a browser's preflight has no credentials.
    // Not reassigned when every optional route feature is off.
    #[allow(unused_mut)]
    let mut app = App::new()
        .wrap(state.auth_middleware.clone())
        .wrap(access_logger)
        .wrap(cors)
        .app_data(web::PayloadConfig::new(
            state.config.forward.max_request_body_bytes,
        ))
        // Compress::default() is intentionally omitted: the proxy streams
        // binary media (video/audio) that is already compressed.  Applying
        // gzip/brotli to such data burns CPU with zero gain and — worse —
        // actix's Compress wrapper buffers each streaming chunk before
        // encoding, which badly hurts streaming throughput.
        .app_data(web::Data::new(state.stream_manager.clone()))
        .app_data(web::Data::new(state.config.clone()))
        .app_data(web::Data::new(state.metrics.clone()))
        .app_data(state.epg_cache.clone())
        .app_data(state.forward_config.clone());

    // MPD bytes cache — register before route setup so handlers can extract it
    #[cfg(feature = "mpd")]
    {
        app = app.app_data(state.mpd_bytes_cache.clone());
    }

    #[cfg(feature = "hls")]
    {
        app = app.app_data(state.hls_prebuffer.clone());
    }

    let mut app = app
        // Root-level URL generation (Python-compatible paths)
        .route("/generate_url", web::post().to(handler::generate_url))
        .route("/generate_urls", web::post().to(handler::generate_urls))
        .route(
            "/generate_encrypted_or_encoded_url",
            web::post().to(handler::generate_encrypted_or_encoded_url),
        )
        // Base64 utilities
        .route("/base64/encode", web::post().to(handler::base64_encode))
        .route("/base64/decode", web::post().to(handler::base64_decode))
        .route("/base64/check", web::get().to(handler::base64_check))
        // Health check
        .service(web::scope("/health").route("", web::get().to(|| async { "OK" })))
        // WARP status (authenticated — intentionally not in OPEN_ENDPOINTS)
        .route("/warp/status", web::get().to(warp::status_handler))
        // Usage metrics (unauthenticated — data is not sensitive)
        .route("/metrics", web::get().to(metrics::metrics_handler));

    // HLS routes (Phase 1)
    // Both semantic paths (/manifest) and Python-style .m3u8 paths are registered.
    #[cfg(feature = "hls")]
    {
        use hls::{handler as hls_handler, segment::hls_segment_handler};
        app = app.service(
            web::scope("/proxy/hls")
                .route(
                    "/manifest",
                    web::get().to(hls_handler::hls_manifest_handler),
                )
                .route(
                    "/manifest",
                    web::head().to(hls_handler::hls_manifest_handler),
                )
                .route(
                    "/manifest.m3u8",
                    web::get().to(hls_handler::hls_manifest_handler),
                )
                .route(
                    "/manifest.m3u8",
                    web::head().to(hls_handler::hls_manifest_handler),
                )
                .route(
                    "/playlist",
                    web::get().to(hls_handler::hls_playlist_handler),
                )
                .route(
                    "/playlist",
                    web::head().to(hls_handler::hls_playlist_handler),
                )
                .route(
                    "/playlist.m3u8",
                    web::get().to(hls_handler::hls_playlist_handler),
                )
                .route(
                    "/playlist.m3u8",
                    web::head().to(hls_handler::hls_playlist_handler),
                )
                .route(
                    "/key_proxy/manifest.m3u8",
                    web::get().to(hls_handler::hls_manifest_handler),
                )
                .route(
                    "/key_proxy/manifest.m3u8",
                    web::head().to(hls_handler::hls_manifest_handler),
                )
                .route("/segment", web::get().to(hls_segment_handler))
                .route("/segment", web::head().to(hls_segment_handler))
                .route("/segment.{ext}", web::get().to(hls_segment_handler))
                .route("/segment.{ext}", web::head().to(hls_segment_handler)),
        );
    }

    // MPD / DASH routes (Phase 2)
    #[cfg(feature = "mpd")]
    {
        use mpd::handler::{
            mpd_init_handler, mpd_manifest_handler, mpd_playlist_handler, mpd_segment_handler,
        };
        app = app.service(
            web::scope("/proxy/mpd")
                .route("/manifest", web::get().to(mpd_manifest_handler))
                .route("/manifest", web::head().to(mpd_manifest_handler))
                .route("/manifest.m3u8", web::get().to(mpd_manifest_handler))
                .route("/manifest.m3u8", web::head().to(mpd_manifest_handler))
                .route("/manifest.mpd", web::get().to(mpd_manifest_handler))
                .route("/manifest.mpd", web::head().to(mpd_manifest_handler))
                .route("/playlist", web::get().to(mpd_playlist_handler))
                .route("/playlist", web::head().to(mpd_playlist_handler))
                .route("/playlist.m3u8", web::get().to(mpd_playlist_handler))
                .route("/playlist.m3u8", web::head().to(mpd_playlist_handler))
                .route("/segment", web::get().to(mpd_segment_handler))
                .route("/segment", web::head().to(mpd_segment_handler))
                .route("/segment.mp4", web::get().to(mpd_segment_handler))
                .route("/segment.mp4", web::head().to(mpd_segment_handler))
                .route("/segment.ts", web::get().to(mpd_segment_handler))
                .route("/segment.ts", web::head().to(mpd_segment_handler))
                .route("/segment.{ext}", web::get().to(mpd_segment_handler))
                .route("/segment.{ext}", web::head().to(mpd_segment_handler))
                .route("/init", web::get().to(mpd_init_handler))
                .route("/init", web::head().to(mpd_init_handler))
                .route("/init.mp4", web::get().to(mpd_init_handler))
                .route("/init.mp4", web::head().to(mpd_init_handler)),
        );
    }

    // ── /proxy/* sub-scopes ─────────────────────────────────────────────────
    // These MUST all be registered before the Xtream root-level catch-all
    // routes (/{username}/{password}/{stream_id}) because actix-web matches
    // in registration order and the 3-segment catch-all would otherwise
    // shadow paths like /proxy/telegram/status.

    // Telegram routes (Phase 9) — before Xtream catch-all
    #[cfg(feature = "telegram")]
    {
        use telegram::handler::{
            telegram_info_handler, telegram_status_handler, telegram_stream_handler,
        };
        use telegram::session_gen::{
            session_2fa_handler, session_cancel_handler, session_start_handler,
            session_verify_handler,
        };
        app = app.service(
            web::scope("/proxy/telegram")
                .route("/stream", web::get().to(telegram_stream_handler))
                .route("/stream", web::head().to(telegram_stream_handler))
                .route(
                    "/stream/{filename:.*}",
                    web::get().to(telegram_stream_handler),
                )
                .route(
                    "/stream/{filename:.*}",
                    web::head().to(telegram_stream_handler),
                )
                .route("/info", web::get().to(telegram_info_handler))
                .route("/status", web::get().to(telegram_status_handler))
                // Session-generation endpoints — drive the web UI wizard.
                .route("/session/start", web::post().to(session_start_handler))
                .route("/session/verify", web::post().to(session_verify_handler))
                .route("/session/2fa", web::post().to(session_2fa_handler))
                .route("/session/cancel", web::post().to(session_cancel_handler)),
        );
    }

    // Transcode routes (Phase 8) — before Xtream catch-all
    #[cfg(feature = "transcode")]
    {
        use transcode::handler::{
            transcode_handler, transcode_hls_playlist_handler, transcode_hls_segment_handler,
        };
        app = app.service(
            web::scope("/proxy/transcode")
                // Register both "" and "/" so the scope root is reachable with or
                // without a trailing slash. Reverse proxies (nginx, caddy) often
                // normalise /proxy/transcode → /proxy/transcode/ before forwarding,
                // which caused the 404 reported in issue #20.
                .route("", web::get().to(transcode_handler))
                .route("", web::head().to(transcode_handler))
                .route("/", web::get().to(transcode_handler))
                .route("/", web::head().to(transcode_handler))
                .route(
                    "/playlist.m3u8",
                    web::get().to(transcode_hls_playlist_handler),
                )
                .route(
                    "/playlist.m3u8",
                    web::head().to(transcode_hls_playlist_handler),
                )
                .route(
                    "/hls/playlist",
                    web::get().to(transcode_hls_playlist_handler),
                )
                .route(
                    "/hls/playlist",
                    web::head().to(transcode_hls_playlist_handler),
                )
                .route("/segment.ts", web::get().to(transcode_hls_segment_handler))
                .route("/segment.ts", web::head().to(transcode_hls_segment_handler))
                .route("/hls/segment", web::get().to(transcode_hls_segment_handler))
                .route(
                    "/hls/segment",
                    web::head().to(transcode_hls_segment_handler),
                ),
        );
    }

    // Acestream routes (Phase 7) — MUST be before Xtream catch-all.
    // Without this, /{username}/{password}/{stream_id}.{ext} matches
    // /proxy/acestream/manifest.m3u8 (proxy=u, acestream=p, manifest=id, m3u8=ext).
    #[cfg(feature = "acestream")]
    {
        use acestream::handler::{
            acestream_manifest_handler, acestream_segment_handler, acestream_status_handler,
            acestream_stream_handler,
        };
        app = app.app_data(state.acestream_session_mgr.clone()).service(
            web::scope("/proxy/acestream")
                .route("/manifest.m3u8", web::get().to(acestream_manifest_handler))
                .route("/manifest.m3u8", web::head().to(acestream_manifest_handler))
                .route("/stream", web::get().to(acestream_stream_handler))
                .route("/stream", web::head().to(acestream_stream_handler))
                .route("/segment.ts", web::get().to(acestream_segment_handler))
                .route("/segment.ts", web::head().to(acestream_segment_handler))
                .route("/segment.{ext}", web::get().to(acestream_segment_handler))
                .route("/segment.{ext}", web::head().to(acestream_segment_handler))
                .route("/status", web::get().to(acestream_status_handler)),
        );
    }

    // Content Extractor routes (Phase 5)
    #[cfg(feature = "extractors")]
    {
        use extractor::handler::extractor_video_handler;
        app = app.service(
            web::scope("/extractor")
                .route("/video", web::get().to(extractor_video_handler))
                .route("/video", web::head().to(extractor_video_handler))
                .route("/video.{ext}", web::get().to(extractor_video_handler))
                .route("/video.{ext}", web::head().to(extractor_video_handler)),
        );
    }

    // Generic /proxy scope — registered before the Xtream block as an
    // extra layer of protection. The Xtream short-stream catch-all also
    // has an explicit `not_internal_prefix` guard (see below) so it never
    // fires for /proxy/… paths regardless of registration order.
    {
        use epg::handler::epg_proxy_handler;
        app = app.service(
            web::scope("/proxy")
                .route("/stream", web::get().to(handler::proxy_stream_get))
                .route("/stream", web::head().to(handler::proxy_stream_head))
                .route(
                    "/stream/{filename:.*}",
                    web::get().to(handler::proxy_stream_get),
                )
                .route(
                    "/stream/{filename:.*}",
                    web::head().to(handler::proxy_stream_head),
                )
                .route("/generate_url", web::post().to(handler::generate_url))
                .route("/ip", web::get().to(handler::get_public_ip))
                // Generic HTTP forward — any method, any body, transparent relay
                .route("/forward", web::route().to(handler::proxy_forward))
                // EPG proxy — XMLTV pass-through with caching (Channels DVR & all providers)
                .route("/epg", web::get().to(epg_proxy_handler))
                .route("/epg", web::head().to(epg_proxy_handler)),
        );
    }

    // ── Xtream Codes routes (Phase 4) ───────────────────────────────────────
    // Registered after the /proxy and /extractor scopes: ends in a catch-all.
    #[cfg(feature = "xtream")]
    {
        app = app.configure(xtream::handler::configure_routes);
    }

    // Playlist builder (Phase 6)
    {
        use playlist_builder::handler::playlist_builder_handler;
        use playlist_builder::handler::playlist_playlist_handler;
        app = app.service(
            web::scope("/playlist")
                .route("/builder", web::get().to(playlist_builder_handler))
                .route("/playlist", web::get().to(playlist_playlist_handler)),
        );
    }

    // Speedtest (Phase 6)
    {
        use speedtest::handler::{speedtest_config_handler, speedtest_redirect_handler};
        app = app.service(
            web::scope("/speedtest")
                .route("", web::get().to(speedtest_redirect_handler))
                .route("/config", web::post().to(speedtest_config_handler)),
        );
    }

    // Web UI (Phase 6)
    // `GET /` serves index.html; all other static files (html, js, png, …) are served
    // via the default_service fallback so that links like `/url_generator.html` work.
    #[cfg(feature = "web-ui")]
    {
        use web_ui::handler::index_handler;
        app = app.route("/", web::get().to(index_handler));
    }

    app
        // Default: try to serve a static asset; fall back to 404 JSON
        .default_service(web::route().to(|req: actix_web::HttpRequest| async move {
            // Variable only used when web-ui feature is enabled.
            #[allow(unused_variables)]
            let path = req.path().trim_start_matches('/');

            #[cfg(feature = "web-ui")]
            if let Some(content) = web_ui::handler::StaticAssets::get(path) {
                let mime = mime_guess::from_path(path).first_or_octet_stream();
                return actix_web::HttpResponse::Ok()
                    .content_type(mime.as_ref())
                    .body(content.data.into_owned());
            }

            actix_web::HttpResponse::NotFound().json(serde_json::json!({
                "error": "Not Found"
            }))
        }))
}
