/**
 * mediaflow_ffi.h — C interface for embedding MediaFlow Proxy Light in iOS apps.
 *
 * Build the Rust library with the `ffi` feature flag:
 *   cargo build --target aarch64-apple-ios --features ffi,...
 *
 * Swift usage:
 *   - Add this header to your bridging header:
 *       #import "mediaflow_ffi.h"
 *   - Wrap via RustServer.swift (see ios/ project)
 */

#ifndef MEDIAFLOW_FFI_H
#define MEDIAFLOW_FFI_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------------------------------------------------------------------------
 * Opaque handle to a server instance.
 * Allocate with mediaflow_server_create(); free with mediaflow_server_destroy().
 *
 * Threading: every function may be called concurrently on the same handle,
 * except mediaflow_server_destroy(), which must be the only call using it.
 * start and stop on one handle run one at a time.
 *
 * The server serves the same routes as the standalone binary, for the features
 * the library was built with. Other settings come from the APP__* environment
 * variables (and CONFIG_PATH), as for the binary. Cloudflare WARP is not
 * supported: with WARP enabled, start fails rather than send traffic outside it.
 * ------------------------------------------------------------------------- */
typedef struct MediaflowServer MediaflowServer;

/* ---------------------------------------------------------------------------
 * Server configuration passed at creation time.
 * All string pointers must remain valid until mediaflow_server_create() returns.
 * ------------------------------------------------------------------------- */
typedef struct {
    /** Bind address, e.g. "0.0.0.0" or "127.0.0.1". NULL means "127.0.0.1". */
    const char *host;
    /** TCP port to listen on (e.g. 8888). 0 lets the OS choose one. */
    uint16_t port;
    /** API password. Pass NULL or "" to disable auth. The placeholders
     *  "changeme" and "your-password" are refused by start. */
    const char *api_password;
    /** Ignored: the library always uses its in-memory cache. */
    const char *redis_url;
    /** Reserved and ignored. Pass NULL. */
    const char *config_json;
} MediaflowConfig;

/* ---------------------------------------------------------------------------
 * Status codes returned by lifecycle functions.
 * ------------------------------------------------------------------------- */
typedef enum {
    MEDIAFLOW_OK = 0,
    MEDIAFLOW_ERR_CONFIG = 1,
    MEDIAFLOW_ERR_BIND = 2,
    MEDIAFLOW_ERR_ALREADY_RUNNING = 3,
    MEDIAFLOW_ERR_NOT_RUNNING = 4,
    MEDIAFLOW_ERR_INTERNAL = 5,
} MediaflowStatus;

/* ---------------------------------------------------------------------------
 * Log callback type.
 * Receives only the bridge's own lifecycle messages: listening, stopped, start
 * or create failure, unexpected exit, and save/load errors. Request and server
 * logs are not forwarded.
 * May be called from any thread, one call at a time; it must not call any
 * mediaflow_* function (it would deadlock).
 * `line`     — null-terminated log line (UTF-8).
 * `userdata` — opaque pointer passed to mediaflow_set_log_callback().
 * ------------------------------------------------------------------------- */
typedef void (*MediaflowLogCallback)(const char *line, void *userdata);

/* ---------------------------------------------------------------------------
 * Server lifecycle
 * ------------------------------------------------------------------------- */

/**
 * Create a new server handle with the given configuration.
 * Returns NULL if `config` is NULL or a string in it is not valid UTF-8.
 * Does NOT start the server yet.
 */
MediaflowServer *mediaflow_server_create(const MediaflowConfig *config);

/**
 * Start the server (binds the port, spawns the Tokio runtime).
 * Returns once the server is listening, or on error:
 *   MEDIAFLOW_ERR_ALREADY_RUNNING  the handle is already running
 *   MEDIAFLOW_ERR_CONFIG           invalid configuration, placeholder password,
 *                                  or WARP enabled
 *   MEDIAFLOW_ERR_BIND             the address could not be bound
 *   MEDIAFLOW_ERR_INTERNAL         the runtime or thread could not be created
 */
MediaflowStatus mediaflow_server_start(MediaflowServer *server);

/**
 * Stop the server and release the Tokio runtime. Blocks until the port is free,
 * so the server can be started again at once. Requests in progress get about
 * 2 seconds to finish before they are cut off.
 * Returns MEDIAFLOW_ERR_NOT_RUNNING if the server is not running.
 */
MediaflowStatus mediaflow_server_stop(MediaflowServer *server);

/**
 * Free the server handle and all associated resources.
 * A running server is stopped first, as by mediaflow_server_stop().
 */
void mediaflow_server_destroy(MediaflowServer *server);

/* ---------------------------------------------------------------------------
 * Status queries
 * ------------------------------------------------------------------------- */

/** Returns true if the server is currently accepting connections. */
bool mediaflow_server_is_running(const MediaflowServer *server);

/** Returns the port the server is bound to (useful if port 0 was used),
 *  or 0 if it is not running. */
uint16_t mediaflow_server_port(const MediaflowServer *server);

/* ---------------------------------------------------------------------------
 * Logging
 * ------------------------------------------------------------------------- */

/**
 * Register a callback to receive the lifecycle messages described above.
 * Pass NULL to unregister. `userdata` is forwarded to every callback invocation.
 * Thread-safe: may be called before or after mediaflow_server_start(). Once it
 * returns, the previous callback and userdata are no longer used.
 */
void mediaflow_set_log_callback(MediaflowLogCallback callback, void *userdata);

/* ---------------------------------------------------------------------------
 * Helpers
 * ------------------------------------------------------------------------- */

/**
 * Return the base proxy URL as a heap-allocated C string, e.g. "http://127.0.0.1:8888".
 * The caller must free the returned string with mediaflow_free_string().
 * Returns NULL if the server is not running.
 */
char *mediaflow_get_proxy_url(const MediaflowServer *server);

/**
 * Free a C string returned by any mediaflow_* function that returns char*.
 */
void mediaflow_free_string(char *s);

/**
 * Write the handle's host, configured port and API password (in plain text) to
 * `path` as JSON.
 * Returns MEDIAFLOW_OK on success.
 */
MediaflowStatus mediaflow_save_config(const MediaflowServer *server, const char *path);

/**
 * Load a JSON file written by mediaflow_save_config() into a stopped server.
 * Absent fields keep their values.
 * Returns MEDIAFLOW_ERR_ALREADY_RUNNING if the server is running,
 * MEDIAFLOW_ERR_CONFIG for invalid JSON or a port above 65535 (nothing is
 * changed), and MEDIAFLOW_ERR_INTERNAL if the file cannot be read.
 */
MediaflowStatus mediaflow_load_config(MediaflowServer *server, const char *path);

#ifdef __cplusplus
}
#endif

#endif /* MEDIAFLOW_FFI_H */
