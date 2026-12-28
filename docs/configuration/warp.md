# Cloudflare WARP

When `warp.enabled = true`, MediaFlow supervises a local
[`usque`](https://github.com/Diniboy1123/usque) userspace Cloudflare WARP client
and routes **all outbound HTTP(S) traffic** through its loopback SOCKS5 proxy.
If the tunnel is down, outbound requests fail closed — they never go direct.
The application does not connect to usque's port itself but to a loopback relay
of its own, which carries traffic only while the status is `connected` and drops
open connections when the tunnel is lost.

The WARP client runs without root. On startup it registers a free WARP identity
by itself (by running `usque ... register -a`), keeps it in `state_dir`, and
reuses it on later restarts. Registering accepts Cloudflare's WARP terms on your
behalf. For Heroku the `Dockerfile.heroku` image bundles `usque` and enables
WARP by default; opt out with `APP__WARP__ENABLED=false`.

## Configuration

| TOML key (`[warp]`) | Env var (`APP__WARP__*`) | Default | Meaning |
|---|---|---|---|
| `enabled` | `ENABLED` | `false` | Turn on the WARP supervisor and force all egress through it |
| `binary` | `BINARY` | `"usque"` | Path or name on `PATH` of the usque binary |
| `port` | `PORT` | `0` | Loopback SOCKS port; `0` picks a free port once at startup |
| `config` | `CONFIG` | `""` | Pinned identity: raw usque JSON or base64 of it (secret) |
| `team_token` | `TEAM_TOKEN` | `""` | Cloudflare Zero Trust team JWT passed to `register --jwt` (secret) |
| `state_dir` | `STATE_DIR` | `""` | Directory for the auto-registered identity; empty = private directory under the OS temp dir |
| `transport` | `TRANSPORT` | `"auto"` | `auto`, `quic` (UDP 443) or `http2` (TCP 443) |
| `startup_wait` | `STARTUP_WAIT` | `20` | Seconds to hold back listening while the first connection comes up; `0` = don't wait |
| `probe_url` | `PROBE_URL` | `https://www.cloudflare.com/cdn-cgi/trace` | URL probed through the tunnel for health and exit information |
| `probe_interval` | `PROBE_INTERVAL` | `60` | Seconds between health probes (minimum 1) |

Permanent misconfiguration — a missing/non-executable `usque` binary, an
unparseable pinned identity, an unknown transport, default/empty
`APP__AUTH__API_PASSWORD`, or a `warp.port` equal to `server.port` — exits
non-zero at startup. WARP mode requires your own API password because an open
proxy on a shared WARP address gets abused and blocked. Network failures are
not fatal: the supervisor retries with backoff, rotates transports in `auto`
mode, and recovers without a restart.

## Persistent identity

By default the identity is generated automatically and stored in `state_dir`.
To pin an identity (for example across ephemeral deployments), register one
once and store it as base64:

```bash
usque -c warp.json register
base64 < warp.json
```

Put the base64 output (or the raw JSON) in `APP__WARP__CONFIG` (or
`warp.config`). Standard and URL-safe base64, padded or unpadded, are accepted.
Treat this value like a password: anyone holding it can use your WARP identity.
A pinned identity is never replaced automatically; if it stops working, the
logs say it may be revoked.

### Zero Trust

To register into a Cloudflare Zero Trust team, set `APP__WARP__TEAM_TOKEN` (or
`warp.team_token`) to the team JWT. `--jwt` does **not** take a service token:
it takes the short-lived team JWT shown at
`https://<team-name>.cloudflareaccess.com/warp` after signing in. That token
expires quickly, so register once and pin the resulting identity. The token is
never logged.

## Staying in good standing

- Set your own `APP__AUTH__API_PASSWORD`; an open proxy on a shared WARP address
  gets abused and blocked.
- Pin the identity with `APP__WARP__CONFIG` and use one identity per
  deployment. WARP auto-registration can create a new device on each restart if
  the state directory is not persistent, and identity rotation is not a way
  around blocks.
- WARP does not lift the rules of your hosting provider or of the services you
  use. Check that they allow running a proxy. For example, Heroku's acceptable
  use policy (July 2025, section 6.A.XXI) prohibits any Internet proxy service
  that forwards to third-party-supplied hosts.
- Some services allow an account to be used from one address at a time; using
  WARP can conflict with that, so follow those services' rules too.

## Status

`GET /warp/status?api_password=...` requires the API password (it is not a
public endpoint) and returns JSON:

```json
{
  "enabled": true,
  "state": "connected",
  "transport": "quic",
  "exit_ip": "104.28.x.x",
  "colo": "SJC",
  "connected_since": 1760000000,
  "restarts": 0,
  "last_error": null
}
```

`state` is one of `disabled`, `registering`, `connecting`, `connected`,
`reconnecting`.

## What is not covered

- **Acestream engine P2P traffic** and a **local Acestream engine / Byparr**
  running on localhost are not reachable in WARP mode (all outbound proxying
  goes through WARP's SOCKS5 port and local engines are not proxied).
- **ffmpeg URL input is refused** in transcode mode: ffmpeg cannot use SOCKS,
  and only `http`/`https` inputs are accepted, so the `/proxy/transcode` routes
  do not work while WARP is on.
- **`/proxy/forward` does not look names up locally**: they are resolved at the
  far end of the tunnel, so a name that points to a private address is not
  refused up front. Private IP literals are still refused.
- **The iOS/FFI bridge does not run the WARP supervisor** and refuses to start
  when `warp.enabled` is true.

## Exit IP caveats

The exit IP is shared by many WARP users and can change when the tunnel
reconnects. MediaFlow tracks the current WARP exit IP for `{mediaflow_ip}`
substitution and `/proxy/ip`; while the tunnel has never been up it is treated
as unknown. Some websites and streaming services block WARP addresses.
