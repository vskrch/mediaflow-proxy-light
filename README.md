# MediaFlow Proxy Light ⚡️

[![Oracle approval](https://github.com/vskrch/mediaflow-proxy-light/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vskrch/mediaflow-proxy-light/actions/workflows/ci.yml)
[![Test](https://github.com/vskrch/mediaflow-proxy-light/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/vskrch/mediaflow-proxy-light/actions/workflows/test.yml)
[![Deploy docs](https://github.com/vskrch/mediaflow-proxy-light/actions/workflows/docs.yml/badge.svg?branch=main)](https://github.com/vskrch/mediaflow-proxy-light/actions/workflows/docs.yml)
[![Oracle image](https://github.com/vskrch/mediaflow-proxy-light/actions/workflows/oracle-image.yml/badge.svg?branch=main)](https://github.com/vskrch/mediaflow-proxy-light/actions/workflows/oracle-image.yml)
[![Release](https://github.com/vskrch/mediaflow-proxy-light/actions/workflows/release.yml/badge.svg)](https://github.com/vskrch/mediaflow-proxy-light/actions/workflows/release.yml)

A high-performance streaming proxy written in Rust. A lightweight, drop-in-compatible reimplementation of [MediaFlow Proxy](https://github.com/mhdzumair/mediaflow-proxy), optimised for throughput and low latency.

**[Full documentation](https://mhdzumair.github.io/mediaflow-proxy-light/)**  ·  **[Performance benchmarks](https://mhdzumair.github.io/mediaflow-proxy-light/benchmark/)**

## Performance at a glance

Measured against the reference Python proxy on Apple Silicon with nginx upstream
(full methodology and reproduction in [`docs/benchmark.md`](docs/benchmark.md)):

| Metric                       | Rust vs Python       |
|------------------------------|:--------------------:|
| **Memory footprint**         | **7.5 – 8.2× less**  |
| **CPU per request**          | **1.7 – 3.4× less**  |
| **Latency**                  | **+47% to +313% faster** at every concurrency level |
| **Throughput**               | **1.26× – 4.04× Rust** |
| **AES-CTR decryption**       | **~41× faster**      |
| **Minimum viable VPS**       | 512 MB (Rust) vs 2 GB (Python) |

## Features

### Stream Processing
- **HLS (M3U8)** manifest and segment proxying with real-time rewriting
- **MPEG-DASH (MPD)** — manifest processing, DASH-to-HLS conversion, ClearKey DRM decryption
- **Generic HTTP(S) stream** proxy with range-request (seeking) support
- Pre-buffering for HLS streams
- Optional **transcoding** to fMP4 (H.264 + AAC) via FFmpeg (build with `--features transcode`)

### EPG Proxy
- **XMLTV/EPG pass-through** — fetch and cache program guide data from any upstream source
- Built-in caching with configurable TTL (default 1 hour, env: `APP__EPG__CACHE_TTL`)
- Compatible with **Channels DVR**, Plex, Emby, Jellyfin, TiviMate, and all XMLTV clients
- Custom upstream request headers (`h_<Name>` params) for protected EPG sources
- Plain and base64-encoded destination URLs accepted
- `X-EPG-Cache: HIT/MISS` response header for observability

### IPTV
- **Xtream Codes (XC) API proxy** — stateless pass-through for live, VOD, series, timeshift/catch-up, and XMLTV EPG
- **Acestream P2P proxy** — HLS manifest or MPEG-TS output, stream multiplexing, session management
- **Telegram MTProto proxy** — high-speed parallel chunk downloads with full seeking support

### Video Extractors (25 hosts)
Extract direct stream URLs from video hosting services via `/extractor/video?host=<name>&d=<url>`.

Host names are **case-insensitive**.

| `host` | `host` | `host` |
|---|---|---|
| `city` | `lulustream` | `turbovidplay` |
| `doodstream` | `maxstream` | `uqload` |
| `f16px` | `mixdrop` | `vavoo` |
| `fastream` | `okru` | `vidfast` |
| `filelions` | `sportsonline` | `vidmoly` |
| `filemoon` | `streamtape` | `vidoza` |
| `gupload` | `streamwish` | `vixcloud` |
| `livetv` | `supervideo` | `voe` |
| `streamhg` | | |

### Proxy & Routing
- Domain/protocol/wildcard-based routing rules
- HTTP/HTTPS/SOCKS4/SOCKS5 proxy forwarding
- Per-route SSL verification control (supports self-signed/expired certificates)
- Public IP retrieval for Debrid service integration

### Security
- API password protection
- URL parameter encryption
- URL expiration and IP-based access control

### Other
- M3U playlist builder (`/playlist/playlist`, form at `/playlist_builder.html`)
- Built-in speedtest (`/speedtest`)
- JSON request metrics (`/metrics`)
- Web UI with URL generator, playlist builder, and EPG proxy configurator

---

## Installation

Download the latest release from the [Releases](https://github.com/mhdzumair/MediaFlow-Proxy-Light/releases) page.

| Platform | Binary |
|---|---|
| Linux AMD64 | `mediaflow-proxy-light-linux-x86_64` |
| Linux ARM64 | `mediaflow-proxy-light-linux-aarch64` |
| macOS Intel | `mediaflow-proxy-light-macos-x86_64` |
| macOS Apple Silicon | `mediaflow-proxy-light-macos-aarch64` |
| Windows 64-bit | `mediaflow-proxy-light-windows-x86_64.exe` |

### Docker

```bash
docker run -d \
  -p 8888:8888 \
  -e APP__SERVER__HOST=0.0.0.0 \
  -e APP__SERVER__PORT=8888 \
  -e APP__AUTH__API_PASSWORD=choose-a-long-secret \
  ghcr.io/mhdzumair/mediaflow-proxy-light:latest
```

Supports `linux/amd64` and `linux/arm64`.

### Linux / macOS binary

```bash
wget https://github.com/mhdzumair/MediaFlow-Proxy-Light/releases/latest/download/mediaflow-proxy-light-linux-x86_64
chmod +x mediaflow-proxy-light-linux-x86_64
sudo mv mediaflow-proxy-light-linux-x86_64 /usr/local/bin/mediaflow-proxy-light
mediaflow-proxy-light
```

---

## Deploy to a server

These steps build this repository with [Cloudflare WARP](docs/configuration/warp.md):
sites see a shared Cloudflare address instead of your server's. Registering a
WARP device accepts Cloudflare's WARP terms.

| | Oracle Cloud | AWS EC2 | Heroku |
|---|---|---|---|
| Server | `VM.Standard.A1.Flex`, 2 OCPUs, 12 GB | `t4g.small`, 2 vCPUs, 2 GB | Basic dyno, 0.5 GB |
| Cost | Always Free | $100 credit for new accounts, then paid | $7 per month |
| Data out | 10 TB per month free | 100 GB per month free, then charged per GB | 2 TB per month soft limit |
| Streaming at 10 Mbps | About 2,200 hours per month | About 22 hours per month free | About 440 hours per month |
| Your own domain | Needed | Needed | Not needed |
| Proxies allowed? | Check the provider's terms | Check the provider's terms | **No, prohibited** |

Provider limits and prices were checked in December 2026 and can change.
Oracle is the best fit for video because of its data allowance.

### Oracle Cloud

1. In the Oracle Console, open **Compute → Instances → Create instance** and set:

   | Setting | Value |
   |---|---|
   | Image | Ubuntu 24.04 (Arm / aarch64) |
   | Shape | Ampere `VM.Standard.A1.Flex`, 2 OCPUs, 12 GB |
   | Network | New VCN, public subnet, public IPv4 address on |
   | SSH key | Upload your public key, or download the generated private key |

   On "Out of host capacity", try another availability domain or try later.
2. Open the instance's VNIC, then **IPv4 addresses → Edit**, and change the
   public IP from ephemeral to **reserved**. Note the address.
3. In the subnet's security list, allow these ingress rules only:

   | TCP port | Source |
   |---|---|
   | 80 | `0.0.0.0/0` |
   | 443 | `0.0.0.0/0` |
   | 22 | Your own IP address, as `x.x.x.x/32` |

4. Continue with [Start it on the server](#start-it-on-the-server-oracle-and-aws),
   or let the server install and update itself as below.

**Automatic setup and updates.** In step 1, open **Advanced options →
Management → Cloud-init script** and paste this, with your own domain:

```bash
#!/bin/bash
curl -fsSL https://raw.githubusercontent.com/vskrch/mediaflow-proxy-light/main/deploy/setup.sh | DOMAIN=proxy.example.com bash
```

It installs Docker and starts the current `main` immediately. For later updates,
choose **Actions → Approve Oracle deployment → Run workflow → main** on GitHub.
The server checks hourly and deploys only if that exact `main` commit passed
the manual workflow. A newer commit needs fresh approval. The server returns to the
previous version if the new one does not start. An update that changes the proxy
interrupts running streams. The server runs whatever is on that `main` branch as
root, so use your own fork if you do not control this one: change the address
above and add `REPO=https://github.com/YOUR_GITHUB_NAME/mediaflow-proxy-light.git`
before `bash`. GitHub Actions must be enabled in the fork.

Do step 3, connect with SSH and wait for "Done.":

```bash
sudo tail -f /var/log/cloud-init-output.log   # Ctrl+C to leave
```

If it stopped with an error instead, run the same `curl` line again with
`sudo DOMAIN=` in place of `DOMAIN=`. Only after "Done.", do step 2, because
changing the address earlier can break the downloads. Add the DNS `A` record,
connect to the new address and run:

```bash
cd /opt/mediaflow-proxy-light
sudo grep API_PASSWORD .env                   # keep a copy
sudo docker compose restart caddy             # retry HTTPS now that DNS is set
sudo journalctl -u mediaflow-update           # update history
```

To check for approval right away, run `sudo systemctl start mediaflow-update`.
The manual Git/Compose commands below bypass approval. To stop polling, run
`sudo systemctl disable --now mediaflow-update.timer`.

Oracle can reclaim an Always Free server that stays idle for 7 days. See the
[Oracle guide](docs/oracle-cloud.md#limits).

### AWS EC2

1. In the EC2 console, choose **Launch instance** and set:

   | Setting | Value |
   |---|---|
   | Image | Ubuntu Server 24.04 LTS, **64-bit (Arm)** |
   | Instance type | `t4g.small` |
   | Key pair | Create one and download the `.pem` file |
   | Auto-assign public IP | Enable |
   | Storage | 30 GiB gp3 |

2. In the same form, create a security group with these inbound rules only:

   | TCP port | Source |
   |---|---|
   | 80 | Anywhere, `0.0.0.0/0` |
   | 443 | Anywhere, `0.0.0.0/0` |
   | 22 | My IP |

3. Open **Elastic IPs → Allocate**, then **Actions → Associate** it with the
   instance. Note the address. AWS charges $0.005 per hour for a public IPv4
   address (about $3.60 per month).
4. Open **Billing → Budgets** and create a monthly budget with an email alert.
   Video uses up the 100 GB data allowance quickly.
5. Connect, then add swap, because the build needs more than 2 GB of memory:

   ```bash
   chmod 400 key.pem
   ssh -i key.pem ubuntu@YOUR_IP
   ```

   ```bash
   sudo fallocate -l 6G /swapfile
   sudo chmod 600 /swapfile
   sudo mkswap /swapfile
   sudo swapon /swapfile
   echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
   ```

6. Continue with [Start it on the server](#start-it-on-the-server-oracle-and-aws).

On AWS's free plan, the account closes after 6 months or when the credit runs
out, whichever comes first, unless you move to a paid plan.

### Start it on the server (Oracle and AWS)

1. At your DNS provider, add an `A` record such as `proxy.example.com` that
   points to the server's address. On Cloudflare DNS, choose "DNS only". Wait
   until this command, run on your own computer, prints that address:

   ```bash
   dig +short proxy.example.com
   ```

2. Connect to the server and install Docker:

   ```bash
   ssh -i /path/to/private_key ubuntu@YOUR_IP
   ```

   ```bash
   sudo apt update && sudo apt install -y git curl
   curl -fsSL https://get.docker.com | sudo sh
   ```

3. Start the proxy, with your own domain on the `DOMAIN` line:

   ```bash
   git clone https://github.com/vskrch/mediaflow-proxy-light.git
   cd mediaflow-proxy-light
   cat > .env <<END
   API_PASSWORD=$(openssl rand -hex 24)
   DOMAIN=proxy.example.com
   COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml
   END
   chmod 600 .env
   sudo docker compose up -d --build
   ```

   The first build compiles everything, so it takes a while.
4. Show the generated password and keep a copy:

   ```bash
   grep API_PASSWORD .env
   ```

5. Check it. The second answer should contain `"state":"connected"`:

   ```bash
   curl https://proxy.example.com/health
   curl "https://proxy.example.com/warp/status?api_password=YOUR_PASSWORD"
   ```

| Problem | What to do |
|---|---|
| Certificate error or timeout | Run `sudo docker compose logs caddy`, then check the DNS record and ports 80 and 443 |
| WARP is not connected | Run `sudo docker compose logs mediaflow` |
| Build is killed (out of memory) | Check that `free -h` shows the swap, or use a larger instance |

To update later, run this in the project folder:

```bash
git pull
sudo docker compose up -d --build
```

### Heroku

> **Warning:** Heroku's acceptable use policy (July 2025, section 6.A.XXI)
> prohibits Internet proxy services, and using WARP does not change that.
> Heroku may suspend the app or your account. Prefer Oracle or AWS.

GitHub builds the image, so you do not need Docker. You need a Heroku account,
your own fork of this repository, and the
[Heroku CLI](https://devcenter.heroku.com/articles/heroku-cli) and
[GitHub CLI](https://cli.github.com/).

1. Create the app, with your own app name in place of `YOUR_APP`. WARP stays off
   until step 5:

   ```bash
   heroku login
   heroku create YOUR_APP --stack container
   heroku config:set -a YOUR_APP \
     APP__AUTH__API_PASSWORD="$(openssl rand -hex 24)" \
     APP__SERVER__WORKERS=1 \
     APP__WARP__ENABLED=false
   ```

2. In your fork, set `HEROKU_APP_NAME` in `.github/workflows/heroku-deploy.yml`
   to your app name, then commit and push it to `main`. On the fork's **Actions**
   tab, enable workflows if GitHub asks.
3. Create a Heroku token, then paste it when the second command asks for it:

   ```bash
   heroku authorizations:create -d github-deploy
   gh secret set HEROKU_API_KEY -R YOUR_GITHUB_NAME/mediaflow-proxy-light
   ```

4. Build and release. When the run has finished, start the dyno:

   ```bash
   gh workflow run heroku-deploy.yml -R YOUR_GITHUB_NAME/mediaflow-proxy-light
   heroku ps:scale web=1:basic -a YOUR_APP
   ```

5. Create one WARP identity and keep it. Without this, every dyno restart would
   register a new device. Open a shell on Heroku:

   ```bash
   heroku run bash -a YOUR_APP
   ```

   In that shell, run these and copy the long line that the second one prints.
   Treat it like a password. Then type `exit`:

   ```bash
   usque -c /tmp/warp.json register -a
   base64 -w0 /tmp/warp.json; echo
   ```

   Back on your computer, turn WARP on:

   ```bash
   heroku config:set -a YOUR_APP \
     APP__WARP__CONFIG="PASTE_THE_LINE" \
     APP__WARP__ENABLED=true
   ```

6. Get the address and password, then check them. The last answer should contain
   `"state":"connected"`:

   ```bash
   heroku info -a YOUR_APP    # the address is "Web URL"
   heroku config:get APP__AUTH__API_PASSWORD -a YOUR_APP
   curl https://YOUR_WEB_URL/health
   curl "https://YOUR_WEB_URL/warp/status?api_password=YOUR_PASSWORD"
   ```

If something fails, run `heroku logs --tail -a YOUR_APP`. To update later, sync
your fork and run the workflow again.

### Use it in Stremio

1. Open the configuration page of an addon that supports MediaFlow Proxy.
2. Enter your `https://` address as the proxy URL and your API password as the
   password.
3. Install the link that the addon generates. It may contain your password, so do
   not share it.

Only links that the addon sends through the proxy use it; others still go direct.
Some sites refuse WARP addresses.

---

## Configuration

Configuration is loaded from (in priority order): environment variables → TOML file → built-in defaults.

### Minimal setup

Choose your own password. `changeme` and `your-password` are placeholders: the server does not use them and prints a random password for the run instead.

```bash
APP__AUTH__API_PASSWORD=choose-a-long-secret mediaflow-proxy-light
```

### Full environment variable reference

```bash
# Server
APP__SERVER__HOST=0.0.0.0
APP__SERVER__PORT=8888
APP__SERVER__WORKERS=4

# Auth
APP__AUTH__API_PASSWORD=choose-a-long-secret

# Proxy / routing — core
APP__PROXY__CONNECT_TIMEOUT=30
APP__PROXY__BUFFER_SIZE=262144
APP__PROXY__FOLLOW_REDIRECTS=true
APP__PROXY__PROXY_URL="socks5://user:pass@proxy:1080"   # used by ALL_PROXY and by routes with "proxy": true
APP__PROXY__ALL_PROXY=false                              # proxy all traffic by default

# Proxy / routing — upstream tunables (defaults shown; see docs/benchmark.md)
APP__PROXY__REQUEST_TIMEOUT_FACTOR=8    # request timeout = CONNECT_TIMEOUT × this
APP__PROXY__MAX_CONCURRENT_PER_HOST=10  # per-origin concurrency cap (0 = unlimited)
APP__PROXY__POOL_IDLE_TIMEOUT=90        # idle conn TTL (seconds)
APP__PROXY__POOL_MAX_IDLE_PER_HOST=100  # idle conns kept per host per worker
APP__PROXY__BODY_READ_TIMEOUT=60        # manifest/playlist read timeout (seconds)

# Per-URL routing rules (JSON)
APP__PROXY__TRANSPORT_ROUTES='{
  "all://*.cdn.example.com": { "proxy": true, "proxy_url": "socks5://proxy:1080", "verify_ssl": true },
  "https://secure.example.com": { "proxy": false, "verify_ssl": false }
}'

# HLS
APP__HLS__PREBUFFER_SEGMENTS=5
APP__HLS__SEGMENT_CACHE_TTL=300
APP__HLS__INACTIVITY_TIMEOUT=60

# DASH / MPD
APP__MPD__LIVE_PLAYLIST_DEPTH=8
APP__MPD__LIVE_INIT_CACHE_TTL=60
APP__MPD__REMUX_TO_TS=false

# DRM (ClearKey key caching)
APP__DRM__KEY_CACHE_TTL=3600

# EPG proxy
APP__EPG__CACHE_TTL=3600        # seconds; 0 disables caching

# Logging
APP__LOG_LEVEL=info
```

### TOML config file

```bash
# Download example
wget https://raw.githubusercontent.com/mhdzumair/MediaFlow-Proxy-Light/main/config-example.toml -O config.toml
# Start with config
CONFIG_PATH=/path/to/config.toml mediaflow-proxy-light
```

---

## API Endpoints

### Stream proxy

| Method | Path | Description |
|---|---|---|
| `GET/HEAD` | `/proxy/stream` | Generic HTTP(S) stream proxy |
| `GET/HEAD` | `/proxy/stream/<filename>` | Stream proxy with filename hint |
| `GET/HEAD` | `/proxy/hls/manifest.m3u8` | HLS manifest proxy |
| `GET/HEAD` | `/proxy/hls/segment.<ext>` | HLS segment proxy |
| `GET/HEAD` | `/proxy/mpd/manifest.m3u8` | DASH → HLS manifest |
| `GET/HEAD` | `/proxy/mpd/playlist.m3u8` | DASH → HLS playlist (per profile) |
| `GET/HEAD` | `/proxy/mpd/segment.mp4` | DASH segment (fMP4) |
| `GET/HEAD` | `/proxy/mpd/segment.ts` | Same fMP4 segment (MPEG-TS remux is not supported) |
| `GET/HEAD` | `/proxy/mpd/init.mp4` | DASH init segment |

### EPG proxy

| Method | Path | Description |
|---|---|---|
| `GET/HEAD` | `/proxy/epg` | Fetch and cache XMLTV/EPG data |

**Parameters:**

| Parameter | Required | Description |
|---|---|---|
| `d` | Yes | Upstream EPG URL (plain or base64-encoded) |
| `api_password` | Yes* | API password (*if set) |
| `cache_ttl` | No | Override cache TTL in seconds; `0` disables |
| `h_<Name>` | No | Custom request header, e.g. `h_Authorization=Bearer token` |

**Channels DVR setup:** paste `/proxy/epg?d=<url>&api_password=<key>` as your XMLTV source URL.

### Extractor

| Method | Path | Description |
|---|---|---|
| `GET/HEAD` | `/extractor/video` | Extract stream URL from a video host |
| `GET/HEAD` | `/extractor/video.<ext>` | Same, with extension hint for players |

**Parameters:** `host=<name>` (see extractor table above), `d=<page_url>`, `api_password`.

### Xtream Codes

| Path | Description |
|---|---|
| `/player_api.php` | XC player API |
| `/xmltv.php` | XC EPG/XMLTV endpoint |
| `/get.php` | M3U playlist export |
| `/<u>/<p>/<id>.<ext>` | Short stream URL |

### Acestream

| Path | Description |
|---|---|
| `/proxy/acestream/manifest.m3u8` | HLS manifest for Acestream content |
| `/proxy/acestream/stream` | MPEG-TS stream |
| `/proxy/acestream/status` | Session status |

### Telegram

| Path | Description |
|---|---|
| `/proxy/telegram/stream` | Stream Telegram media |
| `/proxy/telegram/info` | Media info |
| `/proxy/telegram/status` | Connection status |

### Utilities

| Method | Path | Description |
|---|---|---|
| `GET` | `/proxy/ip` | Public IP of the proxy server |
| `POST` | `/generate_url` | Generate signed/encrypted proxy URL |
| `POST` | `/base64/encode` | Base64-encode a URL |
| `POST` | `/base64/decode` | Decode a base64 URL |
| `GET` | `/base64/check` | Check if a string is base64-encoded |
| `GET` | `/health` | Health check (unauthenticated) |
| `GET` | `/metrics` | Request metrics — **requires `?api_password=…`** (same credential as other endpoints) |
| `GET` | `/playlist/builder?url=<m3u>` | Proxy one M3U playlist |
| `GET` | `/playlist/playlist?d=[sort:][no_proxy:]<url>;<url>` | Merge playlists ([syntax](docs/usage/overview.md#playlist-builder)) |
| `GET` | `/speedtest` | Speed test UI |

---

## Example Usage

```bash
# Generic stream
mpv "http://localhost:8888/proxy/stream?d=https://example.com/video.mp4&api_password=secret"

# HLS with custom headers
mpv "http://localhost:8888/proxy/hls/manifest.m3u8?d=https://example.com/live.m3u8&h_Referer=https://example.com&api_password=secret"

# EPG proxy (for Channels DVR, Plex, etc.)
curl "http://localhost:8888/proxy/epg?d=http://provider.com/epg.xml&api_password=secret"

# Extract stream URL from a video host
curl "http://localhost:8888/extractor/video?host=vidoza&d=https://vidoza.net/abc123&api_password=secret"

# Get proxy server public IP (for Debrid allowlisting)
curl "http://localhost:8888/proxy/ip"
```

---

## Benchmarking

A reproducible, production-quality benchmark suite lives in
[`tools/benchmark/`](tools/benchmark/). It uses a Go client (no GIL) against
a native nginx upstream and measures latency, throughput, CPU and memory.

```bash
cd tools/benchmark

# 1. Build the client
go build -o bench bench.go

# 2. Start nginx upstream (serves /tmp/test.bin on :9997)
dd if=/dev/urandom of=/tmp/test.bin bs=1M count=7
nginx -c $(pwd)/nginx-bench.conf

# 3. With both proxies running (Rust on :8888, Python on :8889), run:
BENCH_UPSTREAM="http://127.0.0.1:9997/test.bin" ./bench
```

Full step-by-step guide: [`tools/benchmark/README.md`](tools/benchmark/README.md).
Published measurements and the reqwest-vs-Go analysis:
[`docs/benchmark.md`](docs/benchmark.md).

---

## Architecture

Full request, caching, egress, and deployment flow (matching `docker-compose.yml` + `docker-compose.https.yml` and [`src/app.rs`](src/app.rs)).

```mermaid
flowchart TB
    subgraph clients["Clients"]
        stremio["Stremio Addons (e.g. MediaFusion)"]
        players["IPTV Players / mpv / Channels DVR"]
        browser["Browser (Web UI / Speedtest)"]
    end

    subgraph host["Server (Docker Compose · e.g. Oracle Cloud)"]
        caddy["Caddy Reverse Proxy (:80 / :443 · auto TLS)"]
        caddyVol[("Volume: caddy (/data)")]

        subgraph app["mediaflow-proxy-light (:8888 · Actix-web)"]
            mw["Middleware: Cors → Logger (redacted) → AuthMiddleware"]

            subgraph routes["Routes (registration order)"]
                util["/health · /metrics · /warp/status · /generate_url* · /base64/*"]
                ui["/ · /speedtest · /playlist/* (rust-embed static/)"]
                hlsMpd["/proxy/hls/* · /proxy/mpd/* (ClearKey DRM)"]
                generic["/proxy/stream · /proxy/forward · /proxy/epg · /proxy/ip"]
                ext["/extractor/* (rquest / BoringSSL)"]
                extra["/proxy/telegram/* · /proxy/transcode/* · /proxy/acestream/*"]
                xtream["Xtream catch-all (/player_api.php · /xmltv.php · /{u}/{p}/{id})"]
            end

            subgraph state["Shared AppState (one instance across workers)"]
                cfg["Config (env → TOML → defaults)"]
                sm["StreamManager (reqwest pool · transport routes)"]
                caches["HlsPrebuffer · MPD LocalCache · EpgCache · AcestreamSessions · AppMetrics"]
            end

            subgraph warpMod["WARP Mode (APP__WARP__ENABLED=true)"]
                gate["WARP Gate (loopback relay · fail-closed · max 1024)"]
                sup["WARP Supervisor (health probe · auto-register / pinned)"]
                usque["usque (userspace SOCKS5 · QUIC / HTTP2)"]
            end
        end

        warpVol[("Volume: warp (/var/lib/warp)")]
        updater["systemd mediaflow-update.timer (hourly deploy/update.sh)"]
    end

    subgraph upstream["Upstream & External"]
        cf["Cloudflare WARP Edge (UDP/TCP 443)"]
        origins["CDNs · Video Hosts · IPTV / EPG · Telegram"]
        direct["Direct / proxy_url (when WARP=false)"]
        localEng["Local Acestream / Byparr / ffmpeg (WARP=false only)"]
        gh["GitHub Actions (manual approval on main)"]
    end

    stremio & players & browser -->|"HTTPS :443"| caddy
    caddy --- caddyVol
    caddy -->|"HTTP mediaflow:8888"| mw

    mw --> util & ui & hlsMpd & generic & ext & extra & xtream
    hlsMpd & generic & ext & extra & xtream --> state
    util --> state
    cfg -.-> sm & sup

    sm -->|"SOCKS5 (when WARP=true)"| gate
    gate -->|"only while Connected"| usque
    sup -->|"probes & watches state"| usque
    usque --- warpVol
    usque -->|"QUIC or HTTP/2"| cf
    cf --> origins

    sm -.->|"when WARP=false"| direct
    direct -.-> origins
    extra -.-> localEng

    updater -->|"checks approved commit"| gh
    updater -->|"build, /health check, rollback"| app
```

> **iOS / FFI note:** The optional `ffi` library target reuses `AppState` and `build_app()` with the same routes and caches, but does not run the WARP supervisor.

---

## CI/CD & Deployment Pipeline

Pushes and pull requests run tests. Deployment and publishing workflows require **Run workflow** in GitHub Actions. The hourly Oracle updater ([`deploy/update.sh`](deploy/update.sh)) checks for a successful manual run on the current `main` SHA and rolls back if `/health` fails. Check `/warp/status` separately for tunnel readiness.

```mermaid
flowchart LR
    manual["Run workflow on main"] --> ci["Approve Oracle deployment (ci.yml)"]
    pushMain["Push / PR to main"] --> test["Test (test.yml)"]
    manual --> docs["Deploy docs (docs.yml)"]
    manual --> oracleImg["Oracle image (oracle-image.yml)"]
    manual -->|"existing release tag"| release["Release (release.yml)"]

    ci -->|"cargo check + test"| ciGate["Success on main"]
    ciGate -->|"polled hourly"| oracleHost["Oracle Cloud (deploy/update.sh)"]
    oracleHost -->|"build & /health check"| live["MediaFlow + WARP + Caddy"]
    oracleHost -->|"on failure"| rollback["Rollback to :previous"]

    test --> lint["Lint & test (fmt, clippy, machete)"]
    test --> android["Android arm64-v8a smoke"]
    test --> ios["iOS aarch64 smoke"]

    docs -->|"mkdocs build --strict"| pages["GitHub Pages"]
    oracleImg -->|"docker build + /health smoke"| preRel["oracle-amd64 prerelease"]
    release --> bins["Desktop · iOS · Android · GHCR"]
```

| Workflow | File | Trigger | What it does |
|---|---|---|---|
| **Approve Oracle deployment** | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Manual on `main` | `cargo check --all-targets --all-features` and `cargo test --features transcode,redis,ffi` before approval |
| **Test** | [`.github/workflows/test.yml`](.github/workflows/test.yml) | Push / PR to `main` | `rustfmt`, `clippy -D warnings`, release unit/auth/config tests, `cargo machete`, plus Android & iOS smoke builds |
| **Deploy docs** | [`.github/workflows/docs.yml`](.github/workflows/docs.yml) | Manual | Builds MkDocs with `--strict` and publishes to GitHub Pages |
| **Oracle image** | [`.github/workflows/oracle-image.yml`](.github/workflows/oracle-image.yml) | Manual | Builds `Dockerfile.heroku`, smoke-tests `/health`, publishes `image.tar.gz` as prerelease `oracle-amd64` |
| **Release** | [`.github/workflows/release.yml`](.github/workflows/release.yml) | Manual; enter an existing release tag | Builds 5 desktop binaries, iOS xcframework, Android artifacts, multi-arch GHCR image, and release notes |
| **Heroku (legacy)** | [`.github/workflows/heroku-deploy.yml`](.github/workflows/heroku-deploy.yml) | Manual (`workflow_dispatch`) | Kept for reference; not run automatically |

---

## Development

### Prerequisites

- A recent stable Rust toolchain (the Dockerfile uses 1.95)
- For Windows: MinGW-w64
- For the `extractors` feature (default): cmake, ninja, perl, Go and libclang (BoringSSL build)

### Build

```bash
git clone https://github.com/mhdzumair/MediaFlow-Proxy-Light
cd mediaflow-proxy-light
cargo build --release
CONFIG_PATH=./config.toml ./target/release/mediaflow-proxy-light
```

### Tests & linting

```bash
cargo test
cargo fmt
cargo clippy
```

---

## License

[MIT License](LICENSE)

## Contributing

Contributions are welcome — please open a Pull Request on GitHub.
