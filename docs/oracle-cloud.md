# Oracle Cloud Free Tier

Runs the proxy with Cloudflare WARP and HTTPS on one Always Free Arm server.
Limits below are from Oracle's
[Always Free page](https://docs.oracle.com/en-us/iaas/Content/FreeTier/resourceref.htm),
read in December 2026.

| Resource | Always Free | What it means here |
|---|---|---|
| `VM.Standard.A1.Flex` | 2 OCPUs, 12 GB in total | Use this one |
| `VM.Standard.E2.1.Micro` | 1/8 OCPU, 1 GB, 50 Mbps | Too small to build the image |
| Outbound data | 10 TB per month | About 2,200 hours at 10 Mbps |

To have the server install the proxy and follow new versions by itself, see
"Automatic setup and updates" in the
[README](https://github.com/vskrch/mediaflow-proxy-light#oracle-cloud).

## 1. Create the server

1. Create a `VM.Standard.A1.Flex` instance with 2 OCPUs, 12 GB and Ubuntu.
2. Give it a **reserved** public IP, so the address survives a rebuild.
3. In the subnet's security list allow TCP 80 and 443 from anywhere, and TCP 22
   from your own address only. Do not open 8888.
4. Point a domain or subdomain at the IP.

## 2. Start it

[Install Docker](https://docs.docker.com/engine/install/ubuntu/), then run this
with your own domain in place of `proxy.example.com`:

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

`COMPOSE_FILE` keeps the HTTPS setup in every later command. Without it, a plain
`docker compose up` would publish port 8888 without HTTPS. To update later:

```bash
git pull
sudo docker compose up -d --build
```

The first start registers a free WARP device, which accepts Cloudflare's WARP
terms. See [Cloudflare WARP](configuration/warp.md).

## 3. Check it

```bash
curl https://proxy.example.com/health
curl "https://proxy.example.com/warp/status?api_password=YOUR_PASSWORD"
```

The second answer should contain `"state":"connected"`.

## 4. Use it in Stremio

The proxy is not a Stremio addon. In an addon that supports MediaFlow Proxy,
enter `https://proxy.example.com` as the proxy URL and `API_PASSWORD` as the
password, then install the addon link it generates. That link may contain the
password, so do not share it.

## Limits

- **Logs:** Caddy writes the full address of a failed request, including
  `api_password`, to its own container log. Remove it before sharing that log.
- **Idle servers can be reclaimed.** Oracle may take back an Always Free server
  when, over 7 days, CPU (95th percentile), network and memory use are all under
  20%. A proxy for a few people can fall below that. Keep a copy of `.env`.
- **Viewers' networks** only see an HTTPS connection to your domain. Links that
  an addon does not send through the proxy still go direct.
- **Some sites refuse** WARP or data-centre addresses, and the proxy cannot
  change that. To go out from Oracle's address instead, add
  `WARP_ENABLED=false` to `.env` and run `sudo docker compose up -d` again.
- Check that Oracle's terms and those of the services you use allow a proxy.
