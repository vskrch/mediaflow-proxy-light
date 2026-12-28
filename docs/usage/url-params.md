# URL Parameters & Encoding

## Common parameters

Most proxy endpoints accept these common parameters:

| Parameter | Description |
|---|---|
| `d` | Destination URL. Plain or base64-encoded (see below). |
| `api_password` | API password (required when `APP__AUTH__API_PASSWORD` is set) |
| `h_<Name>` | Custom upstream request header. `h_Authorization=Bearer+token` sends `Authorization: Bearer token`. |

## Custom headers (`h_<Name>`)

Pass any upstream request header by prefixing the header name with `h_`:

```
?d=<url>&h_Referer=https://example.com&h_Origin=https://example.com
```

Common use cases:

| Param | Upstream header |
|---|---|
| `h_Authorization=Bearer+<token>` | `Authorization: Bearer <token>` |
| `h_Referer=https://site.com` | `Referer: https://site.com` |
| `h_Origin=https://site.com` | `Origin: https://site.com` |
| `h_User-Agent=Mozilla/5.0+...` | `User-Agent: Mozilla/5.0 ...` |

Note: `+` in query string values is decoded as a space. URL-encode special characters if needed.

## Base64 URL encoding

Destination URLs that contain `&`, `=`, credentials, or other special characters can be base64-encoded to avoid query string parsing issues.

The stream, forward, HLS, DASH, EPG, extractor and playlist endpoints detect a base64-encoded `d` automatically. The transcode, Acestream and Telegram endpoints need a plain (percent-encoded) URL.

### Encode a URL

Using the proxy's built-in endpoint:

```bash
curl -X POST "http://localhost:8888/base64/encode?url=http%3A%2F%2Fprovider.com%2Fepg%3Fuser%3Dfoo%26pass%3Dbar&api_password=secret"
```

Using the command line:

```bash
echo -n "http://provider.com/epg?user=foo&pass=bar" | base64
# aHR0cDovL3Byb3ZpZGVyLmNvbS9lcGc/dXNlcj1mb28mcGFzcz1iYXI=
```

Then use the encoded value as `d`:

```
/proxy/epg?d=aHR0cDovL3Byb3ZpZGVyLmNvbS9lcGc/dXNlcj1mb28mcGFzcz1iYXI=&api_password=secret
```

### Check if a value is base64

```bash
curl "http://localhost:8888/base64/check?d=aHR0cDovL2V4YW1wbGUuY29t&api_password=secret"
```

## URL generation (Web UI)

Open `http://localhost:8888/url_generator.html` for a form that builds proxy URLs for the HLS, DASH, stream, extractor, EPG, Xtream, Acestream and Telegram endpoints.

## Generated and encrypted URLs

`POST /generate_url` builds a proxy URL. It needs no authentication header or query parameter: the `api_password` in the body is the encryption key.

```bash
curl -X POST http://localhost:8888/generate_url \
  -H "Content-Type: application/json" \
  -d '{
    "mediaflow_proxy_url": "http://localhost:8888",
    "endpoint": "/proxy/stream",
    "destination_url": "https://example.com/video.mp4",
    "api_password": "choose-a-long-secret",
    "expiration": 3600,
    "ip": "1.2.3.4"
  }'
# {"url": "http://localhost:8888/_token_.../proxy/stream"}
```

| Field | Description |
|---|---|
| `mediaflow_proxy_url` | Required. Public base URL of the proxy, including any path prefix. |
| `destination_url` | Required. Upstream URL. |
| `endpoint` | Proxy path, e.g. `/proxy/stream`. |
| `query_params`, `request_headers`, `response_headers`, `propagate_response_headers` | Objects of strings. |
| `remove_response_headers` | List of header names. |
| `filename` | File name hint. |
| `api_password` | When set, the result is an encrypted URL. When empty, it is a plain query-string URL. |
| `expiration` | Lifetime in seconds (encrypted URLs only). |
| `ip` | Only this client IP may use the URL (encrypted URLs only). |
| `base64_encode_destination` | Base64-encode the destination. |
| `stream_transformer` | Accepted but not supported: it is not applied to the stream. |

`POST /generate_urls` takes `mediaflow_proxy_url`, `api_password`, `expiration`, `ip` and a `urls` list of the other fields.

An encrypted URL hides the destination. With `expiration` or `ip` set it stops working after that time or from another address.
