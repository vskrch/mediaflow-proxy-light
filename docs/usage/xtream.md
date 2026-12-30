# Xtream Codes Proxy

MediaFlow Proxy Light includes a stateless Xtream Codes (XC) API proxy. Configure your IPTV player to point at the proxy instead of the provider, and all stream URLs are automatically rewritten to flow through the proxy.

## Endpoints

| Path | Description |
|---|---|
| `/player_api.php` | XC player API (channels, VOD, series, catch-up) |
| `/xmltv.php` | XC EPG/XMLTV endpoint |
| `/get.php` | M3U playlist export |
| `/<username>/<password>/<stream_id>.<ext>` | Short stream URL |

## Proxy setup

The provider's address is part of the username, so the server needs no provider setting.

The username is the URL-safe base64 (no padding) of `<provider_url>:<xc_username>:<api_password>`. Leave out `:<api_password>` only if authentication is off. The password is your provider password, passed through unchanged.

If your username is one to five digits and authentication is enabled, regenerate it in the URL generator. These names can look like port numbers in the original format. The generator now encodes `v2:["https://provider.example","42","your-api-password"]` as URL-safe base64 without padding. Previously issued `host:port:username` tokens keep their original meaning.

```bash
printf '%s' 'http://provider.example:8080:alice:choose-a-long-secret' | base64 | tr '+/' '-_' | tr -d '=\n'
```

In your IPTV player (TiviMate, IPTV Smarters, etc.):

1. **Server URL**: `http://<proxy-host>:8888`
2. **Username**: the encoded value
3. **Password**: your provider password

The **Xtream** tab of the URL generator builds these values. Other parameters such as `action` are forwarded to the provider.

## Supported content types

| Type | Support |
|---|---|
| Live streams | Supported |
| VOD (movies) | Supported |
| Series | Supported |
| Catch-up / Timeshift | Supported |
| XMLTV EPG | Supported (via `/xmltv.php`) |

## Notes

- The proxy is **stateless** — it does not store any XC credentials or session data.
- All stream URLs in the XC API response are rewritten to point at the proxy.
