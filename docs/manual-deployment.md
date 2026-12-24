# Manual Hub Deployment

**English** | [简体中文](手动部署.md)

For environments where Docker Compose and the reverse proxy are managed directly. Prerequisites:

- A Linux host (AMD64 / ARM64) with Docker and Compose v2
- An HTTPS domain reachable from browsers and all nodes

Run all commands below as root.

## 1. Prepare the files

```bash
umask 077
mkdir -p /opt/secwatch-hub && cd /opt/secwatch-hub
curl -fL https://raw.githubusercontent.com/ohbaby30/secwatch/main/secwatch-hub/docker-compose.yml -o docker-compose.yml
curl -fL https://raw.githubusercontent.com/ohbaby30/secwatch/main/secwatch-hub/.env.example -o .env.example
cp -n .env.example .env
install -d -m 700 -o 10001 -g 10001 ./data
```

The `latest` image is used by default. For production, specify an [exact version](https://github.com/ohbaby30/secwatch/releases) in `docker-compose.yml`.

## 2. Configure `.env`

| Deployment | `SECWATCH_BIND_ADDR` | `SECWATCH_TRUST_PROXY` | `SECWATCH_TRUSTED_PROXIES` |
| :--- | :--- | :--- | :--- |
| Reverse proxy on the same host | `127.0.0.1` | `true` | Leave empty |
| Reverse proxy on another host | Private or tunnel address of the Hub host | `true` | Private source address of the reverse proxy |
| No reverse proxy (trusted private networks only) | Private address of the Hub host | `false` | Leave empty |

- **Trusted proxies**: The Hub accepts visitor IPs only from trusted proxies. When left empty, all private sources are trusted, which suits a same-host reverse proxy with the Hub listening on `127.0.0.1` only; the related startup log notice can be ignored. Do not set `127.0.0.1` for a same-host reverse proxy: inside the container, the Hub sees the Docker gateway as the source, and all visitors would appear under a single IP.
- **HTTPS**: `SECWATCH_SECURE_COOKIE` is enabled by default, which requires the dashboard to be accessed over HTTPS. Without a reverse proxy it must be set to `false`, in which case credentials and reported data are transmitted in plaintext. Do not expose port 8780 to the public internet.
- **Privacy**: To disable external IP geolocation, set `SECWATCH_GEOIP_ENABLED=false` before the first start. See [GeoIP privacy](install-hub.md#geoip-privacy).

## 3. Start the Hub

```bash
docker compose config --quiet && docker compose pull && docker compose up -d
```

## 4. Configure the reverse proxy

The reverse proxy must disable response buffering so that the real-time event stream (SSE) works correctly. Reference configurations:

- [Caddy](../secwatch-hub/Caddyfile.example)
- [Nginx Proxy Manager](../secwatch-hub/npm-advanced.conf.example)

Confirm that `https://<domain>/healthz` returns `{"status":"ok"}`, then [sign in](../README.md#2-sign-in) and [add a server](../README.md#3-add-a-server).
