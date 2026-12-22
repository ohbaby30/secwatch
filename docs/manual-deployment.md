# Manual Hub Deployment

**English** | [简体中文](手动部署.md)

Use this guide if you want to manage the Compose file and reverse proxy yourself. You need:

- A Linux host (AMD64 / ARM64) with Docker and the Compose plugin installed
- An HTTPS domain that browsers and all nodes can reach
- An account that can manage Docker and the data directory

## 1. Prepare the directory and configuration

Run on the Hub server:

```bash
umask 077
mkdir secwatch-hub && cd secwatch-hub
curl -fL https://raw.githubusercontent.com/ohbaby30/secwatch/main/secwatch-hub/docker-compose.yml -o docker-compose.yml
curl -fL https://raw.githubusercontent.com/ohbaby30/secwatch/main/secwatch-hub/.env.example -o .env.example
cp -n .env.example .env
chmod 600 .env
sudo install -d -m 700 -o 10001 -g 10001 ./data
vi .env
```

## 2. Configure privacy and listening settings

If you do not want public IPs to be sent to an external geolocation service, set `SECWATCH_GEOIP_ENABLED=false` in `.env` before the first start.

The [configuration template](../secwatch-hub/.env.example) listens on `0.0.0.0:8780` and enables secure cookies by default. We recommend that browsers and Agents all connect over HTTPS.

| Deployment | Recommended configuration |
| :--- | :--- |
| Reverse proxy on the same host (host process) | Set `SECWATCH_BIND_ADDR=127.0.0.1`; see the [Caddy example](../secwatch-hub/Caddyfile.example) |
| Reverse proxy on a separate host | Bind to the Hub's private or tunnel address and allow only the proxy host through the firewall; see the [Nginx Proxy Manager example](../secwatch-hub/npm-advanced.conf.example) to turn off SSE buffering |
| Direct access without a reverse proxy | Set `SECWATCH_TRUST_PROXY=false` to ignore forwarded headers. Never expose the plaintext management port to the internet |

With a reverse proxy, keep `SECWATCH_TRUST_PROXY=true` and set `SECWATCH_TRUSTED_PROXIES` explicitly to the **proxy source IP or range that the Hub actually sees**. With container networking, this may differ from the address the host listens on.

## 3. Start and sign in

```bash
docker compose config --quiet
docker compose pull
docker compose up -d
docker compose ps
```

Open the dashboard at your HTTPS domain. The default administrator account is `admin`. `SECWATCH_ADMIN_PASS` only takes effect when the database is first created. If you did not set it, read the generated initial password in a private terminal on the Hub server:

```bash
sudo cat ./data/secwatch.db.initial-password
```

After signing in, change the password and delete the initial password file. We recommend enabling two-factor authentication and storing the recovery codes offline. Then [add your first server](../README.md#add-your-first-server).

For upgrades, backups and everyday commands, see [README · Updates and Operations](../README.md#updates-and-operations).
