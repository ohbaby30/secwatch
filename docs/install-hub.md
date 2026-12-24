# Hub Installation

**English** | [简体中文](安装主控端.md)

`install-hub` is the single-file installation wizard (beta) for the SecWatch Hub. It performs the initial deployment and read-only checks. For an existing Hub, see [Upgrade and Uninstall](../README.md#upgrade-and-uninstall); do not reinstall.

The wizard does not modify the firewall, DNS or existing site configurations, uninstall packages, or delete user data.

## Requirements

| Item | Requirement |
| :--- | :--- |
| System | Debian / Ubuntu, AMD64 or ARM64 |
| Access and tools | Root session, `curl`, Python 3.8+ |
| Domain | IPv4 A record pointing to the entry server; on Cloudflare, use "DNS only" |
| Ports | `caddy` mode requires TCP 80 and 443 to be unused and open to the public |
| Docker | Installed by the wizard if absent. If Docker is present without Compose v2, install the plugin first |

## Installation

Run as root in an empty directory:

```bash
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/install-hub -o install-hub && chmod +x ./install-hub && ./install-hub --lang en
```

The wizard confirms the domain, deployment mode and installation plan, and proceeds after you enter `yes`. The default language is Chinese; include `--lang en` in every command for English output.

| Result | Next step |
| :--- | :--- |
| **ready** | [Sign in](../README.md#2-sign-in) |
| **configuration pending** | Complete the domain, certificate or reverse proxy configuration, then run `./install-hub --lang en --check` |

### Preflight and non-interactive installation

`--dry-run` performs checks and prints the installation plan without modifying the system:

```bash
./install-hub --lang en --dry-run --domain sec.example.com --mode caddy
```

Use `--yes` in non-interactive environments. It skips the final confirmation, so run a preflight first. Replace the domains and addresses in the examples with actual values.

## Deployment modes

| Mode | Use case | Configuration required after installation |
| :--- | :--- | :--- |
| `caddy` (recommended) | Hosts with ports 80 and 443 unused | None; certificates are issued and renewed automatically |
| `nginx` | Existing Nginx on the host | Include the site snippet and configure a certificate |
| `host-caddy` | Existing Caddy on the host | Import the site snippet |
| `npm-same` | Nginx Proxy Manager (NPM) on the same Docker host | Create a Proxy Host in NPM |
| `npm-remote` | NPM on another host, reaching the Hub over a private network | Create a Proxy Host in NPM and restrict the sources allowed on port 8780 |
| `manual` | Other reverse proxies | Follow the generated instructions |

Except in `caddy` mode, the wizard does not modify or reload an existing reverse proxy. It only generates configuration snippets and a `README.txt` in the `proxy/` subdirectory. The installation directory has mode `0700`; copy the snippets to a location the reverse proxy can read instead of relaxing the directory permissions.

### nginx and host-caddy

```bash
./install-hub --lang en --domain sec.example.com --mode nginx
```

For Caddy, set the mode to `host-caddy`. The Hub listens on `127.0.0.1:8780` only, and the trusted proxy is set automatically to the gateway address of a dedicated Docker network.

- **Nginx**: Copy `proxy/secwatch-hub.nginx.conf` to the include directory, configure the certificate, run `nginx -t` and reload.
- **Caddy**: Copy `proxy/secwatch-hub.caddy` to a location Caddy can read, add it with `import`, run `caddy validate` and reload.

### npm-same

```bash
./install-hub --lang en --domain sec.example.com --mode npm-same --npm-network secwatch-proxy --npm-container npm-app
```

- NPM must already be attached to the specified Docker network. If the network contains multiple containers, identify NPM with `--npm-container` or `--npm-ip`.
- Create a Proxy Host in NPM with the upstream `secwatch-hub:8780`. Enable Websockets Support, a certificate and Force SSL, and paste the contents of `proxy/secwatch-hub.npm-advanced.conf` into Advanced.
- If the NPM container's IP changes after it is recreated, update `SECWATCH_TRUSTED_PROXIES` in `.env`.

### npm-remote

```bash
./install-hub --lang en --domain sec.example.com --mode npm-remote --hub-bind-ip 10.0.0.10 --trusted-proxies 10.0.0.20/32
```

- `--hub-bind-ip` is the private IPv4 address of the Hub host. `--trusted-proxies` is the private source address of NPM.
- Allow only NPM to reach port 8780 on the Hub host.
- Set the Proxy Host upstream to port 8780 on the Hub host's private address. Certificate and Advanced settings are the same as for `npm-same`.

### manual

If the reverse proxy runs on the same host, only the domain and mode are required. If it runs on another host, also specify `--hub-bind-ip` and `--trusted-proxies`, and set `--expected-ip` to the public IPv4 address of the reverse proxy host. Otherwise, if the Hub host has a public IP, installation aborts because the domain does not resolve to it.

```bash
# Reverse proxy on the same host
./install-hub --lang en --domain sec.example.com --mode manual

# Reverse proxy on another host
./install-hub --lang en --domain sec.example.com --mode manual --hub-bind-ip 10.0.0.10 --trusted-proxies 10.0.0.20/32 --expected-ip 203.0.113.10
```

## Post-installation check

`--check` performs a read-only check of container health and `https://<domain>/healthz`. If a custom installation directory was used, pass the same `--dir`.

```bash
./install-hub --lang en --check
```

| Exit code | Meaning |
| :--- | :--- |
| `0` | Preflight passed, or ready |
| `1` | Check failed, container unhealthy, or installation metadata not found |
| `2` | Invalid options |
| `3` | Configuration pending: the container is not ready, or HTTPS or the reverse proxy is not fully configured |

## Failure recovery

If installation fails, the wizard retains existing files and data. It performs no automatic cleanup and does not overwrite existing directories, or containers or Compose projects with the same name.

| Failed stage | Resolution |
| :--- | :--- |
| Installing Docker | Resolve the package source or package conflict, then rerun the original command |
| Creating the installation directory | Inspect the retained directory and handle it manually once confirmed unnecessary, or specify a new `--dir` and `--project-name` |
| Starting containers | Use the retry, log or stop commands shown in the failure message; `down` does not delete `data/` or the certificate volume |

## GeoIP privacy

By default, the Hub queries [ipwho.is](https://ipwhois.io/privacy) for the location of public IPs from logins, visitors and security event sources. Requests contain only the IP being queried; the provider can also see the Hub's egress IP. Private and reserved addresses are not sent. Results are cached locally for 30 days, separately for each interface language. After a language change, displayed addresses are queried again if no result is cached in that language.

To disable queries:

- **New installation**: Append `--no-geoip`.
- **Existing installation**: Set `SECWATCH_GEOIP_ENABLED` to `false` in `.env`, then run `docker compose up -d`.

Cached locations may still be displayed after queries are disabled. Event collection and alerting are not affected.

## Options

| Option | Description |
| :--- | :--- |
| `--domain` | Hub domain |
| `--mode` | Deployment mode, default `auto` |
| `--dir` | Installation directory, default `/opt/secwatch-hub` |
| `--project-name` | Compose project name, default `secwatch-hub` |
| `--lang` | Interface language, `zh` (default) or `en`. `zh` uses the `Asia/Shanghai` time zone; `en` uses the server's time zone |
| `--email` | ACME notification email, optional |
| `--expected-ip` | Verifies that the domain's A record matches the given public IPv4 address and aborts on mismatch. For cross-host `manual`, use the public IPv4 address of the reverse proxy host |
| `--hub-bind-ip` | Private IPv4 address the Hub listens on; required for `npm-remote` |
| `--trusted-proxies` | Private IP or CIDR of the reverse proxy; required for `npm-remote` and cross-host `manual` |
| `--npm-network` | Docker network used by `npm-same`, default `secwatch-proxy` |
| `--npm-container`, `--npm-ip` | Identifies the NPM container or its network address |
| `--no-geoip` | Disables external IP geolocation |
| `--dry-run` | Preflight only |
| `--check` | Check only |
| `--yes` | Skips the final confirmation |

The time zone determines when traffic statistics reset and the times shown in notifications. Change it with `TZ` in `.env`.

## Verification scope

| Status | Scope |
| :--- | :--- |
| Real host | Ubuntu with Docker preinstalled, `nginx` mode; DNS and HTTPS were simulated |
| Disposable containers (ARM64) | Automatic Docker installation on Debian 12 and Ubuntu 20.04 / 24.04; all six modes |
| Not yet verified | Automatic Docker installation on a real host, and certificate issuance with public DNS |

Before production use, complete an installation and check on a test host.
