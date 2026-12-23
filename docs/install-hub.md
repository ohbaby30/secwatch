# SecWatch Hub Installation Guide (Beta)

**English** | [简体中文](安装主控端.md)

`install-hub` performs a first-time installation of the SecWatch Hub on your **Hub server** and can run a read-only check afterwards. All you need is this one file and Python 3.8+.

> [!IMPORTANT]
> Do not reinstall over an existing Hub. For updates and routine operations, see [README · Updates and Operations](../README.md#updates-and-operations).

| You want to | See |
| :--- | :--- |
| Install and sign in quickly | [Quick start](#quick-start) |
| Use an existing Nginx, Caddy or NPM | [Choose a deployment mode](#choose-a-deployment-mode) |
| Review the plan without changing the system | [Pre-installation check](#pre-installation-check) |
| Resolve `configuration pending` or a failed installation | [Post-installation check](#post-installation-check), [Failure recovery and retry](#failure-recovery-and-retry) |
| Stop GeoIP queries to external services | [GeoIP privacy and how to turn it off](#geoip-privacy-and-how-to-turn-it-off) |
| Look up an option | [Option reference](#option-reference) |
| See what has been verified | [Testing and verification scope](#testing-and-verification-scope) |

**What the installer never does:** change your firewall or DNS, take over existing sites, uninstall packages, or delete user data.

The installer is in Chinese by default. Add `--lang en` to every command, as this guide does, for English prompts, errors, help and generated files. The dashboard and notifications are currently in Chinese only.

## Quick start

Run every step below on the **Hub server**. These steps use the recommended `caddy` mode, in which a standalone Caddy container issues the HTTPS certificate automatically.

**Prerequisites:**

| Item | Requirement |
| :--- | :--- |
| System | Debian / Ubuntu, `amd64` or `arm64` |
| Access and tools | A root session (run `sudo -i` first if needed), with `curl` and Python 3.8+ installed |
| Domain | An IPv4 A record pointing to this server's public IP; on Cloudflare, choose "DNS only" |
| Ports | TCP 80 and 443 unused on this server, and open to the public in your cloud security group or firewall |
| Docker | Optional, as the wizard can install it. If you already have the Docker engine but not the Compose v2 plugin, install the plugin manually first |

> [!NOTE]
> **IP geolocation is on by default.** When needed, the Hub sends the public IPs of logins, visitors and security event sources to `ipwho.is`. To turn this off before the first start, add `--no-geoip` to the end of the command below.

**1. Download and start the wizard.** In a root session, enter a private, empty directory and run the following line. If any step fails, the command stops there.

```bash
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/install-hub -o install-hub && chmod +x ./install-hub && ./install-hub --lang en
```

**2. Follow the prompts.** Enter your domain, choose standalone Caddy, review the plan and type `yes`.

**3. Check the result.**

| Final status | Next step |
| :--- | :--- |
| **ready** | Read the initial password and sign in (see the next step) |
| **configuration pending** | Check your domain, certificate and proxy, then run `./install-hub --lang en --check`. If you installed with `--dir`, pass the same option again |

**4. Sign in.** Read the initial password in a private root terminal on the Hub server. The path below is the default; adjust it if you used `--dir`. Do not display the password on a shared screen or in a recorded terminal.

```bash
cat /opt/secwatch-hub/data/secwatch.db.initial-password
```

Open your HTTPS domain in a browser and sign in as `admin`. Change the password and delete the file right away. We recommend enabling two-factor authentication and storing the recovery codes offline. Then add a node as described in [README · Add your first server](../README.md#add-your-first-server).

<details>
<summary><strong>Installing without curl, or running from any directory</strong></summary>

- You can also upload `install-hub` on its own to a private directory on the server. If your upload tool does not keep the executable permission, run `chmod +x ./install-hub` once before the first run.
- To run `install-hub` from any directory, place the file in `/usr/local/bin/`, which is on the PATH, and make it executable. First confirm that no other command has the same name.

</details>

## Defaults and runtime environment

| Item | Value |
| :--- | :--- |
| Hub image | `ghcr.io/ohbaby30/secwatch-hub`, pinned to the version tag that matches the installer |
| Standalone Caddy image (`caddy` mode only) | `caddy:2.11.9-alpine` |
| Default install directory | `/opt/secwatch-hub` |
| Default Compose project name | `secwatch-hub` |
| Time zone | With `--lang en`, the server's own time zone, or `UTC` if it cannot be read. Without it, `Asia/Shanghai`. The plan shows the English-mode value |
| Privileges | Root is required for installation and checks |

The time zone sets when daily traffic resets and the times shown in notifications. To change it later, edit `TZ` in `.env`, then run `docker compose up -d` with the original project name.

Run all commands below in a root session, in the directory that contains `install-hub`. Without `--dir`, the default install directory is used.

> [!IMPORTANT]
> `sec.example.com` in the commands below is only an example. **Replace it with your own Hub domain**, or both the pre-check and the certificate will fail.

<details>
<summary><strong>Docker connection and environment isolation</strong></summary>

- Docker is accessed only through the local socket `unix:///var/run/docker.sock`.
- Compose commands explicitly set the project directory, `.env`, project name and Compose file. `COMPOSE_*`, `SECWATCH_*`, `TZ` and remote `DOCKER_*` variables from the calling environment are cleared.

</details>

## Pre-installation check

`--dry-run` only probes the system and shows the plan. It does not create directories, write files, start services or change the system:

```bash
./install-hub --lang en --dry-run --domain sec.example.com --mode caddy
```

There are three ways to run the installer:

| Method | Command | Description |
| :--- | :--- | :--- |
| Interactive wizard | `./install-hub --lang en` | Prompts for the mode and any missing options |
| Read-only pre-check | Add `--dry-run` | Only shows the checks and planned actions |
| Non-interactive install | Add `--yes` | **Skips the final confirmation** and installs as soon as the checks pass. Review the plan with `--dry-run` first |

Exit codes: `0` pre-check passed or ready, `3` configuration pending, `1` blocked or error, `2` invalid input.

## Choose a deployment mode

`--mode` defaults to `auto`, and the interactive wizard asks you to choose. If you are unsure, use `caddy` on a new server. If you already run a reverse proxy, find it in this table.

| Mode | Use when | The installer | You |
| :--- | :--- | :--- | :--- |
| `caddy` (recommended) | New server, ports 80/443 free | Starts the Hub and a standalone Caddy; issues and renews certificates | Open ports 80/443 to the public |
| `nginx` | Nginx already runs on the host | Binds the Hub to `127.0.0.1:8780`; generates a site snippet | Copy the snippet, prepare a certificate, test and reload Nginx |
| `host-caddy` | Caddy already runs on the host | Binds the Hub to `127.0.0.1:8780`; generates a Caddy snippet | Copy and `import` the snippet, validate and reload Caddy |
| `npm-same` | NPM runs in Docker on the same host | Attaches the Hub to NPM's Docker network | Create a Proxy Host in NPM |
| `npm-remote` | NPM runs on another host | Binds the Hub to the server's private IPv4 | Create a Proxy Host in NPM and restrict who can reach port 8780 |
| `manual` | Any other reverse proxy | Generates settings, config snippets and check steps | Configure the reverse proxy yourself |

Except for `caddy`, which includes its own Caddy, no mode takes over, modifies or reloads your existing proxy. They only generate the material you need to connect it.

### caddy · Standalone Caddy on a new server

For a new server with ports 80/443 free and no Nginx or Caddy running on the host.

<details>
<summary><strong>Command and options</strong></summary>

```bash
./install-hub --lang en --domain sec.example.com --mode caddy --yes
```

</details>

- The installer creates a separate Compose project that publishes only ports 80/443 on the Hub service. Caddy shares the Hub's network namespace and reaches it over loopback. Port 8780 is not published and does not need to be opened.
- `.env` sets `SECWATCH_HOST=127.0.0.1`, and the trusted source is fixed to `127.0.0.1/32`. Certificates are stored in the named volume `caddy_data`.
- To receive certificate notices, add `--email` with your address. This is optional.

### nginx · Existing Nginx on the host

<details>
<summary><strong>Command and options</strong></summary>

```bash
./install-hub --lang en --domain sec.example.com --mode nginx --yes
```

</details>

- Your existing Nginx is never taken over, modified or reloaded. The Hub binds only to `127.0.0.1:8780`.
- To limit trusted sources, the installer creates a separate Docker bridge network named `secwatch-<project>-ingress` and refuses to reuse an existing one. It writes the network's gateway `/32` to `SECWATCH_TRUSTED_PROXIES` and has Compose use this external network.
- It generates `proxy/secwatch-hub.nginx.conf`, a separate site snippet with the buffering and cache settings that SSE needs turned off, and `proxy/README.txt`, with connection and check steps.

**To connect it:** Copy the snippet into your Nginx include directory. Do not loosen the `0700` permission on the install directory to make it readable. Prepare a certificate, run `nginx -t`, reload Nginx yourself, then run `--check`.

### host-caddy · Existing Caddy on the host

<details>
<summary><strong>Command and options</strong></summary>

```bash
./install-hub --lang en --domain sec.example.com --mode host-caddy --yes
```

</details>

- Works like `nginx` mode: the Hub binds only to `127.0.0.1:8780`, a separate ingress bridge is created, and the trusted source is the gateway `/32`.
- **To connect it:** Copy `proxy/secwatch-hub.caddy` to a location the Caddy process can read, such as `/etc/caddy/secwatch-hub.caddy`, with `root:caddy 0640` if needed. Then `import` that copy in your Caddyfile. Do not `import` the original from the install directory, and never loosen the `0700` permissions on the install directory or `proxy/`. Run `caddy validate` first, then reload Caddy yourself.

### npm-same · Nginx Proxy Manager on the same host

The Hub publishes no ports on the host. Instead, it joins a Docker network that NPM is already attached to. The default is `secwatch-proxy`; use `--npm-network` to choose another.

<details>
<summary><strong>Command and options</strong></summary>

Replace `npm-app` with the name of your NPM container:

```bash
./install-hub --lang en --domain sec.example.com --mode npm-same \
  --npm-network secwatch-proxy --npm-container npm-app --yes
```

</details>

- **The installer will not create an empty network and then trust its whole subnet.** The network must already exist with an NPM container attached. Only the **single IP `/32`** of that container on the network is trusted.
- If exactly one container is connected to the network, it is selected automatically. Make sure it really is NPM before you confirm. If the IP changes after the NPM container is recreated, check it again and update the Hub's trusted proxy address.
- If there are several containers or addresses, specify one with `--npm-container <container>` or `--npm-ip` (NPM's single private IPv4 on that network).
- Before installing, and again before creating the project, the installer checks that the network exists, its driver, its private IPv4 subnet, the container connection and that the sources match. It rejects `0.0.0.0/0` and public addresses or ranges.

**To connect it:** Create a Proxy Host in NPM that forwards your domain to host `secwatch-hub`, port `8780`. Enable Websockets Support and Force SSL with a certificate. Paste the contents of `proxy/secwatch-hub.npm-advanced.conf` into the Advanced tab. It turns off buffering and caching so that the `/api/stream` SSE feed works.

### npm-remote · Nginx Proxy Manager on another host

The Hub binds to port 8780 on the server's private IPv4, and NPM on another host reaches it over the private network. The domain's A record points to the NPM host.

<details>
<summary><strong>Command and options</strong></summary>

Replace both values with your actual private addresses:

| Option | Example | Replace with |
| :--- | :--- | :--- |
| `--hub-bind-ip` | `10.0.0.10` | The Hub server's own private IPv4 |
| `--trusted-proxies` | `10.0.0.20/32` | The private source IP or CIDR that NPM uses to reach the Hub server |

```bash
./install-hub --lang en --domain sec.example.com --mode npm-remote \
  --hub-bind-ip 10.0.0.10 --trusted-proxies 10.0.0.20/32 --yes
```

</details>

- `--trusted-proxies` accepts only private IPs or CIDRs. `0.0.0.0/0` and public ranges are rejected.
- In your cloud security group or firewall, allow only the trusted NPM source to reach port 8780 on the Hub server.
- **To connect it:** On the other host, configure a Proxy Host in NPM that points to port `8780` on the Hub server's private address, and paste in the contents of `proxy/secwatch-hub.npm-advanced.conf`.

### manual · Any other reverse proxy

The installer generates `proxy/README.txt`, `proxy/secwatch-hub.nginx.conf` and `proxy/secwatch-hub.caddy`, which cover the upstream address, trusted sources, certificates, forwarded headers and check steps. It does not modify or reload your proxy. Choose according to where the proxy runs:

**Proxy on the same host (default, bound to `127.0.0.1`):** As with `nginx` and `host-caddy`, a separate ingress bridge is created and its gateway `/32` becomes the trusted source. In this case **you cannot also pass `--trusted-proxies`**.

**Proxy on another host in the private network:** Set `--hub-bind-ip` to the Hub server's non-loopback private IPv4. You must also set `--trusted-proxies` to the proxy's actual private source.

<details>
<summary><strong>Command and options</strong></summary>

Proxy on the same host:

```bash
./install-hub --lang en --domain sec.example.com --mode manual --yes
```

Proxy on another host in the private network. Replace `10.0.0.10` with the Hub server's private IPv4, and `10.0.0.20/32` with the proxy's private source IP or CIDR:

```bash
./install-hub --lang en --domain sec.example.com --mode manual \
  --hub-bind-ip 10.0.0.10 --trusted-proxies 10.0.0.20/32 --yes
```

</details>

### Advanced: strict DNS validation

You do not need this for a normal installation. With `--expected-ip`, the installer strictly compares the domain's A record with the public IPv4 you provide, and **a mismatch blocks the installation**.

<details>
<summary><strong>Command and options</strong></summary>

```bash
./install-hub --lang en --dry-run --domain sec.example.com --mode caddy --expected-ip 203.0.113.10
```

Replace the example address with the public IPv4 your domain should point to.

</details>

In `npm-remote` mode the domain points to the other NPM host, so by default the installer does not compare it with the Hub server's IP. For strict validation, enter the public IPv4 of the **NPM host** here. This option works with pre-checks and installations in any mode.

## Docker and Compose

If Docker is not installed, the installer adds the missing components from Docker's official apt repository. If the Docker engine is present but Compose v2 is not, it stops and asks you to install the plugin manually, so that your existing engine is left alone. It does not change firewalls or cloud security groups.

<details>
<summary><strong>Packages, conflict checks and network access</strong></summary>

- Both `apt-get install` runs use `--no-remove`. The installer never runs `remove`, `purge`, `autoremove` or `dist-upgrade`.
- It detects enabled official Docker sources from the contents of `.list` / `.sources` files, ignoring blank lines, comments and disabled deb822 sections, and does not add a duplicate. If `docker.list` exists without a valid official source, it stops early and does not overwrite the file.
- Once Docker is ready, and before the project is created, it strictly checks again for the target directory and for containers or Compose projects with the same name. If any query fails or a conflict is found, it stops without overwriting or cleaning up anything.
- The pre-check resolves your domain. Installation may contact your configured apt sources, Docker's official repository, the image registries and the Hub's HTTPS address. Standalone Caddy also needs network access to issue and renew certificates.

</details>

## Post-installation check

`--check` (same as `--recheck`) only reads the installation metadata, the Docker container status and the HTTPS `/healthz` endpoint. It does not change files or services. Without `--dir`, it checks the default directory:

```bash
./install-hub --lang en --check
```

It verifies that:

- The container belongs to the Compose project recorded in the metadata, and its working directory matches the install directory, so that another instance is not mistaken for this one.
- The container status is `healthy`.
- `https://<domain>/healthz` returns HTTP 200 with the JSON `{"status":"ok"}`. The certificate is verified by default.

| Exit code | Meaning |
| :--- | :--- |
| `0` | Ready |
| `3` | Configuration pending: installation finished but still needs setup, the container is starting or not yet healthy, or HTTPS, the certificate or the proxy is not configured yet |
| `1` | Error: the container is missing or unhealthy, the project or directory does not match, no installation metadata was found, and so on |

`--check` and `--dry-run` cannot be used together.

## GeoIP privacy and how to turn it off

By default, the Hub queries [ipwho.is](https://ipwhois.io/privacy) for the location and network operator of public IPs. Client IPs from successful or failed logins, visitor IPs reported by nodes and source IPs of security events can all trigger a query. Private and reserved addresses are handled locally.

Each query puts the target IP in the HTTPS request path, and the provider can also see the IP the request comes from. No administrator password, node token or full event log is sent. The Hub stores the results, including the IP, country, city, autonomous system number (ASN) and organization, in its local SQLite database and caches them for 30 days. This period applies only to the local cache.

- **New one-line installation:** Run `./install-hub --lang en --no-geoip`. You can combine it with `--dry-run` to preview. If the plan shows that GeoIP is on, cancel before confirming and run again with this option.
- **New manual installation:** Before the first start, set `SECWATCH_GEOIP_ENABLED` to `false` in `.env` in the install directory.
- **Existing installation:** Edit the same setting in the original install directory, then run `docker compose up -d` with the original Compose project name to apply it. If you use a custom project name, add `-p` as described in [Updates and Operations](../README.md#updates-and-operations). Running `--check` alone does not change the configuration.

After you turn it off, no new external GeoIP queries are made, but cached results may still be shown. Event collection and alerts keep working. Other features that use the network, such as Telegram and webhooks, have their own settings. If you use `SECWATCH_GEOIP_ENDPOINT` to choose another compatible service, check its data policy first.

## Initial administrator password and security

- `SECWATCH_ADMIN_PASS=` is left empty in `.env`. The installer neither generates nor prints the initial password. The Hub creates the initial password file (mode `0600`) when it first creates the database, at `data/secwatch.db.initial-password` in the install directory.
- After signing in, change the `admin` password and delete the file right away. We recommend enabling two-factor authentication and storing the recovery codes offline.
- Permissions: the install directory, `proxy/` and `data/` are `0700`; `.env` and the installation metadata are `0600`; `data/` is owned by `10001:10001`. Do not loosen directory permissions to suit an existing proxy. For `host-caddy`, copy the snippet to a readable location.
- The Hub container keeps `read_only`, `cap_drop: ALL`, `no-new-privileges`, a restricted tmpfs and the `./data:/data` mount. Authentication cookies use secure settings.

## Failure recovery and retry

If any stage fails, existing project files and the data directory are kept. The installer does not delete data or user files, and does not overwrite existing paths. It stops if the directory, a container with the same name or the Compose project already exists, or if a Docker query fails.

| Stage of failure | What to do |
| :--- | :--- |
| apt / Docker setup | The project has not been created or started, so do not run any Compose stop or cleanup commands. Fix the system or package conflict, then safely run the same install command again |
| Project directory missing or incomplete | The installer prints no `--check` or Compose commands. An incomplete directory is kept for you to inspect and is never cleaned up or overwritten automatically |
| Project created, container not started | There is no need for `docker compose down`. After fixing the problem, retry `up -d` with the explicit `-f` / `-p` / `--env-file` / `--project-directory` command shown in the error message |
| Container has been started | The error message gives explicit `--check`, `logs --tail=100`, `up -d` and `down` commands for this project only. By default, `down` keeps `data/` and the certificate volumes |

To run the installer again from scratch, deal with this project manually first, or use a new `--dir` and `--project-name`.

## Option reference

| Option | Description |
| :--- | :--- |
| `--lang` | Interface language: `zh` (default) or `en`. Also sets the default time zone, as described in [Defaults](#defaults-and-runtime-environment) |
| `--domain` | Hub domain (IPv4 A record only) |
| `--mode` | `auto` (default), or `caddy`, `nginx`, `host-caddy`, `npm-same`, `npm-remote`, `manual` |
| `--dir` | Separate install directory, `/opt/secwatch-hub` by default |
| `--project-name` | Separate Compose project name, `secwatch-hub` by default |
| `--email` | ACME notification email for standalone Caddy; optional |
| `--expected-ip` | Expected public IPv4, strictly compared with the domain's A record. A mismatch blocks installation (optional) |
| `--hub-bind-ip` | Required for `npm-remote` (the Hub server's private IPv4); `manual` accepts a private IPv4 or `127.0.0.1` |
| `--trusted-proxies` | Required for `npm-remote`, and for `manual` when not bound to loopback; private IPs / CIDRs only |
| `--npm-network` | Existing shared Docker network for `npm-same`, `secwatch-proxy` by default |
| `--npm-container` / `--npm-ip` | For `npm-same`: the NPM container, or its single private IP on the shared network |
| `--no-geoip` | Turns off external IP geolocation at first installation. Works with the pre-check, but not with the read-only check |
| `--dry-run` | Runs a read-only pre-check and shows the plan |
| `--check` / `--recheck` | Runs a read-only check; uses the default directory without `--dir` |
| `--yes` | Skips the final confirmation and installs, for non-interactive environments |

## Testing and verification scope

- **Verified on a real host:** `nginx` mode was installed on a temporary Ubuntu server with Docker preinstalled, and the container health check in `--check` passed. DNS and HTTPS were simulated.
- **Verified in disposable containers (arm64, systemd):** Starting without Docker on Debian 12, Ubuntu 24.04 and Ubuntu 20.04, the installer set up Docker and started the Hub. All six modes were installed. `caddy` and `nginx` modes reached `ready` with a simulated domain and a test certificate authority.
- **Not yet tested on a real host:** Installing Docker automatically on a clean Debian / Ubuntu server, and issuing real certificates with public DNS.

For this reason the one-line installer is still in beta. Before using it in production, we recommend one full run on a test server, covering installation, DNS / HTTPS, the initial password and `--check`.
