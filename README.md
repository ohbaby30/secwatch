<p align="center">
  <img src="docs/cover.svg" width="100%" alt="SecWatch · Security dashboard for multiple Linux servers">
</p>

<p align="center">
  <a href="https://github.com/ohbaby30/secwatch/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/ohbaby30/secwatch?label=Release&amp;color=087f8c&amp;style=flat-square"></a>
  <a href="https://github.com/ohbaby30/secwatch/actions/workflows/docker-publish.yml"><img alt="Image build status" src="https://img.shields.io/github/actions/workflow/status/ohbaby30/secwatch/docker-publish.yml?branch=main&amp;label=Build&amp;style=flat-square"></a>
  <a href="https://github.com/ohbaby30/secwatch/pkgs/container/secwatch-hub"><img alt="Linux AMD64 and ARM64" src="https://img.shields.io/badge/Linux-AMD64%20%2F%20ARM64-2563eb?style=flat-square"></a>
  <a href="LICENSE"><img alt="AGPL-3.0-only license" src="https://img.shields.io/badge/License-AGPL--3.0--only-475569?style=flat-square"></a>
</p>

<p align="center">
  <strong>English</strong>　|　<a href="README.zh-CN.md">简体中文</a>
</p>

<h1 align="center">SecWatch · Multi-Server Security Dashboard</h1>

<p align="center">
  <strong>Self-hosted security event monitoring and correlation for Linux servers</strong><br>
  Collect, correlate and alert on logins, privilege escalation, ports and container events across your servers.
</p>

<p align="center">
  <a href="#features">Features</a>　·　
  <a href="#security-by-design">Security</a>　·　
  <a href="#quick-start">Quick Start</a>　·　
  <a href="#updates-and-operations">Updates &amp; Operations</a>　·　
  <a href="docs/manual-deployment.md">Manual Deployment</a>　·　
  <a href="docs/operations.md">Account Recovery</a>　·　
  <a href="#how-it-works">How It Works</a>
</p>

SecWatch is a self-hosted security dashboard for Debian / Ubuntu servers. Each monitored server runs a lightweight Agent that reports security events. The Hub runs as a single container and handles storage, correlation and alerting. You can review and act on alerts in the browser or in Telegram. **The dashboard never needs SSH keys to your servers.**

| Component | Runs on | Role |
| :--- | :--- | :--- |
| **Hub** | One Linux server with Docker | Serves the dashboard, stores and analyzes events, sends alerts |
| **Agent** | Every monitored Debian / Ubuntu server | Collects security events and reports them to the Hub over HTTPS |

> [!NOTE]
> The dashboard and notifications are currently in Chinese only. The installer and the documentation are available in both English and Chinese.

## Features

| Capability | Coverage |
| :--- | :--- |
| **System change auditing** | SSH authentication, `sudo` / `su` escalation, account changes, changes to critical files and systemd timers, suspicious processes |
| **Port monitoring** | New listening ports; critical ports missing for two consecutive checks, and their recovery |
| **Container diagnostics** | Abnormal exits, `OOMKilled`, restart count changes; privileged containers and host root mounts |
| **Proxy service visitors** | Active connection sources for Xray, sing-box, v2ray, frps and similar services; FRP log anomalies; monthly traffic quota warnings |
| **Resource usage** | Alerts for a nearly full root partition, or sustained high memory or load, and their recovery |
| **Storage arrays** | Detects software RAID, ZFS and Btrfs automatically; alerts on degraded or failed arrays and I/O errors, and on recovery; hardware RAID cards are listed as unreadable |
| **Disk health** | Optional, for machines with direct access to their disks: reads SMART data and alerts on failed self-checks, bad sectors, worn-out SSDs and overheating |
| **Collection health** | Node heartbeats, collector status, missing permissions or logs, so that "no alerts" is never confused with "not collecting" |

When a login looks suspicious, open the event to trace earlier failed attempts, use the cross-node IP view to see what the same address did on other servers, then copy the suggested commands and verify on the host. SecWatch only records your review. It never blocks IPs automatically or runs dashboard commands on your nodes.

## Security by Design

A monitoring tool should not become a new way in. SecWatch limits its own risk in these ways:

- **Report-only Agents**: Agents connect out to the Hub. They listen on no ports, and never receive or run commands from the dashboard.
- **No central store of server credentials**: The dashboard needs no SSH keys. Each node has its own token, and the Hub stores only its hash.
- **Sign-in protection**: Administrator passwords are stored as salted hashes. Two-factor authentication is supported, and repeated failed sign-ins are limited.
- **Hardened Hub container**: Runs as a non-root user with a read-only root file system, all Linux capabilities dropped and privilege escalation disabled.
- **Open to review**: The Hub and Agent are fully open source, and the Agent uses only the Python standard library.

> [!IMPORTANT]
> The Agent runs as root so that it can read system logs. On standard systems, systemd limits it to writing only to its own state directory. You run updates manually on each node, and the updater checks an offline signature. The Hub does not hold the private key, so even a compromised Hub cannot forge an update. Installing the Agent for the first time still relies on trusting the Hub. Protect the Hub carefully: use HTTPS and two-factor authentication, and restrict access to its host.

## Quick Start

Already running SecWatch? There is no need to reinstall. See [Updates and Operations](#updates-and-operations).

### Install the Hub

You need a Debian / Ubuntu server (AMD64 / ARM64) with:

- Root access, `curl` and Python 3.8+.
- A domain whose A record points to the server's public IP. On Cloudflare, set it to "DNS only".
- TCP ports 80 and 443 free, and allowed through your cloud security group or firewall.

As root, enter an empty directory and run:

```bash
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/install-hub -o install-hub && chmod +x ./install-hub && ./install-hub --lang en
```

Enter your domain, choose the **standalone Caddy** mode, review the plan and type `yes`. The wizard installs Docker if needed, starts the Hub and requests an HTTPS certificate automatically. If it reports `configuration pending`, check your domain and certificate, then run `./install-hub --lang en --check`.

> [!NOTE]
> - By default, the Hub sends the public IPs of logins, visitors and event sources to `ipwho.is` for geolocation. To turn this off, add `--no-geoip` to the end of the command.
> - The one-line installer is in beta. It has been tested on clean systems in disposable containers, but issuing public certificates has not been tested on a real host yet. See [what has been verified](docs/install-hub.md#testing-and-verification-scope).

If you already run Nginx, Caddy or Nginx Proxy Manager, or if the installation fails, see the [Hub installation guide](docs/install-hub.md). To manage Compose and the reverse proxy yourself, see [Manual Deployment](docs/manual-deployment.md).

### Sign in

1. In a private terminal on the Hub server, read the initial password. Adjust the path if you chose a custom install directory.

   ```bash
   cat /opt/secwatch-hub/data/secwatch.db.initial-password
   ```

2. Open your HTTPS domain in a browser and sign in as `admin`.
3. Change the password and delete the initial password file right away. We recommend enabling two-factor authentication and storing the recovery codes offline, as they are shown only once.

### Add your first server

Monitored servers need Python 3.8+ and systemd.

1. In the dashboard, open **节点与系统设置 → 服务器节点** (Nodes & System Settings → Server Nodes) and create a node.
2. Run the generated install command on the server you want to monitor.
3. Back in the dashboard, confirm that the node is online and its collectors are healthy.

> [!IMPORTANT]
> The node token is shown only once. Never paste the install command into public issues or chats.

To install the Agent manually, monitor critical ports or customize visitor detection, see [Manual Agent setup and options](docs/agent-setup.md).

## Updates and Operations

**Upgrade the Hub first. Once the dashboard looks healthy, upgrade the Agents one by one.** Before upgrading, stop the Hub and back up `.env`, `docker-compose.yml` and the entire `./data/` directory.

Run Hub commands in the Compose directory, which is `/opt/secwatch-hub` by default for the one-line installer.

| Action | Hub | Agent |
| :--- | :--- | :--- |
| Status | `docker compose ps` | `sudo systemctl status secwatch-agent` |
| Logs | `docker compose logs --tail=100 secwatch-hub` | `sudo journalctl -u secwatch-agent -n 100 --no-pager` |
| Update | `docker compose pull && docker compose up -d` | `sudo secwatch-update` |
| Stop | `docker compose stop` | `sudo systemctl stop secwatch-agent` |
| Start | `docker compose start` | `sudo systemctl start secwatch-agent` |

- **Image version**: The one-line installer pins a version tag. Before updating, change the image tag in `docker-compose.yml` to the target version from the [releases page](https://github.com/ohbaby30/secwatch/releases). Manual deployments use `latest` by default.
- **Project name**: If you installed with `--project-name`, or the directory name differs from the project name, add `-p <project>` to `docker compose` commands.
- **Uninstall an Agent**: Run `sudo bash ./install-agent.sh --uninstall` in the installer directory. This also deletes its local configuration, offline queue and backups.

For sign-in problems, version rollback, guest accounts and data retention, see [Operations and Recovery](docs/operations.md).

## How It Works

```text
Debian / Ubuntu                         Docker Compose
┌──────────────────┐                    ┌──────────────────┐
│  Agent · edge-01 │──┐                 │                  │── SSE ──▶ Web
└──────────────────┘  ├── HTTPS ──────▶ │  Hub + SQLite    │
┌──────────────────┐  │   Bearer Token  │                  │── HTTPS ▶ Telegram
│  Agent · edge-02 │──┘                 │  WAL + Outbox    │── HTTPS ▶ Webhook
└──────────────────┘                    └──────────────────┘
```

- **Collection**: The Agent is normally limited to `CPUQuota=10%` and `MemoryMax=80M`. While offline, it stores events in a 5 MiB local queue and sends them after reconnecting. The Hub removes duplicates.
- **Storage**: The Hub uses SQLite in WAL mode. The front end does not depend on any external CDN.
- **Updates**: The updater downloads files from an authenticated Hub endpoint, verifies the SHA-256 checksum and syntax before replacing them, and attempts to roll back if startup fails.

## Security and Contributing

Please report suspected vulnerabilities [privately](https://github.com/ohbaby30/secwatch/security/advisories/new) and never disclose details in public. See the [security policy](SECURITY.md).

Issues and suggestions are welcome. Before submitting code or documentation, external contributors should read the [contributing guide](CONTRIBUTING.md) and the [Contributor License Agreement (CLA 1.1)](CLA.en.md).

## License

Copyright (c) 2026 ohbaby30

SecWatch is licensed under the **GNU Affero General Public License v3.0 only** (SPDX: `AGPL-3.0-only`). See [LICENSE](LICENSE) for the full text. Individuals and companies may use it free of charge under the terms of that license.

[Hub source](secwatch-hub/) · [Agent source](secwatch-agent/) · [Tests](tests/) · [Build workflow](.github/workflows/docker-publish.yml) · [AGPL-3.0-only license](LICENSE)
