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
  Watch security events, system load and disk status across your servers, and get alerted when something goes wrong.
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

SecWatch is a self-hosted security dashboard for Linux servers, focused on spotting signs of intrusion and system faults. It currently supports Debian / Ubuntu, with [beta support](docs/agent-setup.md#supported-systems) for the RHEL 9 / 10 family. Each monitored server runs a lightweight Agent that reports security events and system status. The Hub runs as a single container and handles storage, correlation and alerting. You can review and act on alerts in the browser or in Telegram. **The dashboard never needs SSH keys to your servers.**

| Component | Runs on | Role |
| :--- | :--- | :--- |
| **Hub** | One Linux server with Docker | Serves the dashboard, stores and analyzes events, sends alerts |
| **Agent** | Every monitored Linux server ([supported systems](docs/agent-setup.md#supported-systems)) | Collects security events and system status and reports them to the Hub over HTTPS |

> [!NOTE]
> The dashboard and notifications are currently in Chinese only. The installer and the documentation are available in both English and Chinese.

## Features

### Security events

| Capability | Coverage |
| :--- | :--- |
| **Logins and privilege escalation** | Successful and failed SSH logins, `sudo` / `su` escalation, account and password changes; a login that follows repeated failures from the same IP is raised to critical |
| **Critical files** | Additions, changes and deletions in account and `sudoers` files, SSH configuration and `authorized_keys`, cron jobs, systemd services and timers |
| **Suspicious processes** | Programs running from temporary directories or after their file was deleted, and commands that look like reverse shells, miners or download-and-run |
| **Listening ports** | New listening ports; critical ports you specify that stop listening, and their recovery |
| **Web and firewall** | Sensitive path probes, injection and path traversal in Caddy / Nginx logs; Fail2ban bans and frequent firewall blocks |
| **Containers** | Abnormal exits, out-of-memory kills and restart loops; privileged containers and host root mounts |

### System status

| Capability | Coverage |
| :--- | :--- |
| **System load** | Root partition space, memory and load average, with alerts when a threshold is exceeded for a sustained period |
| **Storage arrays** | Detects software RAID, ZFS and Btrfs automatically; alerts on degraded, failed or rebuilding arrays and I/O errors; hardware RAID cards and LVM RAID are only listed as unreadable |
| **Disk health** | Optional, for machines with direct access to their disks: reads SMART data to find failed self-checks, bad sectors, worn-out SSDs and overheating. [How to enable](docs/operations.md#enable-disk-health-checks) |
| **Traffic** | Usage for today and the current billing cycle; alerts for monthly quotas and high daily traffic |
| **Nodes and collection** | Offline nodes, failing collectors, missing permissions or logs, so that "no alerts" is never confused with "not collecting" |

Additional monitoring: on servers running Xray, frps or similar services, you can also see their active connection sources, and FRP authentication failures and tunnel errors are recorded.

### Notifications

High and critical alerts can be sent to **Telegram** and a **webhook**. Other events are only recorded in the dashboard. Set this up under **节点与系统设置 → 告警推送** (Nodes & System Settings → Notifications), where you can also send a test message. System status alerts are triggered by default as follows:

| Alert | Default trigger | Recovery notice |
| :--- | :--- | :---: |
| Low disk space | Root partition at 90% for 5 minutes; raised to critical at 97% | Yes |
| Low memory | 95% for 10 minutes | Yes |
| High load | 1-minute load average at or above the number of CPU cores for 15 minutes | Yes |
| Storage array fault | Degraded, failed, rebuilding or reporting I/O errors for 1 minute | Yes |
| Disk health fault | Failed self-check, bad sectors, 90% of SSD life used, or sustained overheating | Yes |
| Node offline | No heartbeat for more than 90 seconds | Yes |
| Collection failure | A collector failing for 10 minutes | Yes |
| Traffic limit | 85%, 95% and 100% of the monthly quota, or more than 100 GB in both directions in one day | No |

- **Less noise**: Similar alerts within the cooldown are sent only once, and you can whitelist by node, rule or IP.
- **Handle alerts in Telegram**: Mark as handled, ignore, whitelist an IP or get investigation commands. The status syncs both ways with the dashboard. `/status` shows your nodes and `/pending` lists open alerts.
- **Adjust thresholds**: Change the disk, memory, load and daily traffic thresholds in the Hub's `.env`, or set them to `0` to turn them off. Monthly quotas are set per node in the dashboard. For the full trigger and recovery conditions, see [Operations and Recovery](docs/operations.md#resource-container-and-collection-alerts).

### Dashboard and investigation

When a login looks suspicious, open the event to trace earlier failed attempts, use the cross-node IP view to see what the same address did on other servers, then copy the suggested commands and verify on the host. To show the dashboard to someone else, create a [read-only guest account](docs/operations.md#temporary-read-only-access) with an expiry date.

SecWatch only records your review. It never blocks IPs automatically or runs dashboard commands on your nodes.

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

Monitored servers need Python 3.8+ and systemd; see [supported systems](docs/agent-setup.md#supported-systems). Later updates also need `ssh-keygen` from OpenSSH 8.1 or later to verify signatures.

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
- **Updates**: The updater downloads files from an authenticated Hub endpoint, checks the offline signature, version and syntax before replacing them, and attempts to roll back if startup fails.

## Security and Contributing

Please report suspected vulnerabilities [privately](https://github.com/ohbaby30/secwatch/security/advisories/new) and never disclose details in public. See the [security policy](SECURITY.md).

Issues and suggestions are welcome. Before submitting code or documentation, external contributors should read the [contributing guide](CONTRIBUTING.md) and the [Contributor License Agreement (CLA 1.1)](CLA.en.md).

## License

Copyright (c) 2026 ohbaby30

SecWatch is licensed under the **GNU Affero General Public License v3.0 only** (SPDX: `AGPL-3.0-only`). See [LICENSE](LICENSE) for the full text. Individuals and companies may use it free of charge under the terms of that license.

[Hub source](secwatch-hub/) · [Agent source](secwatch-agent/) · [Tests](tests/) · [Build workflow](.github/workflows/docker-publish.yml) · [AGPL-3.0-only license](LICENSE)
