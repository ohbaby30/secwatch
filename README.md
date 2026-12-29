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

<h1 align="center">SecWatch</h1>

<p align="center">
  <strong>Lightweight self-hosted security monitoring for Linux server fleets</strong><br>
  Report-only agents (zero open ports, no SSH keys) · Single SQLite container · Two-way Telegram alert triage
</p>

<p align="center">
  <a href="#why-secwatch">Why SecWatch</a>　·　
  <a href="#capabilities">Capabilities</a>　·　
  <a href="#quick-start">Quick Start</a>　·　
  <a href="#upgrade-and-uninstall">Upgrade &amp; Uninstall</a>　·　
  <a href="#security-design">Security Design</a>　·　
  <a href="#documentation">Documentation</a>
</p>

SecWatch consists of a central **Hub** and an **Agent** on each monitored server. Agents collect security events and system health metrics and report them over outbound HTTPS. The Hub runs as a single container backed by SQLite WAL, providing storage, cross-node correlation, alerting, and a zero-CDN web dashboard—without holding SSH credentials for any server.

<p align="center">
  <img src="docs/architecture.svg" width="100%" alt="SecWatch architecture diagram: outbound-only Agents reporting over HTTPS to a single-container SQLite Hub with web dashboard and two-way Telegram triage">
</p>

**Supported systems**: Debian / Ubuntu, with beta support for the RHEL 9 / 10 family. See [Supported systems](docs/agent-setup.md#supported-systems).

**Languages**: English and Simplified Chinese for the dashboard, notifications, installer, and documentation. See [Language](docs/operations.md#language).

## Why SecWatch

Operators managing multiple Linux VPS or homelab hosts often face a gap between enterprise SIEM platforms that require heavy memory and search clusters, and basic server monitors that report resource metrics without intrusion visibility. SecWatch is designed specifically for that middle ground:

| Dimension | SecWatch | Enterprise SIEM (e.g., Wazuh) | Local Ban Tools (e.g., Fail2ban / CrowdSec) | Resource Probes |
| :--- | :--- | :--- | :--- | :--- |
| **Deployment footprint** | Single container + SQLite | Multi-component cluster (high RAM) | Local daemon per host | Lightweight |
| **Node attack surface** | **Outbound HTTPS only; zero open ports, no remote execution** | Bidirectional agent protocol | Local daemon | Push / WebSocket |
| **Cross-node SSH correlation** | Built-in (escalates logins from fleet-wide attackers) | Supported | Shared blocklists | Not included |
| **Host & container security** | SSH, privilege escalation, critical files, processes, Docker privileges | Comprehensive | Focused on network / log bans | Resource metrics only |
| **Alert triage workflow** | **Two-way Telegram & dashboard sync** | Via external integrations | Alerting / auto-ban | Notification only |

SecWatch detects and alerts only. It does not block IP addresses or perform automated remediation on monitored nodes.

## Capabilities

| Category | Coverage | Alerts sent |
| :--- | :--- | :--- |
| **Identity and privilege** | SSH logins, `sudo` / `su`, account and password changes, dashboard sign-ins | Successful logins, successful privilege escalation, account changes, dashboard sign-ins from new IPs; a login from an attacking source is raised to critical |
| **Critical files** | Accounts and `sudoers`, SSH configuration and keys, scheduled jobs, systemd units | Additions, changes, and deletions |
| **Processes and ports** | Processes running from temporary directories or deleted files, reverse shell and mining patterns, listening ports | Suspicious processes; designated critical ports that stop listening |
| **Network attacks** | Caddy / Nginx logs, Fail2ban, firewall blocks | Injection and path traversal; other events are recorded only |
| **Containers** | Docker container state and privileges | Privileged containers, host root mounts, abnormal exits, restart loops |
| **Resources and hardware** | Disk, memory, load, traffic, software RAID / ZFS / Btrfs, SMART | Threshold breaches; array or disk faults |
| **Monitoring availability** | Node heartbeats and collector status | Offline nodes; persistent collection failures |

- **Correlation**: Checks the source IP of each successful SSH login against failed attempts on the same node and all other nodes, and raises matches to critical.
- **Alert triage**: Delivers alerts to Telegram and webhooks. Alerts can be handled directly in Telegram, with status synchronized with the dashboard in both directions.
- **Additional monitoring**: Optionally shows active connection sources for services such as Xray and frps.

For trigger conditions and thresholds, see the [alert reference](docs/operations.md#alert-reference).

## Quick Start

### 1. Deploy the Hub

**Option A: Guided production deployment (recommended)**

Requirements:

- Debian / Ubuntu (AMD64 / ARM64) with root access, `curl`, and Python 3.8+
- A domain with an A record pointing to the public IP of the entry server (the host running the reverse proxy, by default this server); on Cloudflare, use "DNS only"
- TCP ports 80 and 443 on the entry server open to the public; standalone Caddy mode also requires both ports to be unused. For an existing reverse proxy, see [Deployment modes](docs/install-hub.md#deployment-modes)

Run as root in an empty directory:

```bash
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/install-hub -o install-hub && chmod +x ./install-hub && ./install-hub --lang en
```

If ports 80 and 443 are unused, select the **standalone Caddy** mode. The wizard installs the required Docker components, starts the Hub, and obtains an HTTPS certificate.

> [!NOTE]
> - The installation wizard is in beta. See [Verification scope](docs/install-hub.md#verification-scope).
> - By default, the Hub sends public IPs to `ipwho.is` for geolocation. To disable this, append `--no-geoip` to the command.

**Option B: Manual Docker Compose or trusted private-network evaluation**

To manage Docker Compose directly or evaluate the Hub on a trusted private network without a public domain, follow [Manual deployment](docs/manual-deployment.md).

### 2. Sign in

Read the initial password and sign in as `admin`:

```bash
cat /opt/secwatch-hub/data/secwatch.db.initial-password
```

After signing in, immediately change the password, delete this file, and enable two-factor authentication. Temporary read-only guest accounts can also be created from the dashboard for sharing visibility without administrative access.

### 3. Add a server

Monitored servers require Python 3.8+, systemd, `curl`, and `ssh-keygen` from OpenSSH 8.1+ for update verification.

1. Create a node under **Settings → Nodes**.
2. Run the generated installation command on the target server.
3. Confirm that the node is online and its collectors are healthy.
4. Configure Telegram or a webhook under **Settings → Notifications** and send a test message.

> [!IMPORTANT]
> The installation command contains the node token and is shown only once. Do not disclose it.

<a name="updates-and-operations"></a>

## Upgrade and Uninstall

Upgrade the Hub first, confirm that it is healthy, then upgrade Agents one at a time. Review the [release notes](https://github.com/ohbaby30/secwatch/releases) before upgrading.

**Hub**: Stop the service and create a backup as root. The example uses the default installation directory.

```bash
cd /opt/secwatch-hub && docker compose stop && cp -a /opt/secwatch-hub "/opt/secwatch-hub.bak-$(date +%Y%m%d%H%M)"
```

Set the Hub image tag in `docker-compose.yml` to the target version (not required when using `latest`), then run:

```bash
docker compose pull && docker compose up -d
```

**Agent**:

```bash
sudo secwatch-update
```

**Uninstall the Agent**: This also deletes the local configuration, offline queue, and backups.

```bash
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/secwatch-agent/install-agent.sh | sudo bash -s -- --uninstall
```

For service control, logs, version rollback, and account recovery, see [Operations and recovery](docs/operations.md).

## Security Design

- **One-way communication**: Agents only initiate connections to the Hub. They listen on no ports and accept no remote commands.
- **Credential isolation**: Each node uses a separate token, and the Hub stores only its hash.
- **Update verification**: The updater verifies offline signatures against built-in public keys. The Hub does not hold the private key and cannot forge updates.
- **Least privilege**: The Hub runs as a non-root user with a read-only root file system and all Linux capabilities dropped.

> [!IMPORTANT]
> The Agent requires root privileges to read system logs. Initial installation files are provided by the Hub without signature verification, so their integrity depends on the Hub. Enable HTTPS and two-factor authentication for the Hub, and strictly limit access to its host.

## Documentation

| Document | Contents |
| :--- | :--- |
| [Hub installation](docs/install-hub.md) | Deployment modes, checks, failure recovery, options |
| [Manual deployment](docs/manual-deployment.md) | Docker Compose and reverse proxy configuration |
| [Agent setup](docs/agent-setup.md) | Supported systems, manual installation, collection options |
| [Operations and recovery](docs/operations.md) | Routine commands, alert reference, version rollback, account recovery |

## Contributing and License

Report vulnerabilities through a [private advisory](https://github.com/ohbaby30/secwatch/security/advisories/new); see the [security policy](SECURITY.md). Before submitting code or documentation, read the [contributing guide](CONTRIBUTING.md) and the [CLA](CLA.en.md).

Copyright (c) 2026 ohbaby30. Released under the [AGPL-3.0-only](LICENSE) license.
