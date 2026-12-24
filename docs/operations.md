# Operations and Recovery

**English** | [简体中文](运维与救援.md)

For everyday commands to upgrade, back up, start, stop and view logs, see [README · Updates and Operations](../README.md#updates-and-operations). If you installed with `--project-name`, or the install directory name differs from the project name, add `-p <project>` to the `docker compose` commands on this page.

## Account recovery

| Situation | What to do |
| :--- | :--- |
| Authenticator lost, recovery codes available | On the sign-in page, choose 改用恢复码 (use a recovery code), enter your password and a one-time recovery code, then follow the prompts to set up the authenticator again and save the new recovery codes |
| Authenticator and recovery codes both lost | Issue an emergency recovery code on the Hub host (command below), then sign in with it as above |
| Too many failed sign-ins | First find out which limit applies. The username, global and per-IP limits are independent, and a per-IP lock can only expire on its own |

### Host recovery commands

For administrators of the Hub host only.

Run the command you need in the Hub's Compose directory, replacing `admin` with the actual account. The commands run as container user `10001` so that SQLite helper files are not created with root ownership.

**Issue a one-time emergency recovery code** (immediately revokes the account's current sessions; two-factor authentication stays on)

```bash
docker compose exec -u 10001 secwatch-hub python3 -m hub.cli issue-recovery-code --username admin
```

**Reset the failure count for one user**

```bash
docker compose exec -u 10001 secwatch-hub python3 -m hub.cli unlock --username admin
```

**Reset the global failure count**

```bash
docker compose exec -u 10001 secwatch-hub python3 -m hub.cli unlock --global
```

Both unlock commands keep the existing audit records and add a `HUB-900` event. They do not affect the per-IP limit.

## Version rollback

Run the Agent commands below in a root session.

- **Hub rollback**: In the Compose directory, change the Hub image in `docker-compose.yml` to the exact version tag you used before the upgrade. If the old version is compatible with the current database, run `docker compose up -d`. If you need to restore the database, first run `docker compose down` and save a separate copy of the current data. Then restore the complete `./data/` from the backup made before the upgrade, check `.env` and the directory permissions, and run `docker compose up -d`. Restoring a backup returns the data to the time it was made.
- **Agent rollback**: If the first readiness check after an update fails, the updater tries to roll back automatically. Before rolling back manually, confirm that the backup is the version you want. With the default state directory, run `install -m 0755 /var/lib/secwatch-agent/secwatch_agent.py.bak /opt/secwatch-agent/secwatch_agent.py && systemctl restart secwatch-agent`. If you set a custom `SECWATCH_STATE_DIR`, take the backup from that directory.

After a rollback, check the service status and logs with the [commands in the README](../README.md#updates-and-operations), and confirm the version and node reports in the dashboard.

### Update signatures

`secwatch-update` checks the offline signature of the Agent and the updater against built-in public keys. It refuses to install when the signature is missing, a file does not match, or the version goes backwards. The running Agent is not affected.

- **Requirement**: The node needs `ssh-keygen` from OpenSSH 8.1 or later. If it is missing, run `sudo apt-get install -y openssh-client`, or `sudo dnf install -y openssh-clients` on the RHEL family.
- **First update**: When upgrading from an Agent older than v4.3.0, the old updater cannot check signatures yet, so this one update still relies on trusting the Hub. Make sure the Hub is healthy first.
- **Scope**: A first installation, or running the install command again, takes files directly from the Hub without checking a signature. Do not add or reinstall nodes if you suspect the Hub is compromised.
- **"签名验证失败" (signature check failed) or "文件与签名清单不一致" (file does not match the signed list)**: Do not update. If the Hub was being upgraded, try once more when it is done. If the message remains, treat the Hub as possibly compromised.
- **Downgrade**: To install an older signed version on purpose, run `sudo secwatch-update --allow-downgrade`. The updater cannot downgrade to a Hub version that ships no signature.

## Temporary read-only access

Administrators can open 节点与系统设置 → 账号安全 → 体验账号管理 (Nodes & System Settings → Account Security → Guest Accounts) and create a guest account with an expiry date. Set a password yourself, or leave it empty to generate one. A generated password is shown only once. Guests sign in at the same dashboard address, with no environment changes or restarts needed.

Guest accounts see the full dashboard in read-only mode, including node names, event details, today's traffic, system diagnostics and the rule library. They can also analyze and export suspicious IPs seen across nodes. Alert events for successful and failed dashboard sign-ins are not shown to them. Node IPs are hidden and the IPs of active service visitors are partly masked. Attack source IPs, logs and host information in events may still be sensitive, so give access only to people you trust. Administrators can extend, disable, enable or delete an account at any time, and view its sign-in sources and management records. When an account expires or is disabled, its existing sessions end, and extending it does not restore them.

## Resource, container and collection alerts

These conditions send a notification. Each incident is sent once.

| Alert | Trigger | Recovery notice |
| :--- | :--- | :--- |
| Low disk space | Root partition at 90% for 5 minutes; raised to critical at 97% | Yes |
| Low memory | 95% for 10 minutes | Yes |
| High load | 1-minute load average at or above the number of CPU cores for 15 minutes | Yes |
| Storage array fault | Software RAID, ZFS or Btrfs degraded or failed (critical), or rebuilding or reporting I/O errors (high), for 1 minute | After 5 healthy minutes |
| Disk health fault | Failed self-check (critical); bad sectors, 90% of SSD life used, or an attribute below the vendor threshold (high). Alerts again when bad sectors grow markedly | After 5 healthy minutes |
| Disk overheating | Hard disk 60°C, SATA SSD 70°C, NVMe 80°C, or heat reported by the disk itself, for 65 minutes | After 65 minutes at 5°C below the limit |
| Collection failure | Any collector failing for 10 minutes, except optional ones that are not configured or installed | Yes |
| Container exited abnormally | Non-zero exit code or killed for lack of memory; 130, 137 and 143, common after a manual stop, are only recorded | No |
| Container restart loop | At least 3 automatic restarts in 10 minutes; at most one notification per container every 6 hours | No |

The Agent detects arrays automatically, with nothing to configure. Hardware RAID cards and LVM RAID need dedicated tools, so the dashboard marks them as unreadable, never as healthy. Virtual machines and containers cannot see physical disks; install the Agent on the host. Btrfs keeps its error counters, so the alert only recovers after you clear them with `btrfs device stats -z <mount point>`.

### Enable disk health checks

For physical machines, and virtual machines with real disks passed through. An ordinary VPS uses virtual disks and does not need this. On each server to be checked, run the following (on the RHEL family, use `dnf` instead of `apt-get`):

```bash
sudo apt-get install -y smartmontools
```

```bash
sudo secwatch-update
```

Once the updater finds `smartctl`, it enables `secwatch-smart.timer`, a read-only check every hour. It starts no self-tests and does not wake sleeping disks. The task runs as root but has no network access and does not read the node key; the Agent itself still has no access to disk devices. Only the last four characters of a serial number are reported. See the results under Settings → System Diagnostics, or check at once with `sudo systemctl start secwatch-smart.service`.

To disable it, uninstall `smartmontools` and run `sudo secwatch-update` again. smartctl 7.0 or later is required. Some disks fail without any warning, so always keep backups.

### Adjust resource thresholds

Adjust the resource thresholds in the Hub's `.env`. They apply to all nodes:

| Variable | Default | Recovery at the default threshold |
| :--- | :--- | :--- |
| `SECWATCH_DISK_ALERT_PCT` | `90` | Below 87% for 5 minutes |
| `SECWATCH_MEMORY_ALERT_PCT` | `95` | Below 90% for 5 minutes |
| `SECWATCH_LOAD_ALERT_PCT` | `100` | Below 80% for 5 minutes |

- Values range from 0 to 100; `0` turns the alert off. Variables missing from `.env` use the default, so add a line only to change one.
- Run `docker compose up -d` in the Compose directory to apply changes.
- The recovery level follows the threshold: 3 points below it for disk, 5 for memory and 20 for load.
- A load of 100% means the 1-minute load average equals the number of CPU cores, for example 2 on a 2-core server.
- Only the root partition is checked for disk space. The durations and the 97% critical level for disk are fixed.

## Notifications and data retention

- **Telegram**: Uses outbound long polling and supports `/status` and `/pending` to check the running status and open events. In group chats only queries are allowed by default. Before allowing actions there, you must configure the permitted user IDs.
- **Review status sync**: When you handle an alert in the dashboard or in Telegram, the other side updates automatically. Similar alerts within the cooldown are pushed only once, so after handling one in Telegram you can choose to handle the rest together. Messages sent before upgrading to a version with this feature are not updated automatically.
- **Webhook**: Retries independently of Telegram. Private addresses are blocked by default and can be allowed with `SECWATCH_ALLOW_PRIVATE_WEBHOOK=1`. Loopback, link-local, cloud metadata and other restricted addresses are always rejected.
- **Data retention**: By default, high and critical events are kept for 30 days, and those that are unreviewed or still ongoing are never deleted automatically. Medium events are kept for 14 days and informational for 7 days. Login history is kept for 7 days, and the records used to recognize logins from new IPs for 90 days.
- **Backlog reminder**: When 100 high or critical alerts are still unreviewed past the retention period, or the database reaches 500 MB, the dashboard shows a reminder at the top and Telegram sends one at most once a week. After you mark these alerts as handled in bulk from the dashboard, the next cleanup deletes them permanently.
- **IP geolocation**: Public IPs are looked up through `ipwho.is` by default and results are cached locally for 30 days. To change this on an existing instance, see [GeoIP privacy and how to turn it off](install-hub.md#geoip-privacy-and-how-to-turn-it-off).
