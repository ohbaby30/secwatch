# Operations and Recovery

**English** | [简体中文](运维与救援.md)

Run Hub commands as root in the Compose directory, `/opt/secwatch-hub` by default. If a custom directory or project name was set when installing with `install-hub`, add `-p <project>` to every `docker compose` command; use `-p secwatch-hub` if the project name was not changed. For upgrades, see [Upgrade and Uninstall](../README.md#upgrade-and-uninstall).

## Routine commands

| Action | Hub | Agent |
| :--- | :--- | :--- |
| Status | `docker compose ps` | `sudo systemctl status secwatch-agent` |
| Logs | `docker compose logs --tail=100 secwatch-hub` | `sudo journalctl -u secwatch-agent -n 100 --no-pager` |
| Stop | `docker compose stop` | `sudo systemctl stop secwatch-agent` |
| Start | `docker compose start` | `sudo systemctl start secwatch-agent` |
| Apply `.env` changes | `docker compose up -d` | — |

## Dashboard connection recovery

If the session check is temporarily unavailable, the page retries automatically. You can also retry after connectivity returns. Sign in again if your session has expired.

Returning to the foreground resynchronizes the overview, events, and any open traffic view. Browsers with Web Locks allow the dashboard to keep up to three regular streams per origin, plus a spare for sound or desktop alerts. A window marked “Polling” refreshes about every 15 seconds and receives no live sound or desktop notifications during that time. Turning off the last alert option releases the spare stream. Only one hidden alert tab checks and reconnects its stream. Delivery can be delayed while the browser freezes a page. For alerts, check that the window with alerts enabled shows “Live”.

Wait for a batch operation to finish. If the response is lost, the dashboard checks the current status by event ID without resending the write. The result is a snapshot and may include changes by another administrator. If verification fails, select “Recheck previous batch” even if the selection is empty. This action only checks the previous result. Review the selection before submitting a new batch. An ignored event remains selected if the original operation allowed ignored events and it is still ignored.

## Account recovery

| Situation | Resolution |
| :--- | :--- |
| Authenticator lost, recovery codes available | Select **Use recovery code** on the sign-in page and follow the prompts to set up the authenticator again |
| Authenticator and recovery codes both lost | Issue an emergency recovery code on the Hub host |
| Too many failed sign-ins | Reset the account or global failure count; per-IP limits must expire |

Replace `admin` in the following commands with the actual account.

Issue a one-time recovery code. Existing sessions for the account are revoked immediately, and two-factor authentication remains enabled:

```bash
docker compose exec -u 10001 secwatch-hub python3 -m hub.cli issue-recovery-code --username admin
```

Reset the failure count for an account:

```bash
docker compose exec -u 10001 secwatch-hub python3 -m hub.cli unlock --username admin
```

Reset the global failure count:

```bash
docker compose exec -u 10001 secwatch-hub python3 -m hub.cli unlock --global
```

## Incorrect visitor IPs

If dashboard sign-in records and node IPs all show the same private address (such as `172.18.0.1`), `SECWATCH_TRUSTED_PROXIES` is usually misconfigured. This also makes all visitors share one sign-in failure limit and disables new-IP sign-in alerts. Agent installation, updates and event reporting are not affected.

Check `.env`, then run `docker compose up -d` after making changes:

| Deployment | `SECWATCH_TRUSTED_PROXIES` |
| :--- | :--- |
| Manual deployment, reverse proxy on the same host | Leave empty, and confirm `SECWATCH_BIND_ADDR=127.0.0.1` |
| Reverse proxy on another host | Private source address of the reverse proxy |
| Installed with `install-hub` | Keep the generated value; in `npm-same` mode it must match the current IP of the NPM container |

Changes apply to new records only. If the problem persists, confirm that the reverse proxy passes `X-Forwarded-For`.

## Version rollback

### Hub

1. Run `docker compose down` and save a separate copy of the current `./data/`.
2. Restore `.env`, `docker-compose.yml` and the complete `./data/` from the pre-upgrade backup, preserving ownership and permissions.
3. Confirm that the image tag is the exact pre-upgrade version, then run `docker compose up -d`.

Data recorded after the backup is lost. If the earlier version is compatible with the current database, changing the image tag and running `docker compose up -d` is sufficient.

### Agent

If the startup check fails after an update, the updater attempts to roll back automatically. To roll back to the previous version manually:

```bash
sudo install -m 0755 /var/lib/secwatch-agent/secwatch_agent.py.bak /opt/secwatch-agent/secwatch_agent.py && sudo systemctl restart secwatch-agent
```

To install an earlier signed version, first roll the Hub back to the corresponding version, then run `sudo secwatch-update --allow-downgrade`.

## Update signatures

`secwatch-update` verifies offline signatures against built-in public keys. It rejects updates with a missing signature, mismatched files or an older version. The running Agent is not affected.

- **Dependency**: `ssh-keygen` from OpenSSH 8.1+. Install `openssh-client` on Debian / Ubuntu or `openssh-clients` on the RHEL family.
- **Scope**: Does not cover initial installation, rerunning the installation command, or the first upgrade from an Agent earlier than v4.3.0.
- **Verification failure**: Stop the update. If the Hub is being upgraded, retry once the upgrade is complete. If verification still fails, treat the Hub as potentially compromised and do not add or reinstall nodes.

<a name="resource-container-and-collection-alerts"></a>

## Alert reference

High and critical events are sent to the configured channels; other events are recorded in the dashboard only. Similar alerts are sent once per cooldown period, 300 seconds by default. Allowlists can be set by node, rule or IP.

| Alert | Trigger | Recovery |
| :--- | :--- | :--- |
| Low disk space | Root partition ≥ 90% for 5 minutes; raised to critical at ≥ 97% | < 87% for 5 minutes |
| Low memory | ≥ 95% for 10 minutes | < 90% for 5 minutes |
| High system load | 1-minute load average ≥ number of CPU cores for 15 minutes | < 80% of the core count for 5 minutes |
| Storage array fault | Degraded, failed, rebuilding or reporting I/O errors for 1 minute | Healthy for 5 minutes |
| Disk health fault | Failed self-assessment, bad sectors, 90% of SSD life used, or an attribute below the vendor threshold | Healthy for 5 minutes |
| High disk temperature | HDD 60°C, SATA SSD 70°C, NVMe 80°C, or overheating reported by the disk, for 65 minutes | 5°C below the threshold for 65 minutes |
| Node offline | No heartbeat for more than 90 seconds | Reporting resumes |
| Collection failure | A collector fails for 10 minutes; optional collectors that are not configured or installed are excluded | Collector recovers |
| Agent state file damaged | The Agent state file cannot be parsed; the original is kept in the same directory and monitoring baselines are rebuilt | Not sent |
| Abnormal container exit | Non-zero exit code or out-of-memory kill; exit codes 130, 137 and 143 are recorded only | Not sent |
| Container restart loop | ≥ 3 automatic restarts within 10 minutes; at most one alert per container every 6 hours | Not sent |
| Monthly traffic quota | 85%, 95% and 100% reached | Not sent |
| Daily traffic | More than 100 GB in both directions combined; once per node per day | Not sent |

### SSH login correlation

Successful SSH logins are high severity by default. A login is raised to critical when its source IP meets either condition:

| Scope | Password login | Public key login |
| :--- | :--- | :--- |
| Same node, 15 minutes before login | ≥ 10 failed attempts | ≥ 10 password failures, ≥ 15 public key failures, or ≥ 10 in total including a password failure |
| Other nodes, 24 hours before login | ≥ 10 failed attempts in total | ≥ 10 password failures in total |

The alert lists the attacked nodes and the number of failures. Allowlisted sources are excluded, and the thresholds are fixed.

### Adjust thresholds

Set the following variables in the Hub's `.env`. They apply to all nodes, and `0` disables the corresponding alert. Run `docker compose up -d` to apply changes.

| Variable | Default |
| :--- | :--- |
| `SECWATCH_DISK_ALERT_PCT` | `90` |
| `SECWATCH_MEMORY_ALERT_PCT` | `95` |
| `SECWATCH_LOAD_ALERT_PCT` | `100` (the number of CPU cores) |
| `SECWATCH_DAILY_TRAFFIC_ALERT_GB` | `100` |

Recovery thresholds for disk, memory and load are 3, 5 and 20 percentage points below the alert thresholds. Durations and the 97% critical disk threshold are fixed. Monthly traffic quotas are set per node in the dashboard.

### Storage arrays

Software RAID, ZFS and Btrfs are detected automatically. Hardware RAID controllers and LVM RAID are shown only as "Status unavailable". Virtual machines and containers cannot access physical disks; install the Agent on the host. Btrfs error counters must be cleared with `btrfs device stats -z <mount point>` after the fault is resolved before the alert can recover.

### Enable disk health checks

For physical machines and virtual machines with passthrough disks. Requires smartctl 7.0+. On the RHEL family, replace `apt-get` with `dnf`.

```bash
sudo apt-get install -y smartmontools && sudo secwatch-update
```

Once enabled, a read-only check runs hourly. It does not start self-tests or wake sleeping disks. The check runs as root without access to the network or node token, and only the last four characters of serial numbers are reported. Results appear under **Settings → Diagnostics**. To check immediately, run `sudo systemctl start secwatch-smart.service`.

To disable the checks, uninstall `smartmontools` and run `sudo secwatch-update` again. SMART cannot predict all disk failures and is not a substitute for backups.

## Notification channels

- **Telegram**: `/status` returns node status and `/pending` lists open alerts. Group chats are query-only by default; restrict the allowed user IDs before enabling alert handling.
- **Webhook**: Retries independently of Telegram. Private addresses are blocked by default and can be allowed with `SECWATCH_ALLOW_PRIVATE_WEBHOOK=true`. Loopback, link-local and cloud metadata addresses are always blocked. The `lang` field (`en` or `zh`) in the payload indicates the message language.

## Language

An administrator can switch between English and Simplified Chinese under **Display and account → Language** in the upper right. The setting applies to the entire Hub, including Telegram messages, webhooks and bot commands. Telegram messages already sent are not translated immediately; they adopt the current language when their alert status is next updated.

On a new Hub, the initial language follows the browser of the first administrator to sign in. A Hub upgraded from an earlier version remains in Chinese until changed. Guest accounts can select a language for their own browser only.

Original records in event details are preserved as collected and may contain Chinese text. After switching to English, only the country is shown for an IP address until its location is queried again. Language changes by guest accounts do not trigger queries.

## Data retention

| Data | Default retention |
| :--- | :--- |
| Critical and high events | 30 days; open or ongoing events are not deleted automatically |
| Medium events | 14 days |
| Informational events | 7 days |
| Dashboard sign-in history | 7 days; records used to identify new IPs are kept for 90 days |
| IP geolocation cache | 30 days |

The dashboard shows a notice when 100 open high-severity alerts exceed the retention period or the database reaches 500 MB. Expired alerts marked as handled in bulk are permanently deleted at the next cleanup.

## Read-only guest accounts

Create read-only accounts with an expiry date under **Settings → Account security → Guest accounts**. They can be extended, disabled or deleted at any time.

Guest accounts can view node names, event details, traffic and system diagnostics. Node IPs are hidden, service visitor IPs are partially masked, and dashboard sign-in events are not shown. Source IPs, logs and host information in event details may still be sensitive; grant access only to trusted individuals.
