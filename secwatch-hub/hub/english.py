"""English event views shared by the dashboard, desktop alerts and notification channels."""

import re
import time

from hub import rules
from hub.plain_text import DETAIL_LIMIT, LEVELS, _clean, _int

RULES = {
    "SSH-101": ("SSH authentication anomaly", "Failed password or public key authentication, invalid user or pre-authentication disconnect."),
    "SSH-102": ("Successful SSH login", "SSH authentication succeeded. The record may include the method and key fingerprint."),
    "PRIV-103": ("Privilege elevation", "A sudo or su request was recorded, including failed attempts."),
    "ACCT-104": ("Account or password change", "Account, group or password management activity was recorded."),
    "FIM-201": ("File integrity change", "A monitored configuration file, authorized key file, scheduled task or systemd unit changed."),
    "PROC-301": ("Suspicious executable path", "A process ran from a temporary directory or a deleted executable."),
    "PROC-302": ("Suspicious command line", "Command line matches a suspected reverse shell, mining or download-and-execute pattern."),
    "NET-303": ("New listening port", "A new network listener was detected."),
    "NET-304": ("Critical listener unavailable", "A configured listener was absent from two consecutive scans."),
    "NET-305": ("Critical listener restored", "A previously missing listener was detected again."),
    "FW-401": ("Fail2ban action", "Fail2ban recorded an IP ban or unban."),
    "FW-402": ("Frequent firewall blocks", "Repeated firewall blocks indicate a suspected port scan."),
    "WEB-401": ("Sensitive path probe", "Requests targeted sensitive paths such as .env, .git or administrative endpoints."),
    "WEB-402": ("Suspected web injection or path traversal", "A request matched SQL injection, JNDI, XSS or path traversal patterns."),
    "WEB-403": ("Repeated HTTP errors", "One source triggered repeated HTTP 401, 403 or 404 responses."),
    "DOCK-501": ("Excessive container privileges", "A Docker container runs in privileged mode or mounts the host root filesystem."),
    "DOCK-502": ("Container state change", "A Docker container was discovered, exited abnormally or restarted automatically."),
    "SVC-501": ("Persistent service connection", "Consecutive scans detected a TCP connection to a monitored service. Authentication is unverified."),
    "FRP-601": ("FRP authentication failure", "The FRP server rejected a client token or authentication request."),
    "FRP-602": ("FRP login or tunnel activation", "An FRP client signed in or a tunnel came online."),
    "FRP-603": ("FRP connection failure", "The FRP client failed to sign in or start a tunnel."),
    "TRAF-701": ("Traffic quota warning", "Traffic usage reached 85%, 95% or 100% of the billing cycle quota."),
    "TRAF-702": ("Daily traffic limit exceeded", "Combined inbound and outbound traffic on the primary interface exceeded the daily limit."),
    "AGENT-801": ("Log collection gap", "A read limit or cursor reset may have caused missing records."),
    "AGENT-802": ("Collection failure", "A collector reported a fault for at least 10 minutes. Related events may be missing."),
    "AGENT-803": ("Agent state file damaged", "The Agent state file was damaged and rebuilt. Monitoring baselines were reset and earlier changes may be missing."),
    "RES-711": ("High disk usage", "Root filesystem usage remained at or above the configured threshold."),
    "RES-712": ("High memory usage", "Memory usage remained at or above the configured threshold."),
    "RES-713": ("High system load", "One-minute load average relative to CPU core count remained at or above the configured threshold."),
    "RES-714": ("Storage array fault", "A RAID array, ZFS pool or Btrfs volume reported degradation, failure, rebuilding or I/O errors."),
    "RES-715": ("Drive health warning", "Drive diagnostics reported a failed health check, abnormal counters, wear or high temperature."),
    "HUB-900": ("Hub administrator login", "Administrator authentication or recovery activity. A new source IP triggers a high-severity alert."),
    "HUB-901": ("Hub login rate limit", "Authentication failures reached a configured limit."),
    "NODE-902": ("Node offline", "Heartbeat reporting stopped or resumed after an outage."),
}
FAIL2BAN = {"ban": "Fail2ban ban", "unban": "Fail2ban unban"}
LOG_SOURCES = {"ssh": "SSH", "firewall": "firewall", "web": "web", "frp": "FRP", "system": "system"}
COLLECTORS = {"ssh": "SSH and privilege elevation logs", "fim": "file integrity", "proc": "processes",
              "network": "ports and connections", "docker": "Docker", "web": "web logs",
              "firewall": "firewall logs", "frp": "FRP logs"}
FAULTS = {"permission_denied": "permission denied", "io_error": "I/O error", "not_installed": "missing dependency",
          "not_configured": "not configured", "source_missing": "log source missing", "truncated": "read limit exceeded",
          "command_timeout": "command timeout", "command_failed": "command failed", "incomplete": "incomplete data",
          "cursor_reset": "cursor reset", "stale": "stale data", "invalid": "invalid report", "hash_pending": "hash pending"}
FALLBACK = "Details are available in the original record."
ORACLE = {
    "启动远程命令插件": ("Start the Run Command plugin", "Check OCI command history. Plugin startup alone does not establish command execution."),
    "刷新软件包索引": ("Refresh the package index", "Check plugin logs and package sources. An index refresh does not establish installation."),
    "导入监控插件密钥": ("Import the monitoring plugin key", "Verify the key fingerprint against a trusted package."),
    "强制终止进程组": ("Terminate a process group", "Match the process group ID to the expected task and review plugin exit logs."),
}


def quantity(n, noun):
    if n != 1:
        noun = noun[:-1] + "ies" if re.search(r"[bcdfghjklmnpqrstvwxyz]y$", noun, re.I) else noun + "s"
    return f"{n} {noun}"


def rule_name(rule):
    return RULES[rule][0] if rule in RULES else "Security event"


def _text(value):
    return _clean(value, 300).replace("[已脱敏]", "[redacted]")


def _list(value):
    return [text for v in value if (text := _text(v))] if isinstance(value, list) else []


def _log_line(raw):
    line = _text(raw.get("line"))
    return "" if re.search(r"[\u3400-\u9fff]", line) else line


def _duration(seconds, *, approximate=False):
    if seconds < 60:
        return quantity(max(seconds, 0), "second")
    parts = []
    for unit, scale in (("day", 86400), ("hour", 3600), ("minute", 60), ("second", 1)):
        if approximate and unit == "second":
            break
        whole, seconds = divmod(seconds, scale)
        if whole:
            parts.append(quantity(whole, unit))
            if len(parts) == 2:
                break
    return " ".join(parts)


def _login(raw, target):
    title = rule_name("SSH-102")
    method = _text(raw.get("method"))
    method = {"publickey": "public key", "password": "password"}.get(method, method)
    summary = f"SSH authentication succeeded for {target}" + (f" via {method}." if method else ".")
    steps = ["Verify the source IP, login time and key fingerprint.", "Revoke unauthorized sessions and compromised credentials."]
    corr = raw.get("correlated_brute_force")
    fails = _int(corr.get("prior_explicit_fails")) if isinstance(corr, dict) else 0
    if fails:
        title = "Successful login after suspected brute force"
        summary += f" The same source generated {quantity(fails, 'authentication failure')} in the preceding 15 minutes."
    attack = raw.get("cross_node_attack")
    if isinstance(attack, dict) and _int(attack.get("fails")) and (names := _list(attack.get("nodes"))[:3]):
        title = "Successful login from attacking source"
        total = _int(attack.get("node_count"))
        nodes = ", ".join(names)
        if total > len(names):
            nodes = f"{total} other nodes including {nodes}"
        summary += f" The source recorded {quantity(_int(attack['fails']), 'authentication failure')} on {nodes} in the preceding 24 hours."
    if title != rule_name("SSH-102"):
        steps = ["Verify the session immediately. Terminate unauthorized sessions and rotate exposed credentials.",
                 "Inspect active SSH sessions and newly authorized keys."]
    return title, summary, steps


def _privilege(raw, target, extra):
    cmd, account = _text(raw.get("command")), _text(raw.get("su_target"))
    outcome = raw.get("outcome")
    line = rules._text(raw.get("line")).rstrip("\r\n")
    prefix = re.split(r"\b(?:COMMAND|TTY|PWD|USER|TSID|ENV)=", line, maxsplit=1)[0]
    steps = ["Verify the account, full command and timestamp against scheduled tasks and monitoring activity.",
             "Investigate related logins and permission changes if the request is unexpected."]
    if account:
        summary = (f"su authentication failed for {target} switching to {account}." if outcome == "auth_failed"
                   else f"{target} switched to {account} using su.")
    elif "su[" in line and ("FAILED SU" in line or "authentication failure" in line):
        summary = f"su authentication failed for the requested account {target}."
    elif outcome in ("auth_failed", "not_in_sudoers") or (outcome != "command" and rules._SUDO_FAIL_LINE_RE.search(prefix)):
        summary = f"sudo authentication or authorization failed for {target}."
        if cmd:
            summary += f" Requested command: {cmd}."
        recent = _int(raw.get("recent_fail_count"))
        if recent >= 3:
            summary += f" Recorded {recent} failures in five minutes."
    elif cmd:
        summary = f"{target} requested sudo execution of {cmd}."
        if (not raw.get("command_truncated") and len(line) < 400 and line.count("COMMAND=") == 1
                and line.endswith("COMMAND=" + cmd)
                and re.fullmatch(r"/(?:usr/)?bin/systemctl is-active [a-zA-Z0-9_][a-zA-Z0-9_@.-]*\.(?:timer|service)", cmd)):
            summary += " Suspected read-only status check. Verify the full command."
        operation = rules._oracle_operation(raw, target)
        if operation:
            revision, label, _ = operation
            action, check = ORACLE[label]
            extra.update(oracle_revision=revision, oracle_action=action)
            summary += f" Suspected Oracle Cloud Agent request: {action}. Outcome unverified."
            steps = [check, "Compare Oracle Cloud Agent lifecycle logs with concurrent logins."]
    else:
        summary = FALLBACK
    return summary, steps


def _container(event, raw, target):
    state, kind = _text(raw.get("state")), _text(raw.get("event_kind"))
    if kind == "auto_restart":
        delta, total = _int(raw.get("restart_delta")), _int(raw.get("restart_count"))
        summary = f"Container {target} restarted automatically. Exit cause unknown."
        if delta:
            summary += f" Increase: {quantity(delta, 'restart')}."
        if total:
            summary += f" Total: {quantity(total, 'restart')}."
        return "Automatic container restart", summary, ["Review logs preceding the restart.", "Check health probes, memory limits and restart policy."]
    if (kind == "abnormal_exit" or _text(raw.get("status")).startswith("Exited") or event.get("severity") == "medium"):
        code = raw.get("exit_code")
        summary = f"Container {target} exited abnormally."
        if type(code) is int:
            summary += f" Exit code {code}."
        if raw.get("oom_killed") is True:
            summary += " The kernel reported an out-of-memory termination."
        elif code == 137:
            summary += " SIGKILL indicated. Out-of-memory termination unverified."
        error = {"oom": "out of memory", "permission": "permission denied", "not_found": "file or command missing",
                 "mount_error": "mount failure", "runtime_error": "runtime error", "unknown": "unspecified runtime error"
                 }.get(_text(raw.get("error_kind")))
        if error:
            summary += f" Error category: {error}."
        return "Abnormal container exit", summary, ["Review container logs before restarting.", "Check memory limits, configuration and dependencies."]
    if state or event.get("severity") == "info":
        return "New container", f"Container {target} detected. State: {state or 'unknown'}.", ["Verify the deployment, image source and published ports."]
    return rule_name("DOCK-502"), FALLBACK, ["Review container state, recent logs and deployment records."]


def _storage(rule, raw, target, recovered, gone):
    parts = []
    if rule == "RES-714":
        state = _text(raw.get("state"))
        title = {"failed": "Storage array failure", "degraded": "Storage array degraded", "rebuilding": "Storage array rebuilding",
                 "errors": "Storage array I/O errors"}.get(state, rule_name(rule))
        kind = {"zfs": "ZFS pool", "btrfs": "Btrfs volume"}.get(_text(raw.get("kind")), "Array")
        parts.append(f"{kind} {target}")
        if type(raw.get("active")) is int and type(raw.get("total")) is int:
            parts.append(f"{raw['active']} of {raw['total']} online")
        if faulty := _list(raw.get("faulty")):
            parts.append("faulty members: " + ", ".join(faulty))
        if errors := _int(raw.get("errors")):
            parts.append(quantity(errors, "I/O error"))
        if rules.is_safe_number(raw.get("progress")):
            parts.append(f"rebuild progress {raw['progress']:g}%")
        steps = ["Verify backups before replacing failed members.", "Confirm drive serial numbers before removal."]
        if recovered:
            title, steps = "Storage array recovered", ["Verify array membership and backup integrity."]
        elif state == "rebuilding":
            steps = ["Verify backups and minimize I/O during the rebuild.", "Avoid restarting until the rebuild completes."]
        elif state == "errors":
            steps = ["Verify backups and inspect drives, cabling and power.", "Track error counters for further increases."]
        elif not state and len(parts) == 1:
            return title, FALLBACK, steps
    else:
        reasons = _list(raw.get("reasons"))
        heat = raw.get("check") == "temp"
        parts.append(f"Drive {target}")
        if heat:
            title, steps = "High drive temperature", ["Check cooling, airflow and ambient temperature."]
        else:
            title = rule_name(rule)
            steps = ["Verify backups and monitor drive error counters.", "Replace the drive if errors continue to increase."]
            for field, label in (("model", "model"), ("tail", "serial suffix")):
                if value := _text(raw.get(field)):
                    parts.append(f"{label} {value}")
            if "self_check" in reasons:
                title = "Drive health check failed"
                steps = ["Back up critical data immediately.", "Verify the serial number and replace the drive promptly."]
            elif "sectors" in reasons:
                title = "Drive sector or media errors"
            elif "wear" in reasons:
                title, steps = "High SSD wear", ["Verify backups and schedule drive replacement."]
            if failed := _list(raw.get("failed")):
                parts.append("failed attributes: " + ", ".join(failed))
            for key, label in (("reallocated", "reallocated sector"), ("pending", "pending sector"),
                               ("uncorrectable", "uncorrectable error"), ("media_errors", "media error")):
                if n := _int(raw.get(key)):
                    parts.append(quantity(n, label))
            if "wear" in reasons and rules.is_safe_number(raw.get("wear")):
                parts.append(f"{raw['wear']}% endurance used")
        if rules.is_safe_number(raw.get("temp")):
            parts.append(f"{raw['temp']:g}°C")
        if recovered:
            title = "Drive temperature normalized" if heat else "Drive health recovered"
            steps = ["Verify drive operation and backup integrity."]
        elif not heat and not reasons and len(parts) == 1:
            return title, FALLBACK, steps
    if gone and not recovered:
        parts.append("no longer detected, recovery unverified")
        steps = ["Verify backups and investigate why the device is no longer detected."]
    return title, ", ".join(parts) + ".", steps


def _admin(raw, target):
    action = _text(raw.get("action"))
    user = _text(raw.get("username")) or target
    if action in ("unlock_global", "unlock_username"):
        scope = "across the Hub" if action == "unlock_global" else f"for {user}"
        cleared = _int(raw.get("cleared"))
        return ("Hub login counter reset", f"The host CLI reset the login failure counter {scope}. "
                f"Cleared {quantity(cleared, 'active entry')}. Audit logs retained.",
                ["Verify the CLI action with the administrator.", "Review authentication failures and source IPs."])
    if action == "recovery_rebind":
        return ("Two-factor authentication reconfigured", f"Recovery completed for {user}. Previous sessions were revoked. "
                "A new session and recovery codes were issued.",
                ["Verify the recovery request and store new recovery codes offline.", "If unauthorized, change the password and inspect sessions."])
    if raw.get("via_recovery") is True:
        title = "Hub recovery code login"
        summary = f"{user} used a recovery code. The session is restricted pending authenticator setup."
    else:
        title = "Hub administrator login from a new IP" if raw.get("is_new_ip") is True else rule_name("HUB-900")
        summary = f"{user} signed in to the Hub."
    if raw.get("is_new_ip") is True:
        summary += " First login from this IP address."
    return title, summary, ["Verify the login time, source IP and device.", "Revoke unauthorized sessions and change the password."]


def presentation(event, *, compact=False):
    rule = event.get("rule_id")
    raw = event.get("raw") if isinstance(event.get("raw"), dict) else {}
    name = rule_name(rule)
    target = _text(event.get("target"))
    count = _int(event.get("count")) or 1
    gone = event.get("presence_state") == "gone" or raw.get("target_gone_at_ingest") is True
    recovered = rule in rules.NODE_STATE_RULES and raw.get("recovered") is True
    title, summary = name, FALLBACK
    steps = ["Verify the timestamp, target and event record against expected activity."]
    extra = {}
    if rule == "TEST-000":
        title, summary, steps = "Test notification", "SecWatch Hub notification delivery test.", []
    elif not raw or raw.keys() == {"detail"} or raw.get("truncated"):
        pass
    elif rule == "SSH-101":
        reasons = raw.get("reasons")
        labels = {"password_fail": "password failure", "pubkey_fail": "public key failure",
                  "invalid_user": "invalid user attempt", "auth_disconnect": "pre-authentication disconnect"}
        facts = [quantity(n, label) for key, label in labels.items()
                 if isinstance(reasons, dict) and (n := _int(reasons.get(key)))]
        users = ", ".join(_list(raw.get("users"))) or target
        if facts or users:
            summary = ", ".join(facts) or quantity(count, "authentication anomaly")
            summary += f". Accounts: {users}." if users else "."
            title += f" (×{count})"
        steps = ["Review SSH authentication logs.", "Prioritize unexpected successful logins from the same source."]
    elif rule == "SSH-102":
        if target or _text(raw.get("method")):
            title, summary, steps = _login(raw, target or "an unidentified account")
    elif rule == "PRIV-103":
        summary, steps = _privilege(raw, target or "an unidentified account", extra)
    elif rule == "ACCT-104":
        tool = _text(raw.get("operation"))
        kind = {"useradd": "Account creation", "adduser": "Account or group membership addition",
                "deluser": "Account or group membership removal", "userdel": "Account deletion",
                "usermod": "Account modification", "groupadd": "Group creation", "passwd": "Password management",
                "chpasswd": "Password change", "gpasswd": "Group management"}.get(tool)
        if kind:
            summary = f"{kind} recorded via {tool}" + (f" for {target}." if target else ".")
        elif line := _log_line(raw):
            summary = f"Account management log: {line}"
        steps = ["Verify the account and group memberships against approved changes.", "Investigate related logins and key changes."]
    elif rule == "FIM-201":
        change = {"created": "File created", "modified": "Content or metadata changed", "deleted": "File deleted",
                  "chmod": "Permissions changed", "type_changed": "File type changed"}.get(_text(raw.get("change")))
        if change and (path := _text(raw.get("path")) or target):
            summary = f"{change}: {path}."
            if raw.get("change") == "chmod" and _text(raw.get("old_mode")) and _text(raw.get("new_mode")):
                summary += f" Mode: {_text(raw['old_mode'])} to {_text(raw['new_mode'])}."
        steps = ["Compare contents, permissions and timestamps with a trusted backup.",
                 "Preserve evidence of unexpected changes and inspect related services and scheduled tasks."]
    elif rule in ("PROC-301", "PROC-302"):
        exe, cmd = _text(raw.get("exe")), _text(raw.get("cmdline"))
        if rule == "PROC-301" and exe:
            source = ("temporary directory" if exe.startswith(("/tmp/", "/var/tmp/", "/dev/shm/"))
                      else "deleted executable" if exe.endswith(" (deleted)") else "suspicious path")
            summary = f"Process launched from a {source}: {exe}."
        if cmd:
            summary = (summary + " " if summary != FALLBACK else "") + f"Command line: {cmd}"
        if summary != FALLBACK and (pid := _int(raw.get("pid"))):
            title += f" (PID {pid})"
        if summary != FALLBACK and gone:
            summary += " The latest scan no longer detected the process."
        steps = ["Review historical process logs and account for PID reuse." if gone else "Verify the executable, owner and parent process.",
                 "Review services and scheduled tasks for persistence."]
    elif rule in ("NET-303", "NET-304", "NET-305") and target:
        if rule == "NET-303":
            summary = f"New listener on {target}. Process: {_text(raw.get('process')) or 'unknown'}. External reachability unverified."
            steps = ["Verify the bind address and owning service.", "Review firewall rules and restrict unnecessary exposure."]
        elif rule == "NET-304":
            summary = f"Listener {target} was absent from consecutive scans."
            if gone:
                summary += " Listening resumed on a subsequent scan."
            steps = ["Check service status and system logs.", "Investigate configuration changes, unexpected exits and port conflicts."]
        else:
            summary, steps = f"Listening resumed on {target}.", ["Verify service availability and review logs from the outage."]
    elif rule == "FW-401":
        action = _text(raw.get("action")).lower()
        title = FAIL2BAN.get(action, name)
        summary = (f"Fail2ban logged a {action}." if action in FAIL2BAN else "Action unknown.") + " Current ban status unknown."
        steps = ["Check the jail logs and current ban list.", "Review related logins from this IP address."]
    elif rule == "FW-402":
        ports = ", ".join(_list(raw.get("ports"))) or target
        summary = f"The firewall blocked {quantity(count, 'connection attempt')}. Suspected port scan."
        if ports:
            summary += f" Ports: {ports}."
        steps = ["Review related authentication activity.", "Verify accounts, sessions and keys for unexpected logins."]
    elif rule in ("WEB-401", "WEB-402", "WEB-403"):
        if rule == "WEB-403":
            summary = f"Recorded {quantity(count, 'HTTP error response')} (401, 403 or 404) in quick succession."
        elif paths := ", ".join(_list(raw.get("uris"))) or target:
            codes = sorted({_text(code) for code in rules._web_codes(raw) if re.fullmatch("[1-5][0-9]{2}", _text(code))})
            summary = f"Recorded {quantity(count, 'request')}. Paths: {paths}. HTTP status: {', '.join(codes) or 'unknown'}. Impact unverified."
        steps = ["Compare request paths, status codes and response bodies in access logs.", "Check application logs and file integrity for evidence of impact."]
    elif rule == "DOCK-501" and target:
        flags = [text for key, text in (("privileged", "ran in privileged mode"), ("root_mount", "mounted the host root filesystem"))
                 if raw.get(key) is True]
        if flags:
            summary = f"Container {target} " + " and ".join(flags) + "."
            if gone:
                summary += " The latest scan no longer detected this configuration."
        steps = ["Verify container privileges and mounts.", "Remove unnecessary privileges and host mounts."]
    elif rule == "DOCK-502" and target:
        title, summary, steps = _container(event, raw, target)
    elif rule == "SVC-501" and target:
        scans, connections = _int(raw.get("scans")), _int(raw.get("connections"))
        if scans and connections:
            summary = (f"TCP activity on {target} across {quantity(scans, 'scan')}. "
                       f"Last observed: {quantity(connections, 'connection')}. Identity and authentication unverified.")
        steps = ["Verify authentication in service logs using the timestamp and source IP."]
    elif rule == "FRP-601":
        summary = f"The FRP server recorded {quantity(count, 'authentication failure')}."
        steps = ["Verify the client source and authentication settings on both endpoints.", "Check for unexpected logins and tunnels."]
    elif rule == "FRP-602":
        if proxy := _text(raw.get("proxy")):
            summary = f"FRP tunnel {proxy} came online."
        elif raw.get("role") in ("frpc", "frps"):
            summary = "FRP client login succeeded."
        steps = ["Verify the client, tunnel name and mapped ports against the approved configuration."]
    elif rule == "FRP-603":
        summary = "FRP client login or tunnel startup failed."
        if line := _log_line(raw):
            summary += f" Log: {line}"
        steps = ["Review client and server logs. Verify the endpoint, credentials and port availability."]
    elif rule == "TRAF-701":
        used, quota, pct = raw.get("used_bytes"), raw.get("quota_gb"), raw.get("used_pct")
        if all(rules.is_safe_number(v) for v in (used, quota, pct)):
            if pct >= 100:
                title = "Traffic quota exhausted"
            mode = {"both": "combined", "out": "outbound", "in": "inbound", "max": "higher of inbound and outbound"}.get(_text(raw.get("mode")))
            period = _text(raw.get("period_key"))
            summary = "Billing cycle" + (f" starting {period}" if period else "") + (f" ({mode})" if mode else "")
            summary += f": {used / 1024**3:.2f} GB of {quota:g} GB used ({pct:g}%)."
        steps = ["Verify the billing cycle and remaining quota.", "Identify the main sources of traffic."]
    elif rule == "TRAF-702":
        total, limit = raw.get("total_bytes"), raw.get("threshold_gb")
        day = _text(raw.get("day_key"))
        if rules.is_safe_number(total) and rules.is_safe_number(limit):
            summary = f"{day or 'Daily total'}: {total / 1024**3:.2f} GB combined traffic. Daily limit: {limit:g} GB."
            if all(rules.is_safe_number(raw.get(k)) for k in ("tx_bytes", "rx_bytes")):
                summary += f" Outbound: {raw['tx_bytes'] / 1024**3:.2f} GB. Inbound: {raw['rx_bytes'] / 1024**3:.2f} GB."
        steps = [f"Check provider records for {day}. The dashboard only shows traffic for the current day."
                 if day and day != time.strftime("%Y-%m-%d") else "Review five-minute traffic samples for spikes.",
                 "Inspect service visitors and active connections."]
    elif rule == "AGENT-801":
        source, path = rules.gap_source_code(event, raw)
        summary = f"Suspected gap in {LOG_SOURCES[source]} logs ({_text(path) or 'unknown path'})."
        if raw.get("reason") == "cursor_reset":
            summary += " The journal cursor was reset."
        elif limit := _int(raw.get("limit")):
            summary += f" Read limit: {quantity(limit, 'line')} per cycle."
        steps = ["Review original logs for the affected interval.", "Check permissions, log volume and collector status."]
    elif rule == "AGENT-802":
        collectors = raw.get("collectors")
        if recovered:
            names = [COLLECTORS[k.strip()] for k in target.split(",") if k.strip() in COLLECTORS]
            if names:
                title, summary = "Collection restored", "Reporting resumed for " + ", ".join(names) + "."
        elif isinstance(collectors, dict):
            issues = [f"{COLLECTORS[k]} ({FAULTS.get(_text(v), 'unknown cause')})" for k, v in collectors.items() if k in COLLECTORS]
            if issues:
                summary = "Affected collectors: " + ", ".join(issues) + ". Related events may be missing."
        steps = (["Review original logs for gaps during the outage."] if recovered or gone else
                 ["Review Agent logs and check permissions, dependencies and log sources.", "Verify that reporting resumes."])
    elif rule == "AGENT-803":
        if backup := _text(raw.get("backup")):
            summary = ("The Agent state file was damaged. Monitoring baselines were reset and earlier changes may be missing. "
                       f"Original file saved as {backup}.")
        steps = ["Review key files, accounts, listeners and scheduled tasks for unexpected changes.",
                 "Check disk space and drive health. Verify whether the state file was altered."]
    elif rule in ("RES-711", "RES-712", "RES-713"):
        value, limit = raw.get("value_pct"), raw.get("limit_pct")
        metric, action = {
            "RES-711": ("Root filesystem usage", "Identify large directories and review log, backup and image growth."),
            "RES-712": ("Memory usage", "Identify memory-intensive processes and check for out-of-memory terminations."),
            "RES-713": ("System load", "Check CPU-intensive processes and disk I/O contention."),
        }[rule]
        if rules.is_safe_number(value) and rules.is_safe_number(limit):
            summary = f"{metric}: {value:g}%. Threshold: {limit:g}%."
            if seconds := _int(raw.get("duration_sec")):
                summary += f" Duration: {_duration(seconds)}."
            if recovered:
                title = f"{metric} normalized"
        steps = ["Verify normal service operation." if recovered or gone else action]
    elif rule in ("RES-714", "RES-715"):
        title, summary, steps = _storage(rule, raw, target, recovered, gone)
    elif rule == "HUB-900" and (target or _text(raw.get("username")) or raw.get("action") == "unlock_global"):
        title, summary, steps = _admin(raw, target)
    elif rule == "HUB-901":
        scope = {"ip": "Source IP", "username": "Account", "global": "Hub-wide", "recovery_rebind": "Authenticator recovery"}.get(_text(raw.get("scope")), "Login")
        summary = f"{scope} rate limit triggered after {quantity(count, 'authentication failure')}."
        steps = ["Identify clients with invalid credentials.", "Check successful logins for unexpected sources."]
    elif rule == "NODE-902":
        if recovered or gone:
            title, summary = "Node back online", "Heartbeat reporting resumed."
            if seconds := _int(raw.get("offline_seconds")):
                summary += f" Outage duration: approximately {_duration(seconds, approximate=True)}."
            steps = ["Check collector health and review logs for gaps during the outage."]
        else:
            summary = "No heartbeat received within the configured interval. Host availability unverified."
            steps = ["Check network connectivity and Agent status.", "Verify the Hub endpoint in Agent logs."]

    if summary == FALLBACK:
        title = name
    show_target = rule not in ("AGENT-802", "HUB-900", "HUB-901", "NODE-902", "RES-711", "RES-712", "RES-713")
    if target and (summary == FALLBACK or show_target and not (compact and target in summary)):
        title += f" · {target}"
    if event.get("status") == "ignored" and event.get("whitelisted"):
        steps = steps[:1] + ["If unexpected, review the matching allowlist rule and reopen the event."]
    return dict(display_title=title, display_summary=summary, action_steps=steps, **extra)


def render(event, recovered):
    view = presentation(event, compact=True)
    level = "🟢" if recovered else LEVELS.get(str(event.get("severity") or "").lower(), LEVELS["info"])
    node = _text(event.get("node_name") or event.get("node_id")) or "-"
    summary = view["display_summary"]
    if summary == FALLBACK:
        summary = "Review this event in the SecWatch dashboard for details."
    lines = [f"{level} {view['display_title']} · {node}", _clean(summary, DETAIL_LIMIT)]
    lines.extend(view["action_steps"][:1])
    lines += ["", "—— Technical details ——"]
    ts = event.get("ts")
    if type(ts) is int and 0 < ts < 2 ** 33:
        lines.append("Time: " + time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)))
    lines.append(f"Node: {node}")
    if event.get("src_ip"):
        lines.append(f"Source IP: {_text(event['src_ip'])}")
    lines.append(f"Rule: {_text(event.get('rule_id')) or '-'}")
    return "\n".join(lines)
