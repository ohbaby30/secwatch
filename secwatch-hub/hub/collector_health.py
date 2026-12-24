"""Collector protocol and freshness. Agent input never supplies UI prose or Hub timestamps."""

CORE = ("ssh", "fim", "proc", "network")
OPTIONAL = ("docker", "web", "firewall", "frp")
COLLECTORS = CORE + OPTIONAL
RETIRABLE_REASONS = ("not_configured", "not_installed")
REASONS = ("", "permission_denied", "io_error", "not_installed", "not_configured", "source_missing",
           "truncated", "command_timeout", "command_failed", "incomplete", "hash_pending", "cursor_reset", "invalid")
RULES = {"PROC-301": "proc", "PROC-302": "proc", "DOCK-501": "docker", "NET-304": "network"}
ISSUE_WINDOW_SECONDS = 24 * 3600


def recovered_issue(node_id, collector, record, now):
    """Return a confirmed, recent recovered issue identity, or None.

    Only records that have fully recovered inside the 24-hour window are
    included. Active/degraded/stale records stay on the current-warning path.
    """
    if not isinstance(record, dict):
        return None
    if record.get("degraded") or record.get("stale") or record.get("status") != "ok":
        return None
    issue_at = record.get("last_issue_at")
    recovered_at = record.get("recovered_at")
    if type(issue_at) is not int or issue_at <= 0:
        return None
    if type(recovered_at) is not int or recovered_at < issue_at:
        return None
    if now - issue_at >= ISSUE_WINDOW_SECONDS:
        return None
    reason = record.get("last_issue_reason") or record.get("reason") or "incomplete"
    started = record.get("issue_started_at") or issue_at
    key = "|".join(str(part) for part in (
        node_id, collector, reason, started, issue_at, recovered_at,
    ))
    return {
        "key": key,
        "node_id": node_id,
        "collector": collector,
        "reason": reason,
        "issue_started_at": started,
        "last_issue_at": issue_at,
        "recovered_at": recovered_at,
    }


def annotate_issue_views(description, node_id, views, now):
    """Attach stable issue keys and persisted viewed flags to collector records."""
    views = views if isinstance(views, dict) else {}
    for name, record in description.get("collector_health", {}).items():
        issue = recovered_issue(node_id, name, record, now)
        record["issue_key"] = issue["key"] if issue else ""
        record["issue_viewed"] = bool(issue and issue["key"] in views)
    return description


def _timestamp(value, now, skew=30):
    return value if type(value) is int and 0 < value <= now + skew else 0


def stale(record, now):
    if record["status"] == "unknown":
        return False
    deadline = max(90, 4 * record["interval"])
    run_ref = record["run_received_at"] if "run_received_at" in record else record["last_run_ts"]
    ok_ref = record["ok_received_at"] if "ok_received_at" in record else record["last_ok_ts"]
    if now - min(run_ref, record["received_at"]) > deadline:
        return True
    return record["status"] == "ok" and now - ok_ref > deadline


def merge(previous, incoming, now, *, started_at=0):
    incoming = incoming if isinstance(incoming, dict) else {}
    result = {}
    for name in COLLECTORS:
        old = previous.get(name, {})
        report = incoming.get(name)
        valid = isinstance(report, dict)
        if not valid and not old and name not in CORE:
            continue
        report = report if valid else {}
        status = report.get("status")
        if status not in ("ok", "partial", "failed", "unavailable"):
            status = "unknown"
        period = report.get("interval", report.get("interval_seconds", 30))
        period = period if type(period) is int and 1 <= period <= 3600 else 30
        run = _timestamp(report.get("last_run_ts"), now, skew=3600)
        success = _timestamp(report.get("last_ok_ts"), now, skew=3600)
        if status == "ok" and (not run or not success or success > run):
            status = "unknown"
        old_run = old.get("last_run_ts", 0)
        if run <= 0:
            run_received_at = 0
        elif old_run > 0 and run < old_run:
            run_received_at = run
        elif not old or old_run == 0 or run > old_run:
            run_received_at = now
        else:
            run_received_at = old.get("run_received_at") or old.get("received_at", 0)
        old_ok = old.get("last_ok_ts", 0)
        if status == "ok" and success > 0:
            if old_ok > 0 and success < old_ok:
                ok_received_at = success
            elif not old or old_ok == 0 or success > old_ok:
                ok_received_at = now
            else:
                ok_received_at = old.get("ok_received_at") or old.get("received_at", 0)
            if run > success:
                ok_received_at = min(ok_received_at, now - (run - success))
        else:
            ok_received_at = old.get("ok_received_at") or (old.get("received_at", 0) if old_ok else 0)
        reason = report.get("reason", "")
        expected = (name in CORE or report.get("enabled") is True or old.get("expected", False)
                    or status in ("ok", "partial", "failed"))
        record = dict(status=status, reason=reason if reason in REASONS else "invalid",
                      enabled=report["enabled"] if type(report.get("enabled")) is bool else None,
                      last_run_ts=run, last_ok_ts=success if status == "ok" else old.get("last_ok_ts", success),
                      run_received_at=run_received_at, ok_received_at=ok_received_at,
                      interval=period, received_at=now, expected=expected,
                      retired_at=None if expected else old.get("retired_at"),
                      last_issue_at=old.get("last_issue_at"), last_issue_reason=old.get("last_issue_reason"),
                      issue_started_at=old.get("issue_started_at") or old.get("last_issue_at"),
                      recovered_at=old.get("recovered_at"))
        # Preserve gaps observed offline or while the browser was disconnected.
        issue = _timestamp(report.get("last_issue_ts"), now)
        issue_code = report.get("last_issue_reason")
        old_retired_at = old.get("retired_at")
        is_retirable_issue = issue_code in RETIRABLE_REASONS or not issue_code
        suppress_retired_issue = (
            name in OPTIONAL
            and old_retired_at is not None
            and is_retirable_issue
            and (
                (not expected and status == "unavailable" and record["reason"] in RETIRABLE_REASONS)
                or (status == "ok" and issue <= old_retired_at)
            )
        )
        new_issue = (not suppress_retired_issue) and issue > (record["last_issue_at"] or 0)
        if new_issue:
            record["last_issue_at"] = issue
            record["last_issue_reason"] = issue_code if issue_code in REASONS else "incomplete"
            record["recovered_at"] = None
        startup_grace = bool(
            started_at and 0 <= now - started_at <= 90 and old and old.get("received_at", 0) <= started_at
        )
        if old and old.get("expected") and old.get("status") == "ok" and stale(old, now) and not startup_grace and (
            not record["last_issue_at"] or old.get("recovered_at")
        ):
            record.update(last_issue_at=now, last_issue_reason="stale", recovered_at=None)
        active_issue = expected and status != "unknown" and (status != "ok" or stale(record, now))
        if active_issue:
            record.update(last_issue_at=now, last_issue_reason=record["reason"] or "stale", recovered_at=None)
        # last_issue_at tracks freshness. Anchor the episode before closing it, even
        # when the first evidence arrives in an already recovered heartbeat.
        if record["last_issue_at"] and not record["recovered_at"]:
            if old.get("recovered_at") or not record["issue_started_at"]:
                record["issue_started_at"] = min(issue, now) if new_issue else now
            if status == "ok" and not active_issue:
                record["recovered_at"] = now
        result[name] = record
    return result


LOG_SOURCES = {"ssh": "SSH", "firewall": "防火墙", "web": "Web", "frp": "FRP", "system": "系统"}


def log_issues_at(records, ts):
    return [LOG_SOURCES[key] for key in log_issue_codes_at(records, ts)]


def log_issue_codes_at(records, ts):
    """A latest snapshot is evidence only inside a confirmed issue interval."""
    issues = []
    if not isinstance(records, dict):
        return issues
    for key in ("ssh", "firewall", "web", "frp"):
        record = records.get(key)
        if not isinstance(record, dict):
            continue
        start = record.get("issue_started_at") or record.get("last_issue_at")
        if type(start) is not int or not 0 < start <= ts:
            continue
        end = record.get("recovered_at")
        if type(end) is int:
            if ts < end:
                issues.append(key)
        elif record.get("status") in ("partial", "failed", "unavailable"):
            run, received = record.get("last_run_ts"), record.get("received_at")
            if type(run) is int and type(received) is int and ts <= min(run, received):
                issues.append(key)
    return issues


def can_retire_record(name, record, *, degraded=None, expired=False):
    if name not in OPTIONAL or not isinstance(record, dict) or expired:
        return False
    is_degraded = (bool(record.get("expected")) and record.get("status") != "ok") if degraded is None else bool(degraded)
    return (
        is_degraded
        and record.get("enabled") is False
        and record.get("status") == "unavailable"
        and record.get("reason") in RETIRABLE_REASONS
    )


def retire(records, name, now, *, last_seen=0, offline_seconds=90):
    if name not in OPTIONAL:
        raise ValueError("仅可选采集器支持确认停用")
    if not isinstance(records, dict) or name not in records:
        raise ValueError("未找到该采集器记录")
    current = records[name]
    overdue = bool(last_seen and now - last_seen > offline_seconds)
    expired = overdue or stale(current, now)
    if expired:
        raise ValueError("节点离线或采集记录已过期，恢复上报后才能确认停用")
    if not can_retire_record(name, current, expired=expired):
        raise ValueError("仅未配置或未安装且处于降级状态的可选采集器可确认停用")
    updated = dict(records)
    updated[name] = {
        **current,
        "expected": False,
        "retired_at": int(now),
        "last_issue_at": None,
        "last_issue_reason": None,
        "issue_started_at": None,
        "recovered_at": None,
    }
    return updated


def describe(records, last_seen, now, offline_seconds):
    overdue = bool(last_seen and now - last_seen > offline_seconds)
    health = {}
    state = "ok" if records else "unknown"
    for name, record in records.items():
        expired = overdue or stale(record, now)
        degraded = record["expected"] and (expired or record["status"] != "ok")
        health[name] = dict(record, stale=expired, degraded=degraded,
                            can_retire=can_retire_record(name, record, degraded=degraded, expired=expired))
        if degraded:
            if expired and record["status"] == "ok":
                state = "stale"
            elif record["status"] == "unknown" and state == "ok":
                state = "unknown"
            elif state != "stale":
                state = "degraded"
    return {"collector_health": health, "coverage_state": "stale" if overdue else state,
            "last_issue_at": max((r["last_issue_at"] or 0 for r in records.values()), default=0),
            "last_recovery_at": max((r["recovered_at"] or 0 for r in records.values()), default=0)}
