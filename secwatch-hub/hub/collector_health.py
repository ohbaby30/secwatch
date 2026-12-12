"""Collector protocol and freshness. Agent input never supplies UI prose or Hub timestamps."""

CORE = ("ssh", "fim", "proc", "network")
COLLECTORS = CORE + ("docker", "web", "firewall", "frp")
REASONS = ("", "permission_denied", "io_error", "not_installed", "not_configured", "source_missing",
           "truncated", "command_failed", "incomplete", "hash_pending", "cursor_reset", "invalid")
RULES = {"PROC-301": "proc", "PROC-302": "proc", "DOCK-501": "docker"}


def _timestamp(value, now):
    return value if type(value) is int and 0 < value <= now + 30 else 0


def stale(record, now):
    if record["status"] == "unknown":
        return False
    deadline = max(30, 3 * record["interval"])
    if now - min(record["last_run_ts"], record["received_at"]) > deadline:
        return True
    return record["status"] == "ok" and now - record["last_ok_ts"] > deadline


def merge(previous, incoming, now):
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
        run = _timestamp(report.get("last_run_ts"), now)
        success = _timestamp(report.get("last_ok_ts"), now)
        if status == "ok" and (not run or not success or success > run):
            status = "unknown"
        reason = report.get("reason", "")
        expected = (name in CORE or report.get("enabled") is True or old.get("expected", False)
                    or status in ("ok", "partial", "failed"))
        record = dict(status=status, reason=reason if reason in REASONS else "invalid",
                      last_run_ts=run, last_ok_ts=success if status == "ok" else old.get("last_ok_ts", success),
                      interval=period, received_at=now, expected=expected,
                      last_issue_at=old.get("last_issue_at"), last_issue_reason=old.get("last_issue_reason"),
                      recovered_at=old.get("recovered_at"))
        # Preserve gaps observed offline or while the browser was disconnected.
        issue = _timestamp(report.get("last_issue_ts"), now)
        if issue > (record["last_issue_at"] or 0):
            record["last_issue_at"] = issue
            code = report.get("last_issue_reason")
            record["last_issue_reason"] = code if code in REASONS else "incomplete"
            record["recovered_at"] = None
        if old and old["status"] == "ok" and stale(old, now) and not record["last_issue_at"]:
            record.update(last_issue_at=now, last_issue_reason="stale", recovered_at=None)
        if expected and status != "unknown" and (status != "ok" or stale(record, now)):
            record.update(last_issue_at=now, last_issue_reason=record["reason"] or "stale", recovered_at=None)
        elif status == "ok" and record["last_issue_at"] and not record["recovered_at"]:
            record["recovered_at"] = now
        result[name] = record
    return result


def describe(records, last_seen, now, offline_seconds):
    overdue = bool(last_seen and now - last_seen > offline_seconds)
    health = {}
    state = "ok" if records else "unknown"
    for name, record in records.items():
        expired = overdue or stale(record, now)
        degraded = record["expected"] and (expired or record["status"] != "ok")
        health[name] = dict(record, stale=expired, degraded=degraded)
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
