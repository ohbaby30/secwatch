"""Sustained resource pressure and collector failures, evaluated on every heartbeat.

Each condition must hold before it alerts and must stay clear before it recovers, so
short spikes and flapping values stay quiet. One episode creates one alert.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from .rules import DISK_HOT

# A longer silence breaks the evidence that a condition was continuous.
MAX_GAP_SECONDS = 180
CLEAR_SECONDS = 300
COLLECTOR_HOLD_SECONDS = 600
DISK_CRITICAL_PCT = 97.0


class Resource(NamedTuple):
    kind: str
    rule_id: str
    metric: str
    label: str
    hold: int
    margin: float  # Recovery needs this many points below the limit.


RESOURCES = (
    Resource("disk", "RES-711", "disk_pct", "根分区使用率", 300, 3.0),
    Resource("memory", "RES-712", "mem_pct", "内存使用率", 600, 5.0),
    Resource("load", "RES-713", "cpu_pct", "系统负载", 900, 20.0),
)
RAID_RULE = "RES-714"
RAID_HOLD_SECONDS = 60
RAID_SEVERITY = {"failed": "critical", "degraded": "critical", "rebuilding": "high", "errors": "high"}
RAID_TITLES = {"failed": "存储阵列失效", "degraded": "存储阵列降级", "rebuilding": "存储阵列正在重建",
               "errors": "存储阵列读写错误"}
DISK_RULE = "RES-715"
DISK_HOLD_SECONDS = 60
# Disks are read hourly, so this spans two readings. One warm hour is no alert.
DISK_HEAT_SECONDS = 3900
DISK_HEAT_MARGIN = 5
COLLECTOR_RULE = "AGENT-802"
COLLECTOR_LABELS = {"ssh": "SSH 与提权日志", "fim": "关键文件", "proc": "进程", "network": "端口与连接",
                    "docker": "Docker", "web": "网站日志", "firewall": "防火墙日志", "frp": "FRP 日志"}
REASON_LABELS = {"permission_denied": "权限不足", "io_error": "读取错误", "not_installed": "依赖未安装",
                 "not_configured": "未配置", "source_missing": "日志来源不存在", "truncated": "日志量超过读取上限",
                 "command_timeout": "命令超时", "command_failed": "命令执行失败", "incomplete": "采集不完整",
                 "cursor_reset": "日志位置丢失", "stale": "采集停止更新"}


def _advance(row: Dict[str, Any], bad: bool, clear: bool, now: int) -> Dict[str, Any]:
    """Track how long the condition has held, or has been clear, without a gap."""
    continuous = 0 <= now - row["seen_at"] <= MAX_GAP_SECONDS
    row["since"] = (row["since"] if continuous and row["since"] else now) if bad else 0
    row["clear_since"] = (row["clear_since"] if continuous and row["clear_since"] else now) if clear else 0
    row["seen_at"] = now
    return row


def raid_detail(item: Dict[str, Any]) -> str:
    """State the facts of one array in a single line."""
    level = item["level"]
    label = {"zfs": "ZFS 存储池", "btrfs": "Btrfs 卷"}.get(item["kind"], "阵列")
    parts = [(level.upper() + " " if level.startswith("raid") else "") + f"{label} {item['name']}"]
    if "active" in item and "total" in item:
        parts.append(f"{item['total']} 块成员盘中 {item['active']} 块在线")
    if item.get("faulty"):
        parts.append("故障盘 " + "、".join(item["faulty"]))
    if item.get("errors"):
        parts.append(f"累计读写错误 {item['errors']} 次")
    if "progress" in item:
        parts.append(f"重建进度 {item['progress']:g}%")
    return "，".join(parts)


def bad_sectors(disk: Dict[str, Any]) -> int:
    return sum(disk.get(key, 0) for key in ("reallocated", "pending", "uncorrectable", "media_errors"))


def disk_detail(disk: Dict[str, Any]) -> str:
    """State the facts of one disk in a single line."""
    parts = [f"硬盘 {disk['name']}" + (f"（{disk['model']}）" if disk["model"] else "")]
    if disk["tail"]:
        parts.append(f"序列号尾号 {disk['tail']}")
    if "self_check" in disk["reasons"]:
        parts.append("自检未通过")
    if disk.get("failed"):
        parts.append("异常指标 " + "、".join(disk["failed"]))
    for key, label in (("reallocated", "已重映射扇区"), ("pending", "待处理扇区"),
                       ("uncorrectable", "无法修复的错误"), ("media_errors", "介质错误")):
        if disk.get(key):
            parts.append(f"{label} {disk[key]} 个")
    if "wear" in disk["reasons"]:
        parts.append(f"寿命已用 {disk['wear']}%")
    if "hot" in disk["reasons"] and "temp" in disk:
        parts.append(f"温度 {disk['temp']}°C")
    return "，".join(parts)


def _collector_fault(record: Dict[str, Any]) -> str:
    """Return the reason code of a real coverage loss, or an empty string."""
    if not record.get("degraded") or record.get("can_retire"):
        return ""
    if record.get("stale"):
        return "stale"
    if record.get("status") == "unknown" or record.get("reason") == "hash_pending":
        return ""
    return record.get("reason") or "incomplete"


def evaluate(db, node_id: str, node_name: str, metrics: Dict[str, Any], health: Dict[str, Any],
             limits: Dict[str, float], now: int, raid: Optional[List[Dict[str, Any]]] = None,
             disks: Optional[List[Dict[str, Any]]] = None) -> List[Tuple[Dict[str, Any], bool]]:
    """Runs inside the heartbeat transaction. Returns events to publish and push."""
    published: List[Tuple[Dict[str, Any], bool]] = []
    with db.tx() as conn:
        rows = {row["kind"]: dict(row) for row in conn.execute(
            "SELECT * FROM node_alert_state WHERE node_id=?", (node_id,))}

        def state(kind):
            return rows.get(kind) or {"node_id": node_id, "kind": kind, "since": 0, "clear_since": 0,
                                      "seen_at": now, "severity": "", "event_id": 0}

        def save(row):
            rows[row["kind"]] = row
            conn.execute("""INSERT OR REPLACE INTO node_alert_state
                (node_id,kind,since,clear_since,seen_at,severity,event_id)
                VALUES (:node_id,:kind,:since,:clear_since,:seen_at,:severity,:event_id)""", row)

        def drop(kind):
            rows.pop(kind, None)
            conn.execute("DELETE FROM node_alert_state WHERE node_id=? AND kind=?", (node_id, kind))

        def emit(rule_id, severity, category, title, summary, target, raw):
            recovered = raw.get("recovered") is True
            event = db.insert_event(
                node_id=node_id, node_name=node_name, rule_id=rule_id, ts=now, severity=severity,
                category=category, title=title, summary=summary, src_ip="", target=target, count=1,
                status="resolved" if recovered else "open", whitelisted=0, raw=raw)
            published.append((event, True))
            return event["id"]

        for item in RESOURCES:
            limit, value = limits.get(item.kind, 0), metrics.get(item.metric)
            if limit <= 0:
                if item.kind in rows:
                    db.close_state_event(rows[item.kind]["event_id"])
                    drop(item.kind)
                continue
            # The Agent reports 0 when it cannot read disk or memory usage.
            if type(value) not in (int, float) or value < 0 or (value == 0 and item.kind != "load"):
                continue
            row = _advance(state(item.kind), value >= limit, value < limit - item.margin, now)
            raw = {"value_pct": value, "limit_pct": limit}
            if not row["event_id"]:
                if not row["since"]:
                    drop(item.kind)
                    continue
                fire = now - row["since"] >= item.hold
            else:
                if row["clear_since"] and now - row["clear_since"] >= CLEAR_SECONDS:
                    db.close_state_event(row["event_id"])
                    emit(item.rule_id, "info", "system", f"{item.label}已恢复正常", f"当前 {value:g}%",
                         item.kind, {**raw, "recovered": True, "source_event_id": row["event_id"]})
                    drop(item.kind)
                    continue
                fire = item.kind == "disk" and row["severity"] == "high" and value >= DISK_CRITICAL_PCT
            if fire:
                severity = "critical" if item.kind == "disk" and value >= DISK_CRITICAL_PCT else "high"
                db.close_state_event(row["event_id"])
                raw["duration_sec"] = now - row["since"]
                row.update(severity=severity, event_id=emit(
                    item.rule_id, severity, "system", f"{item.label}过高: {value:g}%",
                    f"{item.label} {value:g}%，达到告警阈值 {limit:g}%", item.kind, raw))
            save(row)

        present = set()

        def track(kind, rule_id, severity, clear, hold, clear_hold, grown, fault, recovery):
            """One alert per episode, repeated only when it gets worse, and one recovery."""
            row = _advance(state(kind), bool(severity), clear, now)
            if not row["event_id"]:
                if not severity:
                    if kind in rows:
                        drop(kind)
                    return
                fire = now - row["since"] >= hold
            else:
                if row["clear_since"] and now - row["clear_since"] >= clear_hold:
                    db.close_state_event(row["event_id"])
                    title, summary, target, raw = recovery
                    emit(rule_id, "info", "system", title, summary, target,
                         {**raw, "recovered": True, "source_event_id": row["event_id"]})
                    drop(kind)
                    return
                fire = bool(severity) and ((row["severity"] == "high" and severity == "critical")
                                           or grown(row["event_id"]))
            if fire:
                if row["event_id"]:
                    db.close_state_event(row["event_id"])
                row.update(severity=severity, event_id=emit(rule_id, severity, "system", *fault))
            save(row)

        for item in raid or ():
            kind = f"raid:{item['kind']}:{item['name']}"
            present.add(kind)
            if item["state"] in ("unknown", "unsupported"):
                continue  # Unreadable is neither a fault nor a recovery.
            severity = RAID_SEVERITY.get(item["state"], "")
            detail, name = raid_detail(item), item["name"]
            track(kind, RAID_RULE, severity, not severity, RAID_HOLD_SECONDS, CLEAR_SECONDS, lambda _: False,
                  (f"{RAID_TITLES.get(item['state'], '')}: {name}", detail, name, dict(item)),
                  (f"存储阵列已恢复: {name}", detail, name, item))

        for disk in disks or ():
            wellness, heat = f"disk:{disk['id']}:health", f"disk:{disk['id']}:temp"
            present.update((wellness, heat))
            if disk["state"] == "unknown" or disk.get("asleep"):
                continue  # No fresh reading.
            detail, name, count = disk_detail(disk), disk["name"], bad_sectors(disk)
            faults = [reason for reason in disk["reasons"] if reason != "hot"]
            severity = "critical" if "self_check" in faults else "high" if faults else ""

            def grown(event_id):
                row = conn.execute("SELECT raw_json FROM events WHERE id=?", (event_id,)).fetchone()
                before = bad_sectors(json.loads(row["raw_json"])) if row else count
                return count >= max(before * 2, before + 10)

            title = ("硬盘即将故障" if severity == "critical" else "固态硬盘寿命将尽" if faults == ["wear"]
                     else "硬盘出现坏扇区" if "sectors" in faults else "硬盘健康指标异常")
            raw = {**disk, "check": "health"}
            track(wellness, DISK_RULE, severity, not severity, DISK_HOLD_SECONDS, CLEAR_SECONDS, grown,
                  (f"{title}: {name}", detail, name, raw), (f"硬盘健康已恢复: {name}", detail, name, raw))
            hot, raw = "hot" in disk["reasons"], {**disk, "check": "temp"}
            limit = DISK_HOT.get(disk["type"], 70)
            cool = not hot and disk.get("temp", limit) <= limit - DISK_HEAT_MARGIN
            now_at = f"硬盘 {name}，当前 {disk['temp']}°C" if "temp" in disk else f"硬盘 {name}"
            track(heat, DISK_RULE, "high" if hot else "", cool, DISK_HEAT_SECONDS, DISK_HEAT_SECONDS,
                  lambda _: False, (f"硬盘温度过高: {name}", now_at, name, raw),
                  (f"硬盘温度已恢复: {name}", now_at, name, raw))

        for prefix, report in (("raid:", raid), ("disk:", disks)):
            if report is None:
                continue
            for kind in [kind for kind in rows if kind.startswith(prefix) and kind not in present]:
                row = _advance(rows[kind], False, True, now)
                if row["event_id"] and now - row["clear_since"] < CLEAR_SECONDS:
                    save(row)
                    continue
                # A failed array or disk can vanish entirely. That is no recovery, so the alert stays open.
                conn.execute("UPDATE events SET presence_state='gone' WHERE id=?", (row["event_id"],))
                drop(kind)

        due, closing = [], {}
        for name, record in health.items():
            kind = "collector:" + name
            fault = _collector_fault(record)
            row = _advance(state(kind), bool(fault), not fault, now)
            if not row["event_id"]:
                if not fault:
                    if kind in rows:
                        drop(kind)
                    continue
                if now - row["since"] >= COLLECTOR_HOLD_SECONDS:
                    due.append((name, fault, row))
            elif row["clear_since"] and now - row["clear_since"] >= CLEAR_SECONDS:
                closing.setdefault(row["event_id"], []).append(name)
                drop(kind)
                continue
            save(row)

        if due:
            detail = "；".join(f"{COLLECTOR_LABELS.get(name, name)}（{REASON_LABELS.get(fault, '原因未知')}）"
                              for name, fault, _ in due)
            event_id = emit(COLLECTOR_RULE, "high", "system", "监控采集失效", detail,
                            ",".join(name for name, _, _ in due),
                            {"collectors": {name: fault for name, fault, _ in due}})
            for _, _, row in due:
                row.update(severity="high", event_id=event_id)
                save(row)
        for event_id, names in closing.items():
            if any(row["event_id"] == event_id for row in rows.values()):
                continue
            db.close_state_event(event_id)
            source = db.get_event(event_id)
            names = list(source["raw"].get("collectors", names)) if source else names
            # A collector switched off on purpose ends the alert, but it did not recover.
            if all(health.get(name, {}).get("status") == "ok" for name in names):
                emit(COLLECTOR_RULE, "info", "system", "监控采集已恢复",
                     "、".join(COLLECTOR_LABELS.get(name, name) for name in names), ",".join(names),
                     {"recovered": True, "source_event_id": event_id})
    return published


def container_severity(db, event: Dict[str, Any], node_id: str, ts: int) -> str:
    """Raise container failures that need attention. Everything else keeps its severity."""
    raw = event["raw"]
    if raw.get("event_kind") == "abnormal_exit":
        # 130, 137 and 143 are the usual codes of a manual stop, unless memory ran out.
        stopped = raw.get("exit_code") in (130, 137, 143) and raw.get("oom_killed") is not True
        return event["severity"] if stopped else "high"
    if raw.get("event_kind") == "auto_restart" and db.container_restart_loop(
            node_id, event["target"], event["count"], ts):
        return "high"
    return event["severity"]
