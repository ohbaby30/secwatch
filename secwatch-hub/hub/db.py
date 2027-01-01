"""SQLite WAL data layer for SecWatch Hub."""

from __future__ import annotations

from collections import OrderedDict
from contextlib import contextmanager, nullcontext
import calendar
import copy
import hashlib
import json
import logging
import math
import os
import sqlite3
import threading
import time
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from hub import collector_health, guests, i18n
from hub.redaction import redact_fields, redact_node_secret
from hub.rules import (
    AUTO_RESOLVED_PERIMETER_RULES, MAX_EVENT_COUNT, MAX_SAFE_INTEGER,
    TARGET_GONE_HINT, describe_event_resolution, is_valid_metric, is_valid_service_client,
    NODE_STATE_RULES, can_whitelist_source, gap_source_code, parse_ip, web_probe_succeeded,
)


LOG = logging.getLogger(__name__)
OUTBOX_MAX_AGE = 24 * 3600
OUTBOX_HISTORY_DAYS = 7
# Retained from Hub commit, regardless of the Agent's clock or event retention.
REPLAY_WINDOW_DAYS = 30
RECEIPT_DAYS = REPLAY_WINDOW_DAYS + 1
COLLECTOR_ISSUE_VIEWS_KEY = "collector_issue_views"
SUMMARY_CACHE_SECONDS = 2
SUMMARY_STATS_CACHE_SECONDS = 10

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    auth_version INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT UNIQUE NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    ts INTEGER NOT NULL,
    success INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    status TEXT NOT NULL DEFAULT 'offline',
    enabled INTEGER NOT NULL DEFAULT 1,
    os_info TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    metrics_json TEXT NOT NULL DEFAULT '{}',
    collectors_json TEXT NOT NULL DEFAULT '[]',
    listening_ports_json TEXT NOT NULL DEFAULT '[]',
    service_clients_json TEXT NOT NULL DEFAULT '[]',
    last_seen_at INTEGER NOT NULL DEFAULT 0,
    offline_alerted INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS node_traffic_5m (
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    bucket_ts INTEGER NOT NULL,
    rx_bytes INTEGER NOT NULL DEFAULT 0,
    tx_bytes INTEGER NOT NULL DEFAULT 0,
    covered_sec INTEGER NOT NULL DEFAULT 0,
    unallocated_rx_bytes INTEGER NOT NULL DEFAULT 0,
    unallocated_tx_bytes INTEGER NOT NULL DEFAULT 0,
    estimated_rx_bytes INTEGER NOT NULL DEFAULT 0,
    estimated_tx_bytes INTEGER NOT NULL DEFAULT 0,
    quality_flags INTEGER NOT NULL DEFAULT 0,
    peak_rx_bps INTEGER NOT NULL DEFAULT 0,
    peak_tx_bps INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, bucket_ts)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_node_traffic_5m_ts ON node_traffic_5m(bucket_ts);

CREATE TABLE IF NOT EXISTS node_alert_state (
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    since INTEGER NOT NULL,
    clear_since INTEGER NOT NULL,
    seen_at INTEGER NOT NULL,
    severity TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    PRIMARY KEY (node_id, kind)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS ingest_receipts (
    node_id TEXT NOT NULL,
    event_uid TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY(node_id, event_uid)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_receipts_age ON ingest_receipts(received_at);

CREATE TABLE IF NOT EXISTS notification_outbox (
    id INTEGER PRIMARY KEY,
    event_id INTEGER NOT NULL,
    channel TEXT NOT NULL,
    destination TEXT NOT NULL,
    cooldown_key TEXT NOT NULL,
    payload TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    due_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    finished_at INTEGER,
    UNIQUE(event_id, channel)
);
CREATE INDEX IF NOT EXISTS idx_outbox_due ON notification_outbox(channel, state, due_at, id);
CREATE INDEX IF NOT EXISTS idx_outbox_cooldown ON notification_outbox(channel, cooldown_key, state, finished_at);
CREATE INDEX IF NOT EXISTS idx_outbox_finished ON notification_outbox(finished_at);
CREATE INDEX IF NOT EXISTS idx_outbox_age ON notification_outbox(created_at) WHERE state='pending';

CREATE TABLE IF NOT EXISTS telegram_messages (
    destination TEXT NOT NULL,
    message_id INTEGER NOT NULL,
    event_id INTEGER NOT NULL,
    shown_status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    due_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(destination, message_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id TEXT NOT NULL,
    node_name TEXT NOT NULL DEFAULT '',
    rule_id TEXT NOT NULL,
    ts INTEGER NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    src_ip TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    count INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'open',
    whitelisted INTEGER NOT NULL DEFAULT 0,
    raw_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS whitelist_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id TEXT NOT NULL DEFAULT '',
    src_ip_or_cidr TEXT NOT NULL DEFAULT '',
    rule_id TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT '',
    keyword TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT 'ignore',
    note TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS geoip_cache (
    ip TEXT PRIMARY KEY,
    country_code TEXT NOT NULL DEFAULT '',
    country_name TEXT NOT NULL DEFAULT '',
    city TEXT NOT NULL DEFAULT '',
    country_en TEXT NOT NULL DEFAULT '',
    city_en TEXT NOT NULL DEFAULT '',
    asn TEXT NOT NULL DEFAULT '',
    org TEXT NOT NULL DEFAULT '',
    is_private INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS telegram_cursors (
    bot_key TEXT PRIMARY KEY,
    update_id INTEGER NOT NULL,
    processed_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS telegram_callbacks (
    bot_key TEXT NOT NULL,
    callback_id TEXT NOT NULL,
    processed_at INTEGER NOT NULL,
    PRIMARY KEY (bot_key, callback_id)
);

CREATE INDEX IF NOT EXISTS idx_telegram_callbacks_time ON telegram_callbacks(processed_at);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at);
CREATE INDEX IF NOT EXISTS idx_events_severity_created_at ON events(severity, created_at);
CREATE INDEX IF NOT EXISTS idx_events_filter ON events(status, severity, category, node_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_status_ts ON events(status, ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_events_source_window ON events(node_id, src_ip, ts);
CREATE INDEX IF NOT EXISTS idx_events_gap_window ON events(node_id, ts) WHERE rule_id='AGENT-801';
CREATE INDEX IF NOT EXISTS idx_events_rule_ip ON events(rule_id, src_ip, ts DESC);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_ts ON login_attempts(ip, ts DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_geoip_cache_updated_at ON geoip_cache(updated_at);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ts ON login_attempts(ts);

CREATE TABLE IF NOT EXISTS totp_recovery_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    is_emergency INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    used_at INTEGER,
    UNIQUE(user_id, code_hash)
);
CREATE INDEX IF NOT EXISTS idx_recovery_codes_user ON totp_recovery_codes(user_id, used_at);
"""


def _safe_json_loads(raw: str, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw, parse_constant=lambda _: None, parse_float=_finite_or_none)
    except (ValueError, RecursionError):
        return fallback


def _finite_or_none(raw: str) -> Optional[float]:
    value = float(raw)
    return value if math.isfinite(value) else None


# Read only the relevant JSON rows, including on databases with malformed legacy evidence.
FAIL2BAN_ACTION_SQL = """CASE WHEN rule_id='FW-401' AND json_valid(raw_json)
    THEN lower(json_extract(raw_json, '$.action')) END"""
GUEST_EVENT_FILTER = "rule_id NOT IN ('HUB-900','HUB-901')"
# Guests see these events with the visitor address masked, so no query may confirm the address.
GUEST_VISITOR_FILTER = "rule_id != 'SVC-501'"
KNOWN_IP_SECONDS = 90 * 86400
EXCLUDE_UNBAN_SQL = f" AND ({FAIL2BAN_ACTION_SQL}) IS NOT 'unban'"


def normalize_login_username(username: str) -> str:
    """Normalize usernames strictly for rate-limit buckets without changing auth lookup semantics."""
    return str(username or "").strip().lower()[:80]


def _event_count_sql(column: str) -> str:
    return f"MAX(1, MIN({MAX_EVENT_COUNT}, CAST({column} AS INTEGER)))"


def _read_event_count(value: Any) -> int:
    try:
        return max(1, min(MAX_EVENT_COUNT, int(value)))
    except (TypeError, ValueError, OverflowError):
        return 1


VALID_TRAFFIC_MODES = ("both", "out", "in", "max")
BYTES_PER_GB = 1024 ** 3
TOTP_SETUP_TTL = 600


BUCKET_SECONDS = 300
DISCONTINUITY, UNALLOCATED, ESTIMATED = 1, 2, 4
TRAFFIC_COLUMNS = tuple(prefix + direction + "_bytes"
                        for prefix in ("", "unallocated_", "estimated_")
                        for direction in ("rx", "tx"))


def get_local_day_bounds(now_ts=None):
    local = time.localtime(time.time() if now_ts is None else now_ts)

    def midnight(delta):
        return int(time.mktime((local.tm_year, local.tm_mon, local.tm_mday + delta,
                                0, 0, 0, 0, 0, -1)))

    return dict(day_key=time.strftime("%Y-%m-%d", local), day_start_ts=midnight(0),
                next_day_start_ts=midnight(1), timezone=local.tm_zone,
                tz_offset_sec=local.tm_gmtoff)


def _bucket(ts, day):
    start = day["day_start_ts"]
    return start + (ts - start) // BUCKET_SECONDS * BUCKET_SECONDS


def _add_bucket(conn, node_id, ts, rx=0, tx=0, seconds=0, flag=0, peak_rx=0, peak_tx=0):
    values = (rx, tx) if not flag else (0, 0)
    values += (rx, tx) if flag == UNALLOCATED else (0, 0)
    values += (rx, tx) if flag == ESTIMATED else (0, 0)
    p_rx = min(MAX_SAFE_INTEGER, max(0, int(peak_rx))) if not flag else 0
    p_tx = min(MAX_SAFE_INTEGER, max(0, int(peak_tx))) if not flag else 0
    updates = ", ".join(f"{c}=MIN({MAX_SAFE_INTEGER}, {c}+excluded.{c})" for c in TRAFFIC_COLUMNS)
    conn.execute(f"""INSERT INTO node_traffic_5m
        (node_id, bucket_ts, {", ".join(TRAFFIC_COLUMNS)}, covered_sec, quality_flags, peak_rx_bps, peak_tx_bps)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(node_id,bucket_ts) DO UPDATE SET
        {updates}, covered_sec=MIN(300, covered_sec+excluded.covered_sec),
        quality_flags=quality_flags | excluded.quality_flags,
        peak_rx_bps=MAX(peak_rx_bps, excluded.peak_rx_bps),
        peak_tx_bps=MAX(peak_tx_bps, excluded.peak_tx_bps)""",
        (node_id, ts, *(min(MAX_SAFE_INTEGER, value) for value in values), seconds, flag, p_rx, p_tx))


def _traffic_start(raw, start, now):
    metrics = _safe_json_loads(raw, {})
    ts = metrics.get("_traffic_started_at") if isinstance(metrics, dict) else None
    return ts if type(ts) is int and start <= ts <= now else None


def _traffic_counter_reset(old_rx, old_tx, rx, tx):
    """Distinguish a real counter reset/wrap from an out-of-order stale sample."""
    if rx == 0 and tx == 0:
        return True
    # Both directions collapsing from >= 100 MiB to < 1 MiB indicates an interface reset.
    if (old_rx >= 100 * 1024 * 1024 and rx < 1 * 1024 * 1024
            and old_tx >= 100 * 1024 * 1024 and tx < 1 * 1024 * 1024):
        return True

    def _wrap32(old, new):
        return (1 << 32) - 512 * 1024 * 1024 <= old < (1 << 32) and new < (1 << 31)

    rx_wrap = _wrap32(old_rx, rx)
    tx_wrap = _wrap32(old_tx, tx)
    # A genuine 32-bit wrap on one direction will not make the other direction regress slightly.
    if rx_wrap and (tx >= old_tx or tx_wrap):
        return True
    if tx_wrap and (rx >= old_rx or rx_wrap):
        return True
    return False


def _sample_traffic(conn, node_id, row, now, rx, tx, iface, boot, day, peak_rx=None, peak_tx=None):
    """Return the start of a measured interval, if this sample completes one."""
    prev, old_rx, old_tx, old_iface, old_boot = (
        row["traffic_sample_" + key] for key in ("ts", "rx", "tx", "iface", "boot_id"))
    if (prev, old_rx, old_tx, old_iface, old_boot) == (now, rx, tx, iface, boot):
        return
    dt = now - prev
    same_identity = (
        prev > 0 and old_rx >= 0 and old_tx >= 0
        and bool(boot) and boot == old_boot
        and bool(iface) and iface == old_iface
    )
    counter_drop = rx < old_rx or tx < old_tx
    stale_counters = (
        same_identity and -60 <= dt <= 60 and counter_drop
        and rx <= old_rx and tx <= old_tx
        and not _traffic_counter_reset(old_rx, old_tx, rx, tx)
    )
    if stale_counters:
        return
    sample_ts = max(prev, now) if same_identity and -60 <= dt <= 0 else now
    conn.execute("""UPDATE nodes SET traffic_sample_ts=?, traffic_sample_rx=?,
        traffic_sample_tx=?, traffic_sample_iface=?, traffic_sample_boot_id=? WHERE id=?""",
        (sample_ts, rx, tx, iface, boot, node_id))
    if prev <= 0 or min(old_rx, old_tx) < 0 or (iface and old_iface and iface != old_iface):
        return
    dt, delta_rx, delta_tx = now - prev, rx - old_rx, tx - old_tx
    current = _bucket(now, day)
    if same_identity and -60 <= dt <= 0 and delta_rx >= 0 and delta_tx >= 0:
        if delta_rx > 0 or delta_tx > 0:
            p_rx = peak_rx if type(peak_rx) is int and peak_rx >= 0 else 0
            p_tx = peak_tx if type(peak_tx) is int and peak_tx >= 0 else 0
            _add_bucket(conn, node_id, _bucket(sample_ts, day), delta_rx, delta_tx,
                        seconds=0, peak_rx=p_rx, peak_tx=p_tx)
        return
    if dt <= 0 or not boot or boot != old_boot or iface != old_iface or min(delta_rx, delta_tx) < 0:
        _add_bucket(conn, node_id, current, flag=DISCONTINUITY)
        return
    if dt > BUCKET_SECONDS:
        elapsed = now - day["day_start_ts"]
        if dt > elapsed:
            _add_bucket(conn, node_id, current, delta_rx * elapsed // dt, delta_tx * elapsed // dt, flag=ESTIMATED)
        else:
            _add_bucket(conn, node_id, current, delta_rx, delta_tx, flag=UNALLOCATED)
        return

    avg_rx = delta_rx // dt
    avg_tx = delta_tx // dt
    eff_peak_rx = max(peak_rx, avg_rx) if type(peak_rx) is int and peak_rx >= 0 else avg_rx
    eff_peak_tx = max(peak_tx, avg_tx) if type(peak_tx) is int and peak_tx >= 0 else avg_tx

    # Only the final segment takes the integer rounding remainder.
    cursor, left_rx, left_tx = prev, delta_rx, delta_tx
    segments = []
    while cursor < now:
        bounds = day if cursor >= day["day_start_ts"] else get_local_day_bounds(cursor)
        ts = _bucket(cursor, bounds)
        end = min(now, ts + BUCKET_SECONDS, bounds["next_day_start_ts"])
        seconds = end - cursor
        part_rx = left_rx if end == now else delta_rx * seconds // dt
        part_tx = left_tx if end == now else delta_tx * seconds // dt
        segments.append((ts, part_rx, part_tx, seconds))
        left_rx -= part_rx
        left_tx -= part_tx
        cursor = end
    peak_idx = max(range(len(segments)), key=lambda i: (segments[i][3], i))
    for i, (ts, part_rx, part_tx, seconds) in enumerate(segments):
        p_rx = eff_peak_rx if i == peak_idx else 0
        p_tx = eff_peak_tx if i == peak_idx else 0
        _add_bucket(conn, node_id, ts, part_rx, part_tx, seconds, peak_rx=p_rx, peak_tx=p_tx)
    return max(prev, day["day_start_ts"])


def compute_traffic_period_key(reset_day: int, now_ts: Optional[int] = None) -> str:
    """Return billing period start date YYYY-MM-DD for reset_day (1..31), clamping to month end in short months."""
    target_day = max(1, min(31, int(reset_day or 1)))
    lt = time.localtime(now_ts if now_ts is not None else int(time.time()))
    year, month, mday = lt.tm_year, lt.tm_mon, lt.tm_mday
    eff_day = min(target_day, calendar.monthrange(year, month)[1])
    if mday < eff_day:
        month -= 1
        if month < 1:
            month = 12
            year -= 1
        eff_day = min(target_day, calendar.monthrange(year, month)[1])
    return f"{year:04d}-{month:02d}-{eff_day:02d}"


def calc_traffic_used_bytes(rx: int, tx: int, offset: int, mode: str) -> int:
    m = mode if mode in VALID_TRAFFIC_MODES else "both"
    if m == "out":
        base = tx
    elif m == "in":
        base = rx
    elif m == "max":
        base = max(rx, tx)
    else:
        base = rx + tx
    return max(0, int(base) + int(offset))


def finding_key(rule_id: str, target: str, raw: dict) -> str:
    # A shared interpreter can run unrelated commands. Never persist the clear command in the key.
    if rule_id == "PROC-302" and raw.get("cmdline"):
        return hashlib.sha256((target + "\0" + str(raw["cmdline"])).encode()).hexdigest()
    return target


def _instance_evidence(rule_id, raw, identities=b"", samples=None):
    """Only fingerprints survive eviction from the five detailed samples."""
    samples = samples or []
    boot, pid, start = (raw.get(k) for k in ("boot_id", "pid", "start_time"))
    if (rule_id not in ("PROC-301", "PROC-302") or not isinstance(boot, str) or not 0 < len(boot) <= 64
            or type(pid) is not int or pid <= 0 or type(start) is not int or start < 0):
        return identities, samples
    fingerprint = hashlib.blake2b(json.dumps([boot, pid, start]).encode(), digest_size=16).digest()
    if not any(identities[i:i+16] == fingerprint for i in range(0, len(identities), 16)):
        identities += fingerprint
    samples = [s for s in samples if (s["boot_id"], s["pid"], s["start_time"]) != (boot, pid, start)]
    sample = {k:raw[k] for k in ("boot_id", "pid", "start_time", "exe", "cmdline") if k in raw}
    return identities, (samples + [sample])[-5:]


def _guest_filter(guest: bool) -> str:
    return " AND " + GUEST_EVENT_FILTER if guest else ""


def _sum_ssh_fails(rows: Iterable[sqlite3.Row]) -> Dict[str, int]:
    """Add up the explicit password and public key failures recorded in SSH-101 events."""
    total = pwd_fails = pub_fails = 0
    for row in rows:
        raw = _safe_json_loads(row["raw_json"], {})
        if not isinstance(raw, dict):
            continue
        reasons = raw.get("reasons") if isinstance(raw.get("reasons"), dict) else {}
        pf, pkf = (value if type(value) is int and value > 0 else 0
                   for value in (reasons.get("password_fail"), reasons.get("pubkey_fail")))
        exp = raw.get("explicit_fail_count")
        total += exp if type(exp) is int and exp >= 0 else pf + pkf
        pwd_fails += pf
        pub_fails += pkf
    return {"total": total, "password_fail": pwd_fails, "pubkey_fail": pub_fails}


def _geo_fields(row):
    keys = ("country_code", "country_name", "city", "country_en", "city_en", "asn", "org")
    return {**{key: row[key] or "" for key in keys}, "is_private": bool(row["is_private"])}


class Database:
    """Thread-safe SQLite database wrapper for SecWatch Hub."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self.offline_seconds = 90
        self._started_at = int(time.time())
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._lock = threading.RLock()
        self._totp_challenge_lock = threading.Lock()
        self._totp_challenge_ip: OrderedDict[Tuple[str, str], List[Any]] = OrderedDict()
        self._totp_challenge_user: OrderedDict[str, List[Any]] = OrderedDict()
        self._after_commit = []
        self._summary_cache: Dict[tuple, Tuple[int, int, Dict[str, Any]]] = {}
        self._event_stats_cache: Dict[tuple, Tuple[int, int, Dict[str, Any]]] = {}
        self._stats_inflight: Dict[tuple, threading.Event] = {}
        self._stats_inflight_lock = threading.Lock()
        self._event_version = 0
        self._tx_events_dirty = False
        self._tx_pending_ui_lang: Optional[str] = None
        self._ui_lang_cache: Optional[str] = None
        self._ui_lang_tx_owner: Optional[int] = None
        # Only valid recovery codes use this lane. Never wait for it inside tx().
        self.recovery_verify_lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False, timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA_SQL + guests.SCHEMA)
            self._conn.commit()
            self._run_migrations()
            self._ui_lang_cache = self._read_ui_language_unlocked()

    def _run_migrations(self) -> None:
        """Apply idempotent schema and data migrations for existing databases."""
        # Table creation is the one-time migration marker, even before the first login.
        with self.tx(immediate=True) as conn:
            if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='known_login_ips'").fetchone():
                conn.execute("CREATE TABLE known_login_ips(ip TEXT PRIMARY KEY, last_seen INTEGER NOT NULL)")
                conn.execute("""INSERT INTO known_login_ips(ip,last_seen)
                                SELECT ip,MAX(ts) FROM login_attempts WHERE success=1 GROUP BY ip""")
                conn.execute("""INSERT OR IGNORE INTO settings(key,value,updated_at)
                                SELECT 'admin_login_seen','1',? WHERE EXISTS (SELECT 1 FROM users)
                                OR EXISTS (SELECT 1 FROM known_login_ips)""", (int(time.time()),))

            conn.execute("""INSERT OR IGNORE INTO settings(key,value,updated_at)
                            SELECT 'ui_lang','zh',? WHERE EXISTS
                            (SELECT 1 FROM settings WHERE key='admin_login_seen')""", (int(time.time()),))

        user_cols = {
            r["name"] for r in self._conn.execute("PRAGMA table_info(users)").fetchall()
        }
        if "totp_secret" not in user_cols:
            self._conn.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT ''")
        if "totp_enabled" not in user_cols:
            self._conn.execute("ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0")
        if "totp_last_step" not in user_cols:
            self._conn.execute("ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT -1")
        if "totp_setup_token_hash" not in user_cols:
            self._conn.execute("ALTER TABLE users ADD COLUMN totp_setup_token_hash TEXT NOT NULL DEFAULT ''")
        if "auth_version" not in user_cols:
            self._conn.execute("ALTER TABLE users ADD COLUMN auth_version INTEGER NOT NULL DEFAULT 1")
        if "username_lock_reset_id" not in user_cols:
            self._conn.execute("ALTER TABLE users ADD COLUMN username_lock_reset_id INTEGER NOT NULL DEFAULT 0")

        session_cols = {
            r["name"] for r in self._conn.execute("PRAGMA table_info(sessions)").fetchall()
        }
        if "via_recovery" not in session_cols:
            self._conn.execute("ALTER TABLE sessions ADD COLUMN via_recovery INTEGER NOT NULL DEFAULT 0")
        if "pending_totp_secret" not in session_cols:
            self._conn.execute("ALTER TABLE sessions ADD COLUMN pending_totp_secret TEXT NOT NULL DEFAULT ''")
        if "pending_totp_at" not in session_cols:
            self._conn.execute("ALTER TABLE sessions ADD COLUMN pending_totp_at INTEGER NOT NULL DEFAULT 0")

        login_cols = {
            r["name"] for r in self._conn.execute("PRAGMA table_info(login_attempts)").fetchall()
        }
        if "username" not in login_cols:
            self._conn.execute("ALTER TABLE login_attempts ADD COLUMN username TEXT NOT NULL DEFAULT ''")
        if "user_agent" not in login_cols:
            self._conn.execute("ALTER TABLE login_attempts ADD COLUMN user_agent TEXT NOT NULL DEFAULT ''")
        if "reason" not in login_cols:
            self._conn.execute("ALTER TABLE login_attempts ADD COLUMN reason TEXT NOT NULL DEFAULT ''")
        if "account_id" not in login_cols:
            self._conn.execute("ALTER TABLE login_attempts ADD COLUMN account_id INTEGER")
        if "username_norm" not in login_cols:
            with self.tx(immediate=True):
                self._conn.execute("ALTER TABLE login_attempts ADD COLUMN username_norm TEXT NOT NULL DEFAULT ''")
                cursor = self._conn.execute("SELECT id, username FROM login_attempts ORDER BY id")
                while rows := cursor.fetchmany(512):
                    self._conn.executemany(
                        "UPDATE login_attempts SET username_norm = ? WHERE id = ?",
                        ((normalize_login_username(r["username"]), r["id"]) for r in rows),
                    )
        self._conn.execute(
            """CREATE INDEX IF NOT EXISTS idx_login_attempts_account_ts
               ON login_attempts(account_id, ts DESC) WHERE success = 0 AND account_id IS NOT NULL"""
        )
        self._conn.execute(
            """CREATE INDEX IF NOT EXISTS idx_login_attempts_unorm_ts
               ON login_attempts(username_norm, ts DESC) WHERE success = 0"""
        )
        self._conn.execute(
            """CREATE INDEX IF NOT EXISTS idx_login_attempts_fail_ts
               ON login_attempts(ts DESC) WHERE success = 0"""
        )
        self._conn.execute(
            """CREATE INDEX IF NOT EXISTS idx_login_attempts_unorm_ok_id
               ON login_attempts(username_norm, id DESC) WHERE success = 1"""
        )
        self._conn.execute(
            """CREATE INDEX IF NOT EXISTS idx_login_attempts_ok_id
               ON login_attempts(id DESC) WHERE success = 1"""
        )

        node_cols = {
            r["name"] for r in self._conn.execute("PRAGMA table_info(nodes)").fetchall()
        }
        if "agent_version" not in node_cols:
            self._conn.execute("ALTER TABLE nodes ADD COLUMN agent_version TEXT NOT NULL DEFAULT ''")
        if "sort_order" not in node_cols:
            self._conn.execute("ALTER TABLE nodes ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0")
        if "raid_json" not in node_cols:
            self._conn.execute("ALTER TABLE nodes ADD COLUMN raid_json TEXT NOT NULL DEFAULT '[]'")
        if "smart_json" not in node_cols:
            self._conn.execute("ALTER TABLE nodes ADD COLUMN smart_json TEXT NOT NULL DEFAULT '{}'")
        if "collector_health_json" not in node_cols:
            self._conn.execute("ALTER TABLE nodes ADD COLUMN collector_health_json TEXT NOT NULL DEFAULT '{}'")
        geo_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(geoip_cache)")}
        for name in ("country_en", "city_en"):
            if name not in geo_cols:
                self._conn.execute(f"ALTER TABLE geoip_cache ADD COLUMN {name} TEXT NOT NULL DEFAULT ''")
        event_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(events)")}
        with self.tx(immediate=True) as conn:
            for name, spec in (
                ("presence_state", "TEXT NOT NULL DEFAULT 'na'"),
                ("first_seen_at", "INTEGER"), ("first_raw_json", "TEXT"),
                ("finding_key", "TEXT"), ("reviewed_at", "INTEGER"),
                ("reopened", "INTEGER NOT NULL DEFAULT 0"),
                ("instance_ids", "BLOB NOT NULL DEFAULT X''"),
                ("instance_samples_json", "TEXT NOT NULL DEFAULT '[]'"),
            ):
                if name not in event_cols:
                    conn.execute(f"ALTER TABLE events ADD COLUMN {name} {spec}")
            if "presence_state" not in event_cols:
                # Old rows contain the latest sample only. Leave both first_* fields NULL.
                for row in conn.execute("""SELECT id,rule_id,target,summary,raw_json FROM events
                        WHERE rule_id IN ('PROC-301','PROC-302','DOCK-501','NODE-902')"""):
                    raw = _safe_json_loads(row["raw_json"], {})
                    raw = redact_fields(raw) if isinstance(raw, dict) else {}
                    key = finding_key(row["rule_id"], row["target"], raw)
                    gone = (raw.get("target_gone_at_ingest") or raw.get("recovered")
                            or "[已自动复核恢复]" in row["summary"] or "[节点已恢复上线]" in row["summary"])
                    conn.execute("UPDATE events SET presence_state=?, finding_key=? WHERE id=?",
                                 ("gone" if gone else "unknown", key, row["id"]))
            conn.execute("""CREATE INDEX IF NOT EXISTS idx_events_finding
                            ON events(node_id,rule_id,finding_key,id DESC)""")
            conn.execute("""CREATE INDEX IF NOT EXISTS idx_events_status_ts
                            ON events(status, ts DESC, id DESC)""")
        traffic_cols = (
            ("traffic_sample_ts", "INTEGER NOT NULL DEFAULT 0"),
            ("traffic_sample_rx", "INTEGER NOT NULL DEFAULT -1"),
            ("traffic_sample_tx", "INTEGER NOT NULL DEFAULT -1"),
            ("traffic_sample_iface", "TEXT NOT NULL DEFAULT ''"),
            ("traffic_sample_boot_id", "TEXT NOT NULL DEFAULT ''"),
            ("traffic_quota_gb", "REAL NOT NULL DEFAULT 0"),
            ("traffic_mode", "TEXT NOT NULL DEFAULT 'both'"),
            ("traffic_reset_day", "INTEGER NOT NULL DEFAULT 1"),
            ("traffic_period_key", "TEXT NOT NULL DEFAULT ''"),
            ("traffic_rx_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("traffic_tx_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("traffic_offset_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("traffic_last_raw_rx", "INTEGER NOT NULL DEFAULT -1"),
            ("traffic_last_raw_tx", "INTEGER NOT NULL DEFAULT -1"),
            ("traffic_last_iface", "TEXT NOT NULL DEFAULT ''"),
            ("traffic_last_boot_id", "TEXT NOT NULL DEFAULT ''"),
            ("traffic_alert_level", "INTEGER NOT NULL DEFAULT 0"),
            ("traffic_daily_alert_day", "TEXT NOT NULL DEFAULT ''"),
        )
        for col_name, col_def in traffic_cols:
            if col_name not in node_cols:
                self._conn.execute(f"ALTER TABLE nodes ADD COLUMN {col_name} {col_def}")
        traffic_5m_cols = {
            r["name"] for r in self._conn.execute("PRAGMA table_info(node_traffic_5m)").fetchall()
        }
        for col_name in ("peak_rx_bps", "peak_tx_bps"):
            if col_name not in traffic_5m_cols:
                self._conn.execute(f"ALTER TABLE node_traffic_5m ADD COLUMN {col_name} INTEGER NOT NULL DEFAULT 0")

        max_row = self._conn.execute("SELECT COALESCE(MAX(sort_order), 0) AS m FROM nodes").fetchone()
        next_order = int(max_row["m"]) if max_row and max_row["m"] is not None else 0
        unset_rows = self._conn.execute(
            "SELECT id FROM nodes WHERE sort_order <= 0 ORDER BY created_at ASC, rowid ASC"
        ).fetchall()
        for r in unset_rows:
            next_order += 1
            self._conn.execute("UPDATE nodes SET sort_order = ? WHERE id = ?", (next_order, r["id"]))

        # Archive legacy SVC-501 open events so they no longer clutter pending high-risk review
        self._conn.execute(
            "UPDATE events SET status = 'resolved' WHERE rule_id = 'SVC-501' AND status = 'open'"
        )
        # Downgrade legacy normal container-appear DOCK-502 events to info
        self._conn.execute(
            "UPDATE events SET severity = 'info', status = 'resolved' WHERE rule_id = 'DOCK-502' AND title LIKE '新容器出现:%' AND severity = 'medium'"
        )
        self._conn.commit()
        with self.tx(immediate=True) as conn:
            key = "migration_v201_perimeter_resolve"
            if not conn.execute("SELECT 1 FROM settings WHERE key = ?", (key,)).fetchone():
                rules = sorted(AUTO_RESOLVED_PERIMETER_RULES)
                markers = ",".join("?" for _ in rules)
                rows = conn.execute(
                    f"""SELECT id, rule_id, raw_json FROM events WHERE rule_id IN ({markers})
                        AND status = 'open' AND severity IN ('info', 'medium')""", rules,
                ).fetchall()
                conn.executemany(
                    "UPDATE events SET status = 'resolved' WHERE id = ?",
                    ((r["id"],) for r in rows
                     if r["rule_id"] != "WEB-401" or not web_probe_succeeded(_safe_json_loads(r["raw_json"], {}))),
                )
                conn.execute("INSERT INTO settings VALUES (?, '1', ?)", (key, int(time.time())))

    @contextmanager
    def active(self, stop: threading.Event, *, lock: bool = True) -> Iterator[bool]:
        """Gate DB work against shutdown; lock=False is safe for memory-only reads."""
        if lock:
            with self._lock:
                yield not stop.is_set()
        else:
            yield not stop.is_set()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def tx(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        with self._lock:
            # Composite writes reuse the outer transaction and leave its commit to the caller.
            if self._conn.in_transaction:
                yield self._conn
                return
            try:
                self._conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
                yield self._conn
                self._conn.commit()
                if self._tx_events_dirty:
                    self._event_version += 1
                if self._tx_pending_ui_lang is not None:
                    self._ui_lang_cache = self._tx_pending_ui_lang
                callbacks = self._after_commit
            except BaseException:
                self._conn.rollback()
                raise
            finally:
                self._tx_events_dirty = False
                self._tx_pending_ui_lang = None
                if self._ui_lang_tx_owner == threading.get_ident():
                    self._ui_lang_tx_owner = None
                self._after_commit = []
        for callback in callbacks:
            callback()

    def _mark_events_changed(self) -> None:
        if not self._conn.in_transaction:
            raise RuntimeError("_mark_events_changed requires a transaction")
        self._tx_events_dirty = True

    def after_commit(self, callback) -> None:
        """Called inside tx(); nested writes share the outermost commit."""
        if not self._conn.in_transaction:
            raise RuntimeError("after_commit requires a transaction")
        self._after_commit.append(callback)

    # --- Users & Sessions ---

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            return dict(row) if row else None

    def set_pending_user_totp(self, user_id: int, secret: str, auth_version: int, setup_token_hash: str) -> bool:
        with self.tx() as conn:
            cur = conn.execute(
                """UPDATE users SET totp_secret = ?, totp_setup_token_hash = ?, updated_at = ?
                   WHERE id = ? AND totp_enabled = 0 AND auth_version = ?""",
                (secret, setup_token_hash, int(time.time()), user_id, auth_version),
            )
            return cur.rowcount > 0

    def set_user_totp(
        self, user_id: int, secret: str, enabled: bool, *,
        auth_version: Optional[int] = None, expected_secret: Optional[str] = None,
        expected_setup_token_hash: Optional[str] = None,
        recovery_code_hashes: Optional[List[str]] = None, matched_step: int = -1,
    ) -> bool:
        now = int(time.time())
        with self.tx(immediate=True) as conn:
            cur = conn.execute(
                """UPDATE users
                   SET totp_secret = ?, totp_enabled = ?, totp_last_step = ?, totp_setup_token_hash = '',
                       updated_at = ?, auth_version = auth_version + 1
                   WHERE id = ? AND auth_version = COALESCE(?, auth_version)
                     AND totp_secret = COALESCE(?, totp_secret)
                     AND (? IS NULL OR (totp_setup_token_hash = ? AND updated_at > ?))""",
                (secret, int(enabled), matched_step if enabled else -1, now, user_id, auth_version, expected_secret,
                 expected_setup_token_hash, expected_setup_token_hash, now - TOTP_SETUP_TTL),
            )
            if not cur.rowcount:
                return False
            conn.execute("DELETE FROM totp_recovery_codes WHERE user_id = ?", (user_id,))
            if enabled and recovery_code_hashes:
                conn.executemany(
                    "INSERT INTO totp_recovery_codes(user_id, code_hash, is_emergency, created_at) VALUES (?, ?, 0, ?)",
                    [(user_id, h, now) for h in recovery_code_hashes],
                )
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            return True

    def replace_recovery_codes(self, user_id: int, code_hashes: List[str], *, auth_version: Optional[int] = None) -> bool:
        now = int(time.time())
        with self.tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT id FROM users WHERE id = ? AND totp_enabled = 1 AND auth_version = COALESCE(?, auth_version)",
                (user_id, auth_version),
            ).fetchone()
            if not row:
                return False
            conn.execute("DELETE FROM totp_recovery_codes WHERE user_id = ?", (user_id,))
            conn.executemany(
                "INSERT INTO totp_recovery_codes(user_id, code_hash, is_emergency, created_at) VALUES (?, ?, 0, ?)",
                [(user_id, h, now) for h in code_hashes],
            )
            return True

    def disable_user_totp_with_step(
        self, user_id: int, *, auth_version: int, matched_step: int,
    ) -> str:
        """Atomically consume TOTP step and disable 2FA. Returns 'ok', 'replay', or 'conflict'."""
        now = int(time.time())
        with self.tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT totp_enabled, auth_version, totp_last_step FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            if not row or not row["totp_enabled"] or int(row["auth_version"]) != int(auth_version):
                return "conflict"
            if int(row["totp_last_step"]) >= matched_step:
                return "replay"
            cur = conn.execute(
                """UPDATE users
                   SET totp_secret = '', totp_enabled = 0, totp_last_step = -1, totp_setup_token_hash = '',
                       updated_at = ?, auth_version = auth_version + 1
                   WHERE id = ? AND totp_enabled = 1 AND auth_version = ? AND totp_last_step < ?""",
                (now, user_id, auth_version, matched_step),
            )
            if not cur.rowcount:
                return "conflict"
            conn.execute("DELETE FROM totp_recovery_codes WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            return "ok"

    def replace_recovery_codes_with_totp(
        self, user_id: int, code_hashes: List[str], *, auth_version: int, matched_step: int,
    ) -> str:
        """Atomically consume TOTP step and replace recovery codes. Returns 'ok', 'replay', or 'conflict'."""
        now = int(time.time())
        with self.tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT totp_enabled, auth_version, totp_last_step FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            if not row or not row["totp_enabled"] or int(row["auth_version"]) != int(auth_version):
                return "conflict"
            if int(row["totp_last_step"]) >= matched_step:
                return "replay"
            cur = conn.execute(
                """UPDATE users
                   SET totp_last_step = ?, updated_at = ?
                   WHERE id = ? AND totp_enabled = 1 AND auth_version = ? AND totp_last_step < ?""",
                (matched_step, now, user_id, auth_version, matched_step),
            )
            if not cur.rowcount:
                return "conflict"
            conn.execute("DELETE FROM totp_recovery_codes WHERE user_id = ?", (user_id,))
            conn.executemany(
                "INSERT INTO totp_recovery_codes(user_id, code_hash, is_emergency, created_at) VALUES (?, ?, 0, ?)",
                [(user_id, h, now) for h in code_hashes],
            )
            return "ok"

    def issue_emergency_recovery_code(self, user_id: int, code_hash: str) -> bool:
        """Insert a single-use emergency recovery code and revoke all existing sessions without disabling 2FA."""
        now = int(time.time())
        with self.tx(immediate=True) as conn:
            cur = conn.execute(
                "UPDATE users SET updated_at = ?, auth_version = auth_version + 1 WHERE id = ? AND totp_enabled = 1",
                (now, user_id),
            )
            if not cur.rowcount:
                return False
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            conn.execute(
                "INSERT INTO totp_recovery_codes(user_id, code_hash, is_emergency, created_at) VALUES (?, ?, 1, ?)",
                (user_id, code_hash, now),
            )
            return True

    def has_unused_recovery_code(self, user_id: int, code_hash: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM totp_recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL LIMIT 1",
                (user_id, code_hash),
            ).fetchone()
            return row is not None

    def consume_recovery_code(self, user_id: int, code_hash: str) -> bool:
        now = int(time.time())
        with self.tx(immediate=True) as conn:
            cur = conn.execute(
                "UPDATE totp_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
                (now, user_id, code_hash),
            )
            return cur.rowcount == 1

    def count_unused_recovery_codes(self, user_id: int) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS c FROM totp_recovery_codes WHERE user_id = ? AND used_at IS NULL",
                (user_id,),
            ).fetchone()
            return int(row["c"]) if row else 0

    def set_session_pending_totp(self, token_hash: str, secret: str) -> bool:
        now = int(time.time())
        with self.tx() as conn:
            cur = conn.execute(
                "UPDATE sessions SET pending_totp_secret = ?, pending_totp_at = ? WHERE token_hash = ? AND via_recovery = 1 AND expires_at > ?",
                (secret, now, token_hash, now),
            )
            return cur.rowcount == 1

    def complete_recovery_totp_rebind(
        self, user_id: int, new_secret: str, new_code_hashes: List[str], *, auth_version: int,
        session_token_hash: Optional[str] = None, matched_step: int = -1,
        new_session: Optional[Tuple[str, str, str, int]] = None,
        username: str = "",
    ) -> bool:
        """Atomically replace TOTP secret, issue fresh recovery codes, bump auth_version, revoke old sessions, and optionally rotate to a new normal session."""
        now = int(time.time())
        with self.tx(immediate=True) as conn:
            if session_token_hash is not None:
                sess_ok = conn.execute(
                    """SELECT 1 FROM sessions
                       WHERE token_hash = ? AND user_id = ? AND via_recovery = 1
                         AND pending_totp_secret = ? AND expires_at > ?""",
                    (session_token_hash, user_id, new_secret, now),
                ).fetchone()
                if not sess_ok:
                    return False
            cur = conn.execute(
                """UPDATE users
                   SET totp_secret = ?, totp_enabled = 1, totp_last_step = ?, totp_setup_token_hash = '',
                       updated_at = ?, auth_version = auth_version + 1
                   WHERE id = ? AND totp_enabled = 1 AND auth_version = ?""",
                (new_secret, matched_step, now, user_id, auth_version),
            )
            if not cur.rowcount:
                return False
            conn.execute("DELETE FROM totp_recovery_codes WHERE user_id = ?", (user_id,))
            conn.executemany(
                "INSERT INTO totp_recovery_codes(user_id, code_hash, is_emergency, created_at) VALUES (?, ?, 0, ?)",
                [(user_id, h, now) for h in new_code_hashes],
            )
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            if new_session is not None:
                new_token_hash, ip, user_agent, expires_at = new_session
                conn.execute(
                    """INSERT INTO sessions(token_hash, user_id, ip, user_agent, created_at, expires_at, via_recovery)
                       VALUES (?, ?, ?, ?, ?, ?, 0)""",
                    (new_token_hash, user_id, str(ip or "")[:64], str(user_agent or "")[:256], now, expires_at),
                )
                self.record_login_attempt(str(ip or ""), True, username, str(user_agent or ""),
                                          "ok_recovery_rebind", account_id=user_id)
            return True

    def count_users(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
            return int(row["c"]) if row else 0

    def create_user(self, username: str, password_hash: str) -> int:
        now = int(time.time())
        with self.tx() as conn:
            cur = conn.execute(
                "INSERT INTO users(username, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?)",
                (username, password_hash, now, now),
            )
            return int(cur.lastrowid)

    def update_user_password(
        self, user_id: int, password_hash: str, *, auth_version: Optional[int] = None,
    ) -> bool:
        now = int(time.time())
        with self.tx() as conn:
            cur = conn.execute(
                """UPDATE users SET password_hash = ?, updated_at = ?, auth_version = auth_version + 1,
                                    totp_setup_token_hash = ''
                   WHERE id = ? AND auth_version = COALESCE(?, auth_version)""",
                (password_hash, now, user_id, auth_version),
            )
            if not cur.rowcount:
                return False
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            return True

    def upgrade_password_hash(self, user_id: int, old_hash: str, new_hash: str) -> None:
        """Store a stronger hash of the same password. Sessions stay valid; a concurrent change wins."""
        with self.tx() as conn:
            conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?",
                (new_hash, user_id, old_hash),
            )

    def create_session(
        self, token_hash: str, user_id: int, ip: str, user_agent: str,
        expires_at: int, *, auth_version: int, matched_step: Optional[int] = None,
        via_recovery: bool = False, recovery_code_hash: Optional[str] = None,
    ) -> bool:
        now = int(time.time())
        with self.tx() as conn:
            if matched_step is not None:
                consumed = conn.execute(
                    """UPDATE users SET totp_last_step = ?
                       WHERE id = ? AND auth_version = ? AND totp_enabled = 1 AND totp_last_step < ?""",
                    (matched_step, user_id, auth_version, matched_step),
                )
                if not consumed.rowcount:
                    return False
            if via_recovery:
                if not recovery_code_hash:
                    return False
                cur = conn.execute(
                    """INSERT INTO sessions(token_hash, user_id, ip, user_agent, created_at, expires_at, via_recovery)
                       SELECT ?, id, ?, ?, ?, ?, 1 FROM users
                       WHERE id = ? AND auth_version = ? AND totp_enabled = 1
                         AND EXISTS (
                             SELECT 1 FROM totp_recovery_codes
                             WHERE user_id = ? AND code_hash = ? AND used_at IS NULL
                         )""",
                    (token_hash, ip[:64], user_agent[:256], now, expires_at,
                     user_id, auth_version, user_id, recovery_code_hash),
                )
                if cur.rowcount <= 0:
                    return False
                consumed_rc = conn.execute(
                    "UPDATE totp_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
                    (now, user_id, recovery_code_hash),
                )
                if consumed_rc.rowcount != 1:
                    raise RuntimeError("Recovery code consumption failed after session insert")
                return True
            expected_totp_enabled = 1 if matched_step is not None else 0
            cur = conn.execute(
                """INSERT INTO sessions(token_hash, user_id, ip, user_agent, created_at, expires_at, via_recovery)
                   SELECT ?, id, ?, ?, ?, ?, 0 FROM users WHERE id = ? AND auth_version = ? AND totp_enabled = ?""",
                (token_hash, ip[:64], user_agent[:256], now, expires_at,
                 user_id, auth_version, expected_totp_enabled),
            )
            return cur.rowcount > 0

    def get_session_user(self, token_hash: str) -> Optional[Dict[str, Any]]:
        now = int(time.time())
        with self._lock:
            row = self._conn.execute(
                """
                SELECT s.id AS session_id, s.expires_at, s.via_recovery, s.pending_totp_secret, s.pending_totp_at,
                       u.id AS user_id, u.username, u.auth_version
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ? AND s.expires_at > ?
                """,
                (token_hash, now),
            ).fetchone()
            if not row:
                return None
            res = dict(row)
            res["via_recovery"] = bool(res.get("via_recovery"))
            return res

    def delete_session(self, token_hash: str) -> None:
        with self.tx() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            conn.execute("DELETE FROM guest_sessions WHERE token_hash = ?", (token_hash,))

    def record_login_attempt(
        self,
        ip: str,
        success: bool,
        username: str = "",
        user_agent: str = "",
        reason: str = "",
        *,
        account_id: Optional[int] = None,
    ) -> None:
        now = int(time.time())
        clean_user = str(username or "").strip()[:80]
        norm_user = normalize_login_username(username)
        with self.tx() as conn:
            conn.execute(
                """INSERT INTO login_attempts(ip, ts, success, username, username_norm, user_agent, reason, account_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (ip[:64], now, int(success), clean_user, norm_user, user_agent[:256], reason[:64], account_id),
            )

            if success:
                conn.execute("INSERT OR IGNORE INTO settings(key,value,updated_at) VALUES ('admin_login_seen','1',?)",
                             (now,))
                conn.execute("""INSERT INTO known_login_ips(ip,last_seen) VALUES (?,?)
                                ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen""", (ip[:64], now))

    def has_prior_successful_login(self, ip: str) -> Tuple[bool, bool]:
        """Return (any_prior_success, this_ip_seen_before) before recording current login."""
        with self._lock:
            any_row = self._conn.execute(
                "SELECT 1 FROM settings WHERE key='admin_login_seen'"
            ).fetchone()
            return bool(any_row), self.has_successful_login_from_ip(ip)

    def has_successful_login_from_ip(self, ip: str) -> bool:
        """Return True if this IP has previously completed a successful login."""
        clean_ip = str(ip or "").strip()[:64]
        if not clean_ip:
            return False
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM known_login_ips WHERE ip = ? AND last_seen >= ?",
                (clean_ip, int(time.time()) - KNOWN_IP_SECONDS),
            ).fetchone()
            return row is not None

    def list_login_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        limit = max(1, min(200, int(limit)))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT l.id, l.ip, l.ts, l.success, l.username, l.user_agent, l.reason,
                       g.country_code, g.country_name, g.city, g.country_en, g.city_en, g.asn, g.org, g.is_private
                FROM login_attempts l
                LEFT JOIN geoip_cache g ON g.ip = l.ip
                ORDER BY l.ts DESC, l.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                geo = None
                if r["ip"] and r["country_name"] is not None:
                    geo = _geo_fields(r)
                out.append({
                    "id": int(r["id"]),
                    "ip": r["ip"],
                    "ts": int(r["ts"]),
                    "success": bool(r["success"]),
                    "username": r["username"] or "",
                    "user_agent": r["user_agent"] or "",
                    "reason": (
                        "recovery_auth_failed" if (r["reason"] or "").startswith("rc_fail:")
                        else "rebind_bad_password" if (r["reason"] or "").startswith("rebind_fail:")
                        else r["reason"] or ""
                    ),
                    "geo": geo,
                })
            return out

    def _username_reset_id(self, norm_username: str) -> int:
        if not norm_username:
            return 0
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(id), 0) AS m FROM login_attempts WHERE username_norm = ? AND success = 1",
                (norm_username,),
            ).fetchone()
            reset_id = int(row["m"]) if row and row["m"] is not None else 0
            urows = self._conn.execute(
                "SELECT username, username_lock_reset_id FROM users WHERE username_lock_reset_id > 0",
            ).fetchall()
            for ur in urows:
                if normalize_login_username(ur["username"]) == norm_username:
                    reset_id = max(reset_id, int(ur["username_lock_reset_id"]))
            return reset_id

    def _login_attempts_high_water(self, conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT COALESCE(MAX(id), 0) AS m FROM login_attempts").fetchone()
        high = int(row["m"]) if row and row["m"] is not None else 0
        try:
            seq_row = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'login_attempts'").fetchone()
            if seq_row and seq_row["seq"] is not None:
                high = max(high, int(seq_row["seq"]))
        except sqlite3.OperationalError:
            pass
        return high

    def _global_reset_id(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM settings WHERE key = 'login_global_reset_id'"
            ).fetchone()
        if not row or row["value"] is None:
            return 0
        try:
            return max(0, int(str(row["value"]).strip() or "0"))
        except ValueError:
            return 0

    def unlock_username(self, username: str, *, window_seconds: int = 360) -> int:
        """Advance username-bucket watermark without deleting audit rows or affecting IP/global buckets."""
        user = self.get_user_by_username(username.strip())
        if not user:
            raise ValueError(f"用户不存在: {username}")
        norm = normalize_login_username(user["username"])
        now = int(time.time())
        with self.tx(immediate=True) as conn:
            reset_id = self._username_reset_id(norm)
            cleared = int(conn.execute(
                """SELECT COUNT(*) FROM login_attempts
                   WHERE success = 0 AND username_norm = ? AND id > ? AND ts > ?""",
                (norm, reset_id, now - window_seconds),
            ).fetchone()[0])
            max_id = self._login_attempts_high_water(conn)
            conn.execute(
                "UPDATE users SET username_lock_reset_id = MAX(username_lock_reset_id, ?) WHERE id = ?",
                (max_id, user["id"]),
            )
            self.insert_event(
                node_id="hub", node_name="SecWatch Hub", rule_id="HUB-900", ts=now,
                severity="info", category="hub",
                title=f"宿主机 CLI 解锁账号: {user['username']}",
                summary=f"通过宿主机 CLI 重置账号 {user['username']} 的登录失败计数水位（清除活跃计数 {cleared} 条）",
                src_ip="", target="/api/auth/login", count=1, status="resolved", whitelisted=0,
                raw={"action": "unlock_username", "username": user["username"], "cleared": cleared},
            )
            return cleared

    def unlock_global(self, *, window_seconds: int = 60) -> int:
        """Advance global login-failure watermark monotonically without deleting audit rows or affecting IP buckets."""
        now = int(time.time())
        with self.tx(immediate=True) as conn:
            old_reset = self._global_reset_id()
            cleared = int(conn.execute(
                """SELECT COUNT(*) FROM login_attempts
                   WHERE success = 0 AND id > ? AND ts >= ?""",
                (old_reset, now - window_seconds + 1),
            ).fetchone()[0])
            new_reset = max(old_reset, self._login_attempts_high_water(conn))
            conn.execute(
                """INSERT INTO settings(key, value, updated_at) VALUES ('login_global_reset_id', ?, ?)
                   ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at""",
                (str(new_reset), now),
            )
            self.insert_event(
                node_id="hub", node_name="SecWatch Hub", rule_id="HUB-900", ts=now,
                severity="info", category="hub",
                title="宿主机 CLI 重置全局登录限流",
                summary=f"通过宿主机 CLI 重置全局登录失败计数水位（清除活跃计数 {cleared} 条）",
                src_ip="", target="/api/auth/login", count=1, status="resolved", whitelisted=0,
                raw={"action": "unlock_global", "cleared": cleared, "reset_id": new_reset},
            )
            return cleared

    def failure_deadline(self, field: str, value: Any, limit: int, window: int, duration: int, now: int) -> int:
        # The Nth failure starts a fixed lock, even if the first sample ages out meanwhile.
        if field not in ("ip", "account_id", "username_norm") or limit <= 0:
            return 0
        with self._lock:
            if field == "username_norm":
                reset_id = self._username_reset_id(str(value))
                first, last, count = self._conn.execute(
                    """SELECT MIN(ts), MAX(ts), COUNT(*) FROM (
                        SELECT ts FROM login_attempts WHERE success = 0 AND username_norm = ? AND id > ? AND ts > ?
                        ORDER BY ts DESC LIMIT ?)""",
                    (value, reset_id, now - window - duration, limit),
                ).fetchone()
            else:
                first, last, count = self._conn.execute(
                    f"""SELECT MIN(ts), MAX(ts), COUNT(*) FROM (
                        SELECT ts FROM login_attempts WHERE success = 0 AND {field} = ? AND ts > ?
                        ORDER BY ts DESC LIMIT ?)""",
                    (value, now - window - duration, limit),
                ).fetchone()
        return last + duration if count == limit and last - first < window else 0

    @staticmethod
    def _unpack_challenge_bucket(raw: Any, cutoff: int) -> Tuple[List[int], int]:
        if isinstance(raw, list) and len(raw) == 2 and isinstance(raw[0], list) and isinstance(raw[1], int):
            return [t for t in raw[0] if t > cutoff], max(0, raw[1])
        if isinstance(raw, list):
            return [t for t in raw if isinstance(t, int) and t > cutoff], 0
        return [], 0

    @staticmethod
    def _evict_challenge_store(store: OrderedDict, max_keys: int = 256) -> None:
        if len(store) <= max_keys:
            return
        for k in list(store.keys()):
            if len(store) <= max_keys:
                break
            entry = store.get(k)
            inflight = entry[1] if isinstance(entry, list) and len(entry) == 2 and isinstance(entry[1], int) else 0
            if inflight == 0:
                store.pop(k, None)

    def reserve_totp_challenge(
        self, ip: str, username: str, now: int, *,
        window: int = 60, ip_limit: int = 10, user_limit: int = 20,
    ) -> Tuple[int, Optional[Tuple[Tuple[str, str], str]]]:
        """Atomically reserve one slot for an uncompleted empty-TOTP challenge across concurrent requests."""
        ip_key = (str(ip or "").strip()[:64], normalize_login_username(username))
        user_key = ip_key[1]
        if not user_key:
            return 0, None
        cutoff = now - window
        with self._totp_challenge_lock:
            retry = 0
            for store, key, limit in (
                (self._totp_challenge_ip, ip_key, ip_limit),
                (self._totp_challenge_user, user_key, user_limit),
            ):
                if limit <= 0:
                    continue
                kept, inflight = self._unpack_challenge_bucket(store.get(key), cutoff)
                if kept or inflight:
                    store[key] = [kept, inflight]
                    store.move_to_end(key)
                else:
                    store.pop(key, None)
                if len(kept) + inflight >= limit:
                    if len(kept) >= limit:
                        retry = max(retry, kept[-limit] + window - now)
                    else:
                        retry = max(retry, 1)
            if retry > 0:
                return retry, None
            for store, key in ((self._totp_challenge_ip, ip_key), (self._totp_challenge_user, user_key)):
                kept, inflight = self._unpack_challenge_bucket(store.get(key), cutoff)
                store[key] = [kept, inflight + 1]
                store.move_to_end(key)
                self._evict_challenge_store(store)
            return 0, (ip_key, user_key)

    def finish_totp_challenge(
        self, reservation: Optional[Tuple[Tuple[str, str], str]], *,
        commit: bool, now: int, window: int = 60,
    ) -> None:
        """Release an in-flight challenge slot and optionally record a completed challenge timestamp."""
        if reservation is None:
            return
        ip_key, user_key = reservation
        cutoff = now - window
        with self._totp_challenge_lock:
            for store, key in ((self._totp_challenge_ip, ip_key), (self._totp_challenge_user, user_key)):
                kept, inflight = self._unpack_challenge_bucket(store.get(key), cutoff)
                new_inflight = max(0, inflight - 1)
                if commit:
                    kept.append(now)
                    kept = kept[-64:]
                if kept or new_inflight:
                    store[key] = [kept, new_inflight]
                    store.move_to_end(key)
                    self._evict_challenge_store(store)
                else:
                    store.pop(key, None)

    def totp_challenge_retry_after(
        self, ip: str, username: str, now: int, *,
        window: int = 60, ip_limit: int = 10, user_limit: int = 20,
    ) -> int:
        """Bounded in-memory limiter for uncompleted empty-TOTP 2FA challenges."""
        ip_key = (str(ip or "").strip()[:64], normalize_login_username(username))
        user_key = ip_key[1]
        if not user_key:
            return 0
        cutoff = now - window
        with self._totp_challenge_lock:
            retry = 0
            for store, key, limit in (
                (self._totp_challenge_ip, ip_key, ip_limit),
                (self._totp_challenge_user, user_key, user_limit),
            ):
                if limit <= 0:
                    continue
                kept, inflight = self._unpack_challenge_bucket(store.get(key), cutoff)
                if kept or inflight:
                    store[key] = [kept, inflight]
                    store.move_to_end(key)
                    if len(kept) + inflight >= limit:
                        retry = max(retry, (kept[-limit] + window - now) if len(kept) >= limit else 1)
                else:
                    store.pop(key, None)
            return retry

    def record_totp_challenge(self, ip: str, username: str, now: int, *, window: int = 60) -> None:
        """Record one normal empty-TOTP challenge without polluting login_attempts."""
        ip_key = (str(ip or "").strip()[:64], normalize_login_username(username))
        user_key = ip_key[1]
        if not user_key:
            return
        cutoff = now - window
        with self._totp_challenge_lock:
            for store, key in ((self._totp_challenge_ip, ip_key), (self._totp_challenge_user, user_key)):
                kept, inflight = self._unpack_challenge_bucket(store.get(key), cutoff)
                kept.append(now)
                store[key] = [kept[-64:], inflight]
                store.move_to_end(key)
                self._evict_challenge_store(store)

    def clear_totp_challenge(self, ip: str, username: str) -> None:
        """Clear challenge timestamps after a legitimate login completes without losing active inflight counts."""
        ip_key = (str(ip or "").strip()[:64], normalize_login_username(username))
        user_key = ip_key[1]
        if not user_key:
            return
        with self._totp_challenge_lock:
            for store, key in ((self._totp_challenge_ip, ip_key), (self._totp_challenge_user, user_key)):
                entry = store.get(key)
                if isinstance(entry, list) and len(entry) == 2 and isinstance(entry[1], int) and entry[1] > 0:
                    store[key] = [[], entry[1]]
                else:
                    store.pop(key, None)

    def recovery_retry_after(self, user_id: int, reason: str, now: int) -> int:
        """Five wrong passwords per account or recovery code in 15 minutes."""
        with self._lock:
            retry = 0
            for where, value in (("account_id = ?", user_id), ("reason = ?", reason)):
                row = self._conn.execute(
                    f"""SELECT ts FROM login_attempts WHERE success = 0 AND ts > ?
                        AND reason GLOB 'rc_fail:*' AND {where}
                        ORDER BY ts DESC LIMIT 1 OFFSET 4""", (now - 900, value),
                ).fetchone()
                if row:
                    retry = max(retry, int(row["ts"]) + 900 - now)
            return retry

    def rebind_retry_after(
        self, user_id: int, session_reason: str, limit: int, window: int, duration: int, now: int,
    ) -> int:
        """Dedicated fixed-deadline failure budget for recovery-rebind password checks."""
        if limit <= 0:
            return 0
        with self._lock:
            retry = 0
            for where, value in (("account_id = ?", user_id), ("reason = ?", session_reason)):
                first, last, count = self._conn.execute(
                    f"""SELECT MIN(ts), MAX(ts), COUNT(*) FROM (
                        SELECT ts FROM login_attempts
                        WHERE success = 0 AND reason GLOB 'rebind_fail:*' AND {where} AND ts > ?
                        ORDER BY ts DESC LIMIT ?)""",
                    (value, now - window - duration, limit),
                ).fetchone()
                if count == limit and last - first < window and last + duration > now:
                    retry = max(retry, int(last) + duration - now)
            return retry

    def count_recent_login_failures(self, ip: str, since_ts: int, *, account_id: Optional[int] = None) -> int:
        field, value = ("ip", ip[:64]) if account_id is None else ("account_id", account_id)
        with self._lock:
            row = self._conn.execute(
                f"SELECT COUNT(*) AS c FROM login_attempts WHERE {field} = ? AND ts >= ? AND success = 0",
                (value, since_ts),
            ).fetchone()
            return int(row["c"]) if row else 0

    def last_login_failure_ts(self, ip: str, *, account_id: Optional[int] = None) -> int:
        field, value = ("ip", ip[:64]) if account_id is None else ("account_id", account_id)
        with self._lock:
            row = self._conn.execute(
                f"SELECT MAX(ts) AS m FROM login_attempts WHERE {field} = ? AND success = 0",
                (value,),
            ).fetchone()
            return int(row["m"]) if row and row["m"] is not None else 0

    def count_recent_username_failures(self, username: str, since_ts: int) -> int:
        norm = normalize_login_username(username)
        if not norm:
            return 0
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS c FROM login_attempts WHERE username_norm = ? AND ts >= ? AND success = 0",
                (norm, since_ts),
            ).fetchone()
            return int(row["c"]) if row else 0

    def last_username_failure_ts(self, username: str) -> int:
        norm = normalize_login_username(username)
        if not norm:
            return 0
        with self._lock:
            row = self._conn.execute(
                "SELECT MAX(ts) AS m FROM login_attempts WHERE username_norm = ? AND success = 0",
                (norm,),
            ).fetchone()
            return int(row["m"]) if row and row["m"] is not None else 0

    def count_recent_global_failures(self, since_ts: int) -> int:
        reset_id = self._global_reset_id()
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS c FROM login_attempts WHERE ts >= ? AND success = 0 AND id > ?",
                (since_ts, reset_id),
            ).fetchone()
            return int(row["c"]) if row else 0

    def nth_recent_global_failure_ts(self, since_ts: int, limit_n: int) -> int:
        offset = max(0, int(limit_n) - 1)
        reset_id = self._global_reset_id()
        with self._lock:
            row = self._conn.execute(
                "SELECT ts FROM login_attempts WHERE ts >= ? AND success = 0 AND id > ? ORDER BY ts DESC LIMIT 1 OFFSET ?",
                (since_ts, reset_id, offset),
            ).fetchone()
            return int(row["ts"]) if row and row["ts"] is not None else 0

    # --- Nodes ---

    def create_node(self, node_id: str, name: str, token_hash: str) -> Dict[str, Any]:
        now = int(time.time())
        with self.tx() as conn:
            row = conn.execute("SELECT COALESCE(MAX(sort_order), 0) AS m FROM nodes").fetchone()
            next_order = (int(row["m"]) if row and row["m"] is not None else 0) + 1
            conn.execute(
                "INSERT INTO nodes(id, name, token_hash, status, enabled, sort_order, created_at) VALUES (?, ?, ?, 'offline', 1, ?, ?)",
                (node_id, name[:80], token_hash, next_order, now),
            )
        node = self.get_node(node_id)
        assert node is not None
        return node

    def _today_totals(self, day, now, node_id=None):
        """One range scan for totals and both directions' best eligible buckets."""
        sums = ", ".join(f"MIN({MAX_SAFE_INTEGER}, SUM({c})) AS {c}" for c in TRAFFIC_COLUMNS)
        rate_expr = {d: f"MAX(peak_{d}_bps, {d}_bytes * 1.0 / NULLIF(covered_sec,0))" for d in ("rx", "tx")}
        ranks = ", ".join(
            f"ROW_NUMBER() OVER (PARTITION BY node_id ORDER BY eligible DESC, "
            f"{rate_expr[d]} DESC, bucket_ts) AS rank_{d}"
            for d in ("rx", "tx"))
        peaks = ", ".join(
            f"MAX(CASE WHEN eligible AND rank_{d}=1 THEN {expr} END) AS {d}_{key}"
            for d in ("rx", "tx")
            for key, expr in (("ts", "bucket_ts"), ("rate", rate_expr[d])))
        current = _bucket(now, day)
        params = [current, day["day_start_ts"], day["next_day_start_ts"]]
        where = ""
        if node_id is not None:
            where = "AND node_id=?"
            params.append(node_id)
        rows = self._conn.execute(f"""
            WITH buckets AS (
                SELECT *, (bucket_ts < ? AND covered_sec >= 240 AND quality_flags=0) AS eligible
                FROM node_traffic_5m WHERE bucket_ts >= ? AND bucket_ts < ? {where}
            ), ranked AS (SELECT *, {ranks} FROM buckets)
            SELECT node_id, {sums}, {peaks}, SUM(covered_sec) AS coverage,
                   SUM(CASE WHEN bucket_ts < ?1 THEN covered_sec ELSE 0 END) AS closed_coverage,
                   MAX(quality_flags) AS flags, MAX(quality_flags & {UNALLOCATED}) AS gap,
                   MAX(quality_flags & {ESTIMATED}) AS estimated
            FROM ranked GROUP BY node_id""", params)
        sample_where = " WHERE id=?" if node_id is not None else ""
        sample_params = [node_id] if node_id is not None else []
        sample_ts_by_node = {
            r["id"]: int(r["traffic_sample_ts"] or 0)
            for r in self._conn.execute(
                f"SELECT id, traffic_sample_ts FROM nodes{sample_where}", sample_params)
        }
        result = {}
        for r in rows:
            item = {k: r[k] for k in TRAFFIC_COLUMNS if k.startswith(("estimated_", "unallocated_"))}
            for d in ("rx", "tx"):
                item[d + "_bytes"] = min(MAX_SAFE_INTEGER, sum(r[prefix + d + "_bytes"]
                    for prefix in ("", "unallocated_", "estimated_")))
                item["peak_" + d] = (dict(bucket_ts=r[d + "_ts"], bytes_per_sec=r[d + "_rate"])
                                      if r[d + "_ts"] is not None else None)
            sample_ts = sample_ts_by_node.get(r["node_id"], 0)
            expected_closed = current - day["day_start_ts"]
            if (sample_ts > 0 and 0 <= now - sample_ts <= 60
                    and current - BUCKET_SECONDS <= sample_ts < current):
                # The just-ended bucket's tail awaits the next cross-boundary heartbeat.
                expected_closed = max(0, sample_ts - day["day_start_ts"])
            item.update(total_bytes=min(MAX_SAFE_INTEGER, item["rx_bytes"] + item["tx_bytes"]),
                        has_data=bool(r["coverage"] or r["estimated"] or r["gap"]),
                        estimated=bool(r["estimated"]),
                        incomplete=bool(r["flags"] or r["closed_coverage"] < expected_closed))
            result[r["node_id"]] = item
        return result

    @staticmethod
    def _today_fields(totals, mode):
        data = dict(rx_bytes=0, tx_bytes=0, total_bytes=0, has_data=False, estimated=False,
                    incomplete=True, peak_rx=None, peak_tx=None)
        if totals:
            data.update({key: totals[key] for key in data})
        data["used_bytes"] = min(MAX_SAFE_INTEGER, calc_traffic_used_bytes(
            data["rx_bytes"], data["tx_bytes"], 0, mode))
        return {"today_" + k: v for k, v in data.items()}

    def traffic_today(self, node_id=None):
        with self._lock:
            now = int(time.time())
            day = get_local_day_bounds(now)
            report = dict(**day, generated_at=now, bucket_seconds=BUCKET_SECONDS)
            if node_id is not None:
                node = self._conn.execute("SELECT name, metrics_json FROM nodes WHERE id=?",
                                          (node_id,)).fetchone()
                if not node:
                    return None
                return self._traffic_points(report, node_id, node)

            totals = self._today_totals(day, now)
            nodes = []
            for row in self._conn.execute("SELECT id, name, enabled, status FROM nodes"):
                item = dict(node_id=row["id"], name=row["name"], enabled=bool(row["enabled"]),
                            status=row["status"], total_bytes=0, has_data=False, estimated=False,
                            incomplete=True, peak_rx=None, peak_tx=None)
                item.update(dict.fromkeys(TRAFFIC_COLUMNS, 0))
                item.update(totals.get(row["id"], {}))
                nodes.append(item)
        nodes.sort(key=lambda n: (-n["total_bytes"], n["node_id"]))
        summary = {k: min(MAX_SAFE_INTEGER, sum(n[k] for n in nodes))
                   for k in ("rx_bytes", "tx_bytes", "total_bytes")}
        for kind in ("estimated", "unallocated"):
            summary[kind + "_bytes"] = min(MAX_SAFE_INTEGER, sum(
                n[kind + "_" + d + "_bytes"] for n in nodes for d in ("rx", "tx")))
        summary["incomplete_nodes"] = sum(n["incomplete"] for n in nodes if n["enabled"])
        peaks = {}
        for d in ("rx", "tx"):
            candidates = (dict(node_id=n["node_id"], name=n["name"], **n["peak_" + d])
                          for n in nodes if n["peak_" + d])
            peaks[d] = min(candidates, default=None,
                           key=lambda x: (-x["bytes_per_sec"], x["bucket_ts"], x["node_id"]))
        # A peak may have preceded a daylight saving transition today.
        report["offset_overrides"] = {
            p["bucket_ts"]: time.localtime(p["bucket_ts"]).tm_gmtoff for p in peaks.values() if p
        }
        return dict(report, summary=summary, peaks=peaks, nodes=nodes)

    def _traffic_points(self, report, node_id, node):
        now, start = report["generated_at"], report["day_start_ts"]
        rows = {r["bucket_ts"]: r for r in self._conn.execute(
            """SELECT * FROM node_traffic_5m WHERE node_id=? AND bucket_ts>=? AND bucket_ts<?
               ORDER BY bucket_ts""", (node_id, start, report["next_day_start_ts"]))}
        points = []
        started = _traffic_start(node["metrics_json"], start, now)
        offsets = {}
        for ts in range(start, _bucket(now, report) + 1, BUCKET_SECONDS):
            row = rows.get(ts)
            sec = row["covered_sec"] if row else 0
            flags = row["quality_flags"] if row else 0
            quality = ("discontinuous" if flags & DISCONTINUITY else
                       "estimated" if flags & ESTIMATED else "unallocated" if flags & UNALLOCATED else
                       "missing" if not sec else "partial" if sec < 240 or ts + BUCKET_SECONDS > now else "ok")
            point = dict(ts=ts, covered_sec=sec, quality=quality)
            for d in ("rx", "tx"):
                value = row[d + "_bytes"] if sec else None
                avg_rate = value / sec if sec else None
                peak_val = row["peak_" + d + "_bps"] if sec else None
                point[d + "_bytes"] = value
                point[d + "_bytes_per_sec"] = avg_rate
                point[d + "_peak_bps"] = max(peak_val, avg_rate) if sec else None
            points.append(point)
            offset = time.localtime(ts).tm_gmtoff
            if offset != report["tz_offset_sec"]:
                offsets[ts] = offset
            if sec and (started is None or ts < _bucket(started, report)):
                started = ts
        for key in TRAFFIC_COLUMNS[2:]:
            report[key] = min(MAX_SAFE_INTEGER, sum(r[key] for r in rows.values()))
        return dict(report, node_id=node_id, name=node["name"], points=points,
                    started_at=started, offset_overrides=offsets)

    def get_node(self, node_id: str, mask_ip: bool = False) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()
            if not row:
                return None
            now = int(time.time())
            views, _ = self._load_collector_issue_views(self._conn, now)
            totals = self._today_totals(get_local_day_bounds(now), now, node_id)
            return self._serialize_node(
                row, mask_ip=mask_ip, today=totals.get(node_id), issue_views=views, now=now,
            )

    def get_node_by_token_hash(self, token_hash: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM nodes WHERE token_hash = ?", (token_hash,)).fetchone()
            return self._serialize_node(row) if row else None

    def list_nodes(
        self,
        mask_ip: bool = False,
        *,
        guest: bool = False,
        open_counts: Optional[Dict[str, int]] = None,
    ) -> List[Dict[str, Any]]:
        now = int(time.time())
        with self._lock:
            rows = self._conn.execute("SELECT * FROM nodes ORDER BY sort_order ASC, created_at ASC, rowid ASC").fetchall()
            if open_counts is None:
                open_counts = {
                    r["node_id"]: int(r["c"])
                    for r in self._conn.execute(
                        f"""SELECT node_id, COUNT(*) AS c FROM events WHERE status = 'open'
                            AND severity IN ('critical', 'high') {_guest_filter(guest)} GROUP BY node_id"""
                    ).fetchall()
                }
            views, _ = self._load_collector_issue_views(self._conn, now)
            totals = self._today_totals(get_local_day_bounds(now), now)
        result = []
        for idx, row in enumerate(rows, start=1):
            item = self._serialize_node(
                row, mask_ip=mask_ip, today=totals.get(row["id"]), issue_views=views, now=now,
            )
            item["seq"] = idx
            item["open_high_count"] = open_counts.get(item["id"], 0)
            result.append(item)
        return result

    def update_node_token(self, node_id: str, token_hash: str) -> Optional[Dict[str, int]]:
        with self.tx() as conn:
            row = conn.execute(
                "UPDATE nodes SET token_hash = ? WHERE id = ? RETURNING last_seen_at", (token_hash, node_id),
            ).fetchone()
            return dict(row) if row else None

    def update_node_meta(self, node_id: str, name: Optional[str] = None, enabled: Optional[bool] = None) -> bool:
        fields: List[str] = []
        params: List[Any] = []
        if name is not None:
            fields.append("name = ?")
            params.append(name[:80])
        if enabled is not None:
            fields.append("enabled = ?")
            params.append(1 if enabled else 0)
        if not fields:
            return False
        params.append(node_id)
        with self.tx() as conn:
            cur = conn.execute(f"UPDATE nodes SET {', '.join(fields)} WHERE id = ?", params)
            return cur.rowcount > 0

    def reorder_nodes(self, node_ids: List[str]) -> bool:
        """Persist custom node display order; unmentioned existing nodes are preserved at the end."""
        deduped: List[str] = []
        seen = set()
        for raw_id in node_ids:
            nid = str(raw_id or "").strip()
            if nid and nid not in seen:
                seen.add(nid)
                deduped.append(nid)
        if not deduped:
            return False
        with self.tx() as conn:
            existing_rows = conn.execute(
                "SELECT id FROM nodes ORDER BY sort_order ASC, created_at ASC, rowid ASC"
            ).fetchall()
            existing_ids = [str(r["id"]) for r in existing_rows]
            existing_set = set(existing_ids)
            ordered = [nid for nid in deduped if nid in existing_set]
            if not ordered:
                return False
            ordered_set = set(ordered)
            for nid in existing_ids:
                if nid not in ordered_set:
                    ordered.append(nid)
            conn.executemany(
                "UPDATE nodes SET sort_order = ? WHERE id = ?",
                [(idx, nid) for idx, nid in enumerate(ordered, start=1)],
            )
            return True

    def delete_node(self, node_id: str) -> bool:
        with self.tx() as conn:
            conn.execute("DELETE FROM node_traffic_5m WHERE node_id = ?", (node_id,))
            cur = conn.execute("DELETE FROM nodes WHERE id = ?", (node_id,))
            deleted = cur.rowcount > 0
        return deleted

    def record_node_heartbeat(
        self,
        node_id: str,
        os_info: str,
        ip: str,
        metrics: Dict[str, Any],
        collectors: List[str],
        listening_ports: List[Dict[str, Any]],
        service_clients: List[Dict[str, Any]],
        agent_version: str = "",
        now_ts: Optional[int] = None,
        *,
        token_hash: Optional[str] = None,
    ) -> Optional[Tuple[bool, str, Optional[Dict[str, Any]]]]:
        """Update node state and cross-reboot traffic counters on ingest."""
        traffic_alert: Optional[Dict[str, Any]] = None
        with self.tx(immediate=True) as conn:
            now = int(now_ts) if now_ts is not None else int(time.time())
            row = conn.execute(
                """
                SELECT name, status, offline_alerted, last_seen_at,
                       traffic_quota_gb, traffic_mode, traffic_reset_day, traffic_period_key,
                       traffic_rx_bytes, traffic_tx_bytes, traffic_offset_bytes,
                       traffic_last_raw_rx, traffic_last_raw_tx, traffic_last_iface,
                       metrics_json, traffic_sample_ts, traffic_sample_rx, traffic_sample_tx,
                       traffic_sample_iface, traffic_sample_boot_id,
                       traffic_last_boot_id, traffic_alert_level, token_hash, enabled
                FROM nodes WHERE id = ?
                """,
                (node_id,),
            ).fetchone()
            if token_hash is not None and (
                not row or row["token_hash"] != token_hash or row["enabled"] != 1
            ):
                return None
            if row and now < row["last_seen_at"]:
                return False, row["name"], None
            was_offline = bool(row and row["status"] == "offline" and row["offline_alerted"] == 1)
            node_name = row["name"] if row else node_id

            quota_gb = float(row["traffic_quota_gb"]) if row else 0.0
            mode = str(row["traffic_mode"] or "both") if row else "both"
            reset_day = int(row["traffic_reset_day"] or 1) if row else 1
            period_key = str(row["traffic_period_key"] or "") if row else ""
            rx_total = int(row["traffic_rx_bytes"] or 0) if row else 0
            tx_total = int(row["traffic_tx_bytes"] or 0) if row else 0
            offset_bytes = int(row["traffic_offset_bytes"] or 0) if row else 0
            last_raw_rx = int(row["traffic_last_raw_rx"]) if row and row["traffic_last_raw_rx"] is not None else -1
            last_raw_tx = int(row["traffic_last_raw_tx"]) if row and row["traffic_last_raw_tx"] is not None else -1
            last_iface = str(row["traffic_last_iface"] or "") if row else ""
            last_boot_id = row["traffic_last_boot_id"] if row else ""
            alert_level = int(row["traffic_alert_level"] or 0) if row else 0

            raw_rx_val = metrics.get("net_rx_bytes") if isinstance(metrics, dict) else None
            raw_tx_val = metrics.get("net_tx_bytes") if isinstance(metrics, dict) else None
            raw_peak_rx = metrics.get("net_rx_peak_bps") if isinstance(metrics, dict) else None
            raw_peak_tx = metrics.get("net_tx_peak_bps") if isinstance(metrics, dict) else None
            curr_iface = str(metrics.get("net_iface") or "").strip()[:32] if isinstance(metrics, dict) else ""
            curr_boot_id = str(metrics.get("net_boot_id") or "").strip()[:36] if isinstance(metrics, dict) else ""
            # Coverage alone cannot recover the first sample after a gap. Keep its
            # exact timestamp in the private snapshot, never trusting an Agent value.
            snapshot = dict(metrics) if isinstance(metrics, dict) else {}
            snapshot.pop("_traffic_started_at", None)
            day = get_local_day_bounds(now)
            started = _traffic_start(row["metrics_json"], day["day_start_ts"], now) if row else None
            if row and all(type(v) is int and v >= 0 for v in (raw_rx_val, raw_tx_val)):
                interval_start = _sample_traffic(conn, node_id, row, now, raw_rx_val, raw_tx_val,
                                                 curr_iface, curr_boot_id, day,
                                                 peak_rx=raw_peak_rx, peak_tx=raw_peak_tx)
                started = started or interval_start or now
            if started is not None:
                snapshot["_traffic_started_at"] = started
            curr_period = compute_traffic_period_key(reset_day, now)
            if raw_rx_val is not None and raw_tx_val is not None and curr_period >= period_key:
                try:
                    curr_rx = int(raw_rx_val)
                    curr_tx = int(raw_tx_val)
                except (TypeError, ValueError):
                    curr_rx, curr_tx = -1, -1
                if curr_rx >= 0 and curr_tx >= 0:
                    if curr_period > period_key:
                        period_key = curr_period
                        rx_total = 0
                        tx_total = 0
                        offset_bytes = 0
                        alert_level = 0
                    iface_changed = curr_iface and last_iface and curr_iface != last_iface
                    rebooted = curr_boot_id and last_boot_id and curr_boot_id != last_boot_id
                    prev_monthly_ts = int(row["traffic_sample_ts"] or row["last_seen_at"] or 0) if row else 0
                    stale_monthly = (
                        last_raw_rx >= 0 and last_raw_tx >= 0
                        and prev_monthly_ts > 0 and -60 <= now - prev_monthly_ts <= 60
                        and bool(curr_boot_id) and curr_boot_id == last_boot_id
                        and bool(curr_iface) and curr_iface == last_iface
                        and curr_rx <= last_raw_rx and curr_tx <= last_raw_tx
                        and (curr_rx < last_raw_rx or curr_tx < last_raw_tx)
                        and not _traffic_counter_reset(last_raw_rx, last_raw_tx, curr_rx, curr_tx)
                    )
                    if not stale_monthly:
                        # A delta spanning the boundary is assigned to the new period.
                        if last_raw_rx >= 0 and last_raw_tx >= 0 and (rebooted or not iface_changed):
                            d_rx = curr_rx if rebooted or curr_rx < last_raw_rx else curr_rx - last_raw_rx
                            d_tx = curr_tx if rebooted or curr_tx < last_raw_tx else curr_tx - last_raw_tx
                            rx_total = min(MAX_SAFE_INTEGER, rx_total + d_rx)
                            tx_total = min(MAX_SAFE_INTEGER, tx_total + d_tx)
                        last_raw_rx, last_raw_tx = curr_rx, curr_tx
                        last_iface = curr_iface or last_iface
                        last_boot_id = curr_boot_id

                        if quota_gb > 0:
                            used_bytes = calc_traffic_used_bytes(rx_total, tx_total, offset_bytes, mode)
                            used_pct = min(MAX_SAFE_INTEGER, (used_bytes / (quota_gb * BYTES_PER_GB)) * 100.0)
                            hit_threshold = 0
                            for thr in (100, 95, 85):
                                if used_pct >= thr:
                                    hit_threshold = thr
                                    break
                            if hit_threshold > alert_level:
                                alert_level = hit_threshold
                                traffic_alert = {
                                    "threshold": hit_threshold,
                                    "severity": "critical" if hit_threshold >= 95 else "high",
                                    "used_bytes": used_bytes,
                                    "quota_gb": quota_gb,
                                    "used_pct": round(used_pct, 1),
                                    "mode": mode,
                                    "period_key": period_key,
                                    "iface": last_iface,
                                }

            conn.execute(
                """
                UPDATE nodes SET
                    status = 'online',
                    os_info = ?,
                    ip = ?,
                    agent_version = ?,
                    metrics_json = ?,
                    collectors_json = ?,
                    listening_ports_json = ?,
                    service_clients_json = ?,
                    last_seen_at = ?,
                    offline_alerted = 0,
                    traffic_period_key = ?,
                    traffic_rx_bytes = ?,
                    traffic_tx_bytes = ?,
                    traffic_offset_bytes = ?,
                    traffic_last_raw_rx = ?,
                    traffic_last_raw_tx = ?,
                    traffic_last_iface = ?,
                    traffic_last_boot_id = ?,
                    traffic_alert_level = ?
                WHERE id = ?
                """,
                (
                    os_info[:120],
                    ip[:64],
                    agent_version[:32],
                    json.dumps(snapshot, ensure_ascii=False),
                    json.dumps(collectors, ensure_ascii=False),
                    json.dumps(listening_ports[:100], ensure_ascii=False),
                    json.dumps(service_clients[:200], ensure_ascii=False),
                    now,
                    period_key,
                    rx_total,
                    tx_total,
                    offset_bytes,
                    last_raw_rx,
                    last_raw_tx,
                    last_iface,
                    last_boot_id,
                    alert_level,
                    node_id,
                ),
            )
            return was_offline, node_name, traffic_alert

    def update_node_traffic_config(
        self,
        node_id: str,
        *,
        quota_gb: float,
        mode: str,
        reset_day: int,
        calibrated_used_gb: Optional[float] = None,
        reset_usage: bool = False,
        now_ts: Optional[int] = None,
        mask_ip: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """Update per-node traffic quota, billing mode, reset day, or calibration offset."""
        q_gb = max(0.0, min(1000000.0, float(quota_gb)))
        m = mode.strip().lower() if mode else "both"
        if m not in VALID_TRAFFIC_MODES:
            m = "both"
        r_day = max(1, min(31, int(reset_day)))
        with self.tx(immediate=True) as conn:
            now = int(now_ts) if now_ts is not None else int(time.time())
            row = conn.execute(
                """
                SELECT traffic_rx_bytes, traffic_tx_bytes, traffic_offset_bytes,
                       traffic_period_key, traffic_alert_level, traffic_reset_day, traffic_mode, traffic_quota_gb
                FROM nodes WHERE id = ?
                """,
                (node_id,),
            ).fetchone()
            if not row:
                return None

            rx_total = int(row["traffic_rx_bytes"] or 0)
            tx_total = int(row["traffic_tx_bytes"] or 0)
            offset_bytes = int(row["traffic_offset_bytes"] or 0)
            period_key = row["traffic_period_key"]
            current_period = compute_traffic_period_key(r_day, now)
            alert_level = int(row["traffic_alert_level"] or 0)

            reset_day_changed = r_day != row["traffic_reset_day"]
            old_schedule_period = compute_traffic_period_key(row["traffic_reset_day"], now)
            if reset_usage or (period_key and old_schedule_period > period_key):
                rx_total = 0
                tx_total = 0
                offset_bytes = 0
                alert_level = 0
            if reset_day_changed:
                period_key = current_period
            else:
                period_key = max(period_key, current_period)

            mode_changed = m != row["traffic_mode"]
            if mode_changed:
                offset_bytes = 0
                alert_level = 0

            if calibrated_used_gb is not None:
                target_bytes = int(max(0.0, float(calibrated_used_gb)) * BYTES_PER_GB)
                base_bytes = calc_traffic_used_bytes(rx_total, tx_total, 0, m)
                offset_bytes = target_bytes - base_bytes

            usage_adjusted = mode_changed or calibrated_used_gb is not None or q_gb != row["traffic_quota_gb"]
            if q_gb <= 0 and (not reset_day_changed or usage_adjusted):
                alert_level = 0
            elif q_gb > 0 and (not reset_day_changed or usage_adjusted):
                used_bytes = calc_traffic_used_bytes(rx_total, tx_total, offset_bytes, m)
                used_pct = (used_bytes / (q_gb * BYTES_PER_GB)) * 100.0
                current_tier = 0
                for thr in (100, 95, 85):
                    if used_pct >= thr:
                        current_tier = thr
                        break
                if alert_level > current_tier:
                    alert_level = current_tier

            conn.execute(
                """
                UPDATE nodes SET
                    traffic_quota_gb = ?,
                    traffic_mode = ?,
                    traffic_reset_day = ?,
                    traffic_period_key = ?,
                    traffic_rx_bytes = ?,
                    traffic_tx_bytes = ?,
                    traffic_offset_bytes = ?,
                    traffic_last_raw_rx = CASE WHEN ? THEN -1 ELSE traffic_last_raw_rx END,
                    traffic_last_raw_tx = CASE WHEN ? THEN -1 ELSE traffic_last_raw_tx END,
                    traffic_alert_level = ?
                WHERE id = ?
                """,
                (q_gb, m, r_day, period_key, rx_total, tx_total, offset_bytes,
                 reset_usage, reset_usage, alert_level, node_id),
            )
        return self.get_node(node_id, mask_ip=mask_ip)

    def record_offline_alerts(self, offline_seconds: int) -> List[Dict[str, Any]]:
        with self.tx(immediate=True) as conn:
            now = int(time.time())
            nodes = conn.execute(
                """SELECT id, name, last_seen_at FROM nodes
                   WHERE enabled = 1 AND last_seen_at > 0 AND last_seen_at < ? AND offline_alerted = 0""",
                (now - offline_seconds,),
            ).fetchall()
            events = []
            for node in nodes:
                conn.execute("UPDATE nodes SET status = 'offline', offline_alerted = 1 WHERE id = ?", (node["id"],))
                events.append(self.insert_event(
                    node_id=node["id"], node_name=node["name"], rule_id="NODE-902", ts=now,
                    severity="high", category="hub", title=f"节点失联: {node['name']}",
                    summary=f"节点 {node['name']} 超过 {offline_seconds} 秒未上报心跳",
                    src_ip="", target=node["id"], count=1, status="open", whitelisted=0,
                    raw={"last_seen_at": node["last_seen_at"]},
                ))
            return events

    def check_daily_traffic_alert(
        self,
        node_id: str,
        threshold_gb: float,
        now_ts: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        """Trigger at most one TRAF-702 alert per node per local calendar day when total > threshold_gb."""
        try:
            thr_gb = float(threshold_gb)
        except (TypeError, ValueError, OverflowError):
            return None
        max_gb = MAX_SAFE_INTEGER / BYTES_PER_GB
        if not math.isfinite(thr_gb) or thr_gb <= 0 or thr_gb > max_gb:
            return None
        now = int(now_ts) if now_ts is not None else int(time.time())
        day = get_local_day_bounds(now)
        prev_day = get_local_day_bounds(day["day_start_ts"] - 1)
        threshold_bytes = int(thr_gb * BYTES_PER_GB)
        with self.tx() as conn:
            row = conn.execute(
                """SELECT traffic_daily_alert_day, traffic_sample_iface, traffic_last_iface
                   FROM nodes WHERE id = ?""",
                (node_id,),
            ).fetchone()
            if not row or row["traffic_daily_alert_day"] == day["day_key"]:
                return None
            last_alert_day = str(row["traffic_daily_alert_day"] or "")
            # Check yesterday first if a midnight-straddling heartbeat pushed it over threshold.
            candidates = (day,) if last_alert_day >= prev_day["day_key"] else (prev_day, day)
            for target_day in candidates:
                agg = conn.execute(
                    """SELECT
                           COALESCE(SUM(rx_bytes + unallocated_rx_bytes + estimated_rx_bytes), 0) AS rx_sum,
                           COALESCE(SUM(tx_bytes + unallocated_tx_bytes + estimated_tx_bytes), 0) AS tx_sum
                       FROM node_traffic_5m
                       WHERE node_id = ? AND bucket_ts >= ? AND bucket_ts < ?""",
                    (node_id, target_day["day_start_ts"], target_day["next_day_start_ts"]),
                ).fetchone()
                rx_bytes = min(MAX_SAFE_INTEGER, int(agg["rx_sum"] or 0)) if agg else 0
                tx_bytes = min(MAX_SAFE_INTEGER, int(agg["tx_sum"] or 0)) if agg else 0
                total_bytes = min(MAX_SAFE_INTEGER, rx_bytes + tx_bytes)
                if total_bytes > threshold_bytes:
                    conn.execute(
                        "UPDATE nodes SET traffic_daily_alert_day = ? WHERE id = ?",
                        (target_day["day_key"], node_id),
                    )
                    return {
                        "day_key": target_day["day_key"],
                        "threshold_gb": thr_gb,
                        "rx_bytes": rx_bytes,
                        "tx_bytes": tx_bytes,
                        "total_bytes": total_bytes,
                        "iface": str(row["traffic_sample_iface"] or row["traffic_last_iface"] or ""),
                    }
            return None

    def healthy(self):
        if not self._lock.acquire(timeout=0.5):
            return False
        try:
            self._conn.execute("SELECT id FROM events LIMIT 1").fetchone()
            self._conn.execute("SELECT id FROM notification_outbox LIMIT 1").fetchone()
            return True
        except sqlite3.Error:
            return False
        finally:
            self._lock.release()

    def record_health(self, node_id, reports):
        now = int(time.time())
        with self.tx() as conn:
            row = conn.execute("SELECT collector_health_json FROM nodes WHERE id=?", (node_id,)).fetchone()
            records = collector_health.merge(
                _safe_json_loads(row[0], {}), reports, now, started_at=self._started_at,
            )
            conn.execute("UPDATE nodes SET collector_health_json=? WHERE id=?", (json.dumps(records), node_id))
            return collector_health.describe(records, now, now, self.offline_seconds)["collector_health"]

    def record_raid(self, node_id: str, raid: Optional[List[Dict[str, Any]]]) -> None:
        """Keep the latest arrays. An Agent that stops reporting them leaves none behind."""
        with self.tx() as conn:
            value = json.dumps(raid or [], ensure_ascii=False)
            conn.execute("UPDATE nodes SET raid_json=? WHERE id=? AND raid_json IS NOT ?", (value, node_id, value))

    def record_smart(self, node_id: str, smart: Optional[Dict[str, Any]]) -> None:
        with self.tx() as conn:
            value = json.dumps(smart or {}, ensure_ascii=False)
            conn.execute("UPDATE nodes SET smart_json=? WHERE id=? AND smart_json IS NOT ?", (value, node_id, value))

    @staticmethod
    def _load_collector_issue_views(conn: sqlite3.Connection, now: int):
        row = conn.execute(
            "SELECT value FROM settings WHERE key = ?", (COLLECTOR_ISSUE_VIEWS_KEY,),
        ).fetchone()
        raw = _safe_json_loads(row["value"], {}) if row else {}
        if not isinstance(raw, dict):
            return {}, True
        views = {key: expiry for key, expiry in raw.items()
                 if type(expiry) is int and expiry > now}
        return views, len(views) != len(raw)

    @staticmethod
    def _save_collector_issue_views(conn: sqlite3.Connection, views, now: int):
        conn.execute(
            """INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at""",
            (COLLECTOR_ISSUE_VIEWS_KEY, json.dumps(views, sort_keys=True), now),
        )

    def mark_collector_issues_viewed(self, keys: List[str]) -> Dict[str, Any]:
        """Persist viewed flags for currently recovered issues only.

        Keys are matched against the latest Hub-side collector state inside the
        write transaction, so a newly arrived anomaly can never be cleared by an
        older page snapshot. Expired acknowledgements are pruned automatically.
        """
        wanted = {
            key for key in (keys or [])[:256]
            if isinstance(key, str) and 0 < len(key) <= 512
        }
        now = int(time.time())
        with self.tx(immediate=True) as conn:
            views, dirty = self._load_collector_issue_views(conn, now)
            if not wanted:
                if dirty:
                    self._save_collector_issue_views(conn, views, now)
                return {"viewed": [], "viewed_count": 0}
            rows = conn.execute(
                "SELECT id, collector_health_json, last_seen_at FROM nodes WHERE enabled = 1"
            ).fetchall()
            current: Dict[str, Dict[str, Any]] = {}
            for row in rows:
                desc = collector_health.describe(
                    _safe_json_loads(row["collector_health_json"], {}),
                    row["last_seen_at"], now, self.offline_seconds,
                )
                for name, record in desc["collector_health"].items():
                    issue = collector_health.recovered_issue(row["id"], name, record, now)
                    if issue:
                        current[issue["key"]] = issue
            viewed = []
            for key in sorted(wanted):
                issue = current.get(key)
                if not issue:
                    continue
                if key not in views:
                    views[key] = issue["last_issue_at"] + collector_health.ISSUE_WINDOW_SECONDS
                    dirty = True
                viewed.append(key)
            if dirty:
                self._save_collector_issue_views(conn, views, now)
            return {"viewed": viewed, "viewed_count": len(viewed)}

    def retire_node_collector(self, node_id: str, collector: str) -> Optional[Dict[str, Any]]:
        now = int(time.time())
        with self.tx() as conn:
            row = conn.execute("SELECT collector_health_json, last_seen_at FROM nodes WHERE id=?", (node_id,)).fetchone()
            if not row:
                return None
            last_seen = int(row[1] or 0)
            records = collector_health.retire(
                _safe_json_loads(row[0], {}), collector, now,
                last_seen=last_seen, offline_seconds=self.offline_seconds,
            )
            conn.execute("UPDATE nodes SET collector_health_json=? WHERE id=?", (json.dumps(records), node_id))
            return collector_health.describe(records, last_seen, now, self.offline_seconds)

    def _serialize_node(
        self, row: sqlite3.Row, mask_ip: bool = False, today=None,
        issue_views: Optional[Dict[str, Any]] = None, now: Optional[int] = None,
    ) -> Dict[str, Any]:
        keys = set(row.keys())
        raw_metrics = _safe_json_loads(row["metrics_json"], {})
        metrics = {
            k: v for k, v in raw_metrics.items() if k != "_traffic_started_at" and is_valid_metric(k, v)
        } if isinstance(raw_metrics, dict) else {}
        stored_quota = row["traffic_quota_gb"] if "traffic_quota_gb" in keys else None
        quota_gb = float(stored_quota) if is_valid_metric("traffic_quota_gb", stored_quota) else 0.0
        raw_listeners = _safe_json_loads(row["listening_ports_json"], [])
        listening_ports = [
            {**item, "host": ""} if mask_ip else item
            for item in raw_listeners if isinstance(item, dict)
        ] if isinstance(raw_listeners, list) else []
        raw_clients = _safe_json_loads(row["service_clients_json"], [])
        service_clients = [
            item for item in raw_clients if is_valid_service_client(item)
        ] if isinstance(raw_clients, list) else []
        raw_collectors = _safe_json_loads(row["collectors_json"], [])
        collectors: List[str] = []
        if isinstance(raw_collectors, list):
            for item in raw_collectors:
                if isinstance(item, str):
                    val = item.strip()[:32]
                    if val and val not in collectors:
                        collectors.append(val)
                        if len(collectors) >= 32:
                            break
        mode = str(row["traffic_mode"] or "both") if "traffic_mode" in keys else "both"
        reset_day = int(row["traffic_reset_day"] or 1) if "traffic_reset_day" in keys else 1
        period_key = str(row["traffic_period_key"] or "") if "traffic_period_key" in keys else ""
        rx_bytes = int(row["traffic_rx_bytes"] or 0) if "traffic_rx_bytes" in keys else 0
        tx_bytes = int(row["traffic_tx_bytes"] or 0) if "traffic_tx_bytes" in keys else 0
        offset_bytes = int(row["traffic_offset_bytes"] or 0) if "traffic_offset_bytes" in keys else 0
        last_raw_rx = int(row["traffic_last_raw_rx"]) if "traffic_last_raw_rx" in keys and row["traffic_last_raw_rx"] is not None else -1
        last_iface = str(row["traffic_last_iface"] or "") if "traffic_last_iface" in keys else ""

        used_bytes = calc_traffic_used_bytes(rx_bytes, tx_bytes, offset_bytes, mode)
        quota_bytes = int(quota_gb * BYTES_PER_GB) if quota_gb > 0 else 0
        used_pct = round((used_bytes / quota_bytes) * 100.0, 1) if quota_bytes > 0 else 0.0
        rx_bps = int(metrics.get("net_rx_bps", 0))
        tx_bps = int(metrics.get("net_tx_bps", 0))
        iface = metrics.get("net_iface") or last_iface
        has_data = (last_raw_rx >= 0) or (used_bytes > 0) or (rx_bps > 0) or (tx_bps > 0)

        now = int(time.time()) if now is None else now
        health = collector_health.describe(
            _safe_json_loads(row["collector_health_json"], {}),
            row["last_seen_at"], now, self.offline_seconds,
        )
        collector_health.annotate_issue_views(health, row["id"], issue_views or {}, now)
        return {
            "id": row["id"],
            "name": row["name"],
            "status": row["status"],
            "enabled": bool(row["enabled"]),
            "os_info": row["os_info"],
            "ip": "" if mask_ip else row["ip"],
            "agent_version": row["agent_version"] if "agent_version" in keys else "",
            "sort_order": int(row["sort_order"]) if "sort_order" in keys else 0,
            "metrics": metrics,
            "collectors": collectors,
            **health,
            "raid": _safe_json_loads(row["raid_json"], []) if "raid_json" in keys else [],
            "smart": _safe_json_loads(row["smart_json"], {}) if "smart_json" in keys else {},
            "listening_ports": listening_ports,
            "service_clients": service_clients,
            "traffic": {
                **self._today_fields(today, mode),
                "iface": iface,
                "rx_bps": max(0, rx_bps),
                "tx_bps": max(0, tx_bps),
                "rx_bytes": rx_bytes,
                "tx_bytes": tx_bytes,
                "offset_bytes": offset_bytes,
                "used_bytes": used_bytes,
                "quota_gb": quota_gb,
                "quota_bytes": quota_bytes,
                "used_pct": used_pct,
                "mode": mode,
                "reset_day": reset_day,
                "period_key": period_key,
                "has_data": has_data,
            },
            "last_seen_at": int(row["last_seen_at"]),
            "created_at": int(row["created_at"]),
        }

    # --- Events ---

    STATEFUL_RULES = ("PROC-301", "PROC-302", "DOCK-501", "NET-304")

    def enqueue_delivery(self, event: dict, channel: str, destination: str,
                         cooldown_key: str, cooldown: int) -> None:
        # The caller owns the event transaction. Store a snapshot, never channel secrets.
        now = int(time.time())
        with self.tx() as conn:
            if cooldown and conn.execute(
                """SELECT 1 FROM notification_outbox o
                   WHERE o.channel=? AND o.cooldown_key=?
                     AND (
                       (o.state='pending' AND o.created_at>?
                        AND NOT EXISTS (
                          SELECT 1 FROM events e WHERE e.id=o.event_id
                            AND e.rule_id='NODE-902' AND e.presence_state='gone'
                        ))
                       OR (o.state='sent' AND o.finished_at>?)
                     )
                   LIMIT 1""",
                (channel, cooldown_key, now - cooldown, now - cooldown),
            ).fetchone():
                return
            conn.execute(
                """INSERT INTO notification_outbox
                   (event_id,channel,destination,cooldown_key,payload,due_at,created_at)
                   VALUES (?,?,?,?,?,?,?) ON CONFLICT(event_id,channel) DO NOTHING""",
                (event["id"], channel, destination, cooldown_key,
                 json.dumps(event, ensure_ascii=False), now, now),
            )

    def claim_delivery(self, channel: str, now: int) -> Optional[dict]:
        # A process interrupted during network I/O leaves a short, recoverable lease.
        with self._lock:
            if not self._conn.execute(
                "SELECT 1 FROM notification_outbox WHERE channel=? AND state='pending' AND due_at<=? LIMIT 1",
                (channel, now),
            ).fetchone():
                return None
        with self.tx(immediate=True) as conn:
            row = conn.execute(
                """UPDATE notification_outbox SET due_at=? WHERE id=(
                       SELECT id FROM notification_outbox WHERE channel=? AND state='pending'
                       AND due_at<=? ORDER BY due_at,id LIMIT 1
                   ) RETURNING *""", (now + 90, channel, now),
            ).fetchone()
            return dict(row) if row else None

    def finish_delivery(self, task: dict, state: str, due_at: int, attempted: bool) -> None:
        with self.tx() as conn:
            conn.execute(
                """UPDATE notification_outbox SET state=?, attempts=attempts+?, due_at=?,
                   finished_at=?, payload=CASE WHEN ?='pending' THEN payload ELSE '' END
                   WHERE id=? AND state='pending' AND due_at=?""",
                (state, int(attempted), due_at, None if state == "pending" else int(time.time()),
                 state, task["id"], task["due_at"]),
            )

    def record_telegram_message(self, destination: str, message_id: int, event_id: int, status: str = "open") -> None:
        with self.tx() as conn:
            conn.execute(
                """INSERT INTO telegram_messages(destination,message_id,event_id,shown_status)
                   VALUES (?,?,?,?) ON CONFLICT DO NOTHING""", (destination, message_id, event_id, status),
            )

    def set_telegram_shown(self, destination: str, message_id: int, status: str) -> None:
        """An empty status makes the dispatcher edit the message again."""
        with self.tx() as conn:
            conn.execute(
                """UPDATE telegram_messages SET shown_status=?, attempts=0, due_at=0
                   WHERE destination=? AND message_id=?""", (status, destination, message_id),
            )

    def next_telegram_sync(self, destination: str, now: int) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                """SELECT m.* FROM telegram_messages m JOIN events e ON e.id=m.event_id
                   WHERE m.destination=? AND m.due_at<=? AND e.status!=m.shown_status
                   ORDER BY m.message_id DESC LIMIT 1""", (destination, now),
            ).fetchone()
            return dict(row) if row else None

    def finish_telegram_sync(self, destination: str, message_id: int, previous: str,
                             status: Optional[str], due_at: int) -> None:
        """Save an edit result unless a Telegram button changed the message meanwhile."""
        with self.tx() as conn:
            conn.execute(
                """UPDATE telegram_messages SET shown_status=COALESCE(?,shown_status),
                       attempts=CASE WHEN ? IS NULL THEN attempts+1 ELSE 0 END, due_at=?
                   WHERE destination=? AND message_id=? AND shown_status=?""",
                (status, status, due_at, destination, message_id, previous),
            )

    def open_high_events(self, node_id: str, rule_id: str, max_id: int) -> List[Dict[str, Any]]:
        with self._lock:
            ids = [r["id"] for r in self._conn.execute(
                """SELECT id FROM events WHERE status='open' AND severity IN ('critical','high')
                   AND node_id=? AND rule_id=? AND id<=? ORDER BY id DESC LIMIT 500""",
                (node_id, rule_id, max_id))]
            return [self.get_event(event_id) for event_id in ids]

    # Only finished findings: these are exactly what retention can delete once reviewed.
    _STALE_SQL = """status='open' AND severity IN ('critical','high')
                    AND presence_state IN ('na','gone') AND created_at < ?"""

    def backlog(self, cutoff: int) -> Tuple[int, int]:
        """Return (reviewable old alerts, live database bytes excluding reusable free pages)."""
        with self._lock:
            stale = self._conn.execute(f"SELECT COUNT(*) FROM events WHERE {self._STALE_SQL}", (cutoff,)).fetchone()[0]
            pages, free, size = (self._conn.execute(f"PRAGMA {name}").fetchone()[0]
                                 for name in ("page_count", "freelist_count", "page_size"))
            return int(stale), (pages - free) * size

    def resolve_stale_events(self, cutoff: int) -> int:
        with self.tx(immediate=True) as conn:
            changed = conn.execute(
                f"UPDATE events SET status='resolved', reviewed_at=? WHERE {self._STALE_SQL}",
                (int(time.time()), cutoff),
            ).rowcount
            if changed:
                self._mark_events_changed()
            return changed

    def accept_event_once(self, node_id: str, uid: str, now: int) -> bool:
        """Always called inside the heartbeat/event transaction."""
        with self.tx() as conn:
            result = conn.execute(
                """INSERT INTO ingest_receipts(node_id,event_uid,received_at) VALUES (?,?,?)
                   ON CONFLICT(node_id,event_uid) DO NOTHING""", (node_id, uid, now),
            )
            return result.rowcount == 1

    def upsert_stateful_event(
        self,
        *,
        node_id: str,
        node_name: str,
        rule_id: str,
        ts: int,
        severity: str,
        category: str,
        title: str,
        summary: str,
        src_ip: str,
        target: str,
        count: int,
        status: str,
        whitelisted: int,
        raw: Dict[str, Any],
        target_gone: bool = False,
    ) -> Tuple[Dict[str, Any], bool]:
        """Merge one continuous episode independently of the operator's review."""
        title, summary, target = map(redact_node_secret, (title, summary, target))
        raw = redact_fields(raw)
        key = finding_key(rule_id, target, raw)
        with self.tx(immediate=True) as conn:
            previous = conn.execute(
                """SELECT id,presence_state,instance_ids,instance_samples_json FROM events
                   WHERE node_id=? AND rule_id=? AND finding_key=? ORDER BY id DESC LIMIT 1""",
                (node_id, rule_id, key),
            ).fetchone()
            if target_gone:
                raw = {**raw, "target_gone_at_ingest": True}
                summary = summary[:1000 - len(TARGET_GONE_HINT)] + TARGET_GONE_HINT
            if previous and previous["presence_state"] != "gone":
                ids, samples = _instance_evidence(rule_id, raw, previous["instance_ids"],
                                                  json.loads(previous["instance_samples_json"]))
                conn.execute(
                    f"""UPDATE events SET ts=?, severity=?, title=?, summary=?, raw_json=?,
                        count=MIN({MAX_EVENT_COUNT}, {_event_count_sql("count")} + ?),
                        presence_state=?, instance_ids=?, instance_samples_json=? WHERE id=?""",
                    (ts, severity, title[:200], summary[:1000], json.dumps(raw, ensure_ascii=False),
                     _read_event_count(count), "gone" if target_gone else "active",
                     ids, json.dumps(samples, ensure_ascii=False), previous["id"]),
                )
                self._mark_events_changed()
                return self.get_event(previous["id"]), False

            ev = self.insert_event(node_id=node_id, node_name=node_name, rule_id=rule_id, ts=ts,
                                   severity=severity, category=category, title=title, summary=summary,
                                   src_ip=src_ip, target=target, count=count, status=status,
                                   whitelisted=whitelisted, raw=raw)
            if previous:
                ev["reappeared"] = True
            return ev, status == "open"

    def reconcile_stateful_events(self, node_id: str, active_findings: Dict[str, Any],
                                  *, finding_keys=None) -> int:
        """Only a complete snapshot proves absence. Never edit the review decision."""
        changed = 0
        with self.tx() as conn:
            for rule in self.STATEFUL_RULES:
                targets = active_findings.get(rule)
                if not isinstance(targets, (list, set)):
                    changed += conn.execute("""UPDATE events SET presence_state='unknown'
                        WHERE node_id=? AND rule_id=? AND presence_state='active'""", (node_id, rule)).rowcount
                    continue
                keys = (finding_keys or {}).get(rule)
                rows = conn.execute("""SELECT id,target,finding_key,presence_state FROM events
                        WHERE node_id=? AND rule_id=? AND presence_state IN ('active','unknown')""",
                                    (node_id, rule)).fetchall()
                for row in rows:
                    present = row["finding_key"] in keys if keys is not None else row["target"] in targets
                    state = "active" if present else "gone"
                    if row["presence_state"] != state:
                        conn.execute("UPDATE events SET presence_state=? WHERE id=?", (state, row["id"]))
                        changed += 1
            if changed:
                self._mark_events_changed()
        return changed

    def close_state_event(self, event_id: int) -> None:
        """End a node-state episode without overriding the operator's review."""
        with self.tx() as conn:
            cur = conn.execute(
                """UPDATE events SET presence_state='gone',
                       status=CASE WHEN status='open' AND reopened=0 THEN 'resolved' ELSE status END
                   WHERE id=?""", (event_id,))
            if cur.rowcount:
                self._mark_events_changed()

    def container_restart_loop(self, node_id: str, target: str, count: int, ts: int) -> bool:
        """At least 3 restarts in 10 minutes, reported at most once every 6 hours."""
        with self._lock:
            row = self._conn.execute(
                f"""SELECT COALESCE(SUM(CASE WHEN ts >= ? THEN {_event_count_sql("count")} END), 0) AS restarts,
                           COALESCE(MAX(severity='high'), 0) AS alerted
                    FROM events WHERE rule_id='DOCK-502' AND src_ip='' AND ts BETWEEN ? AND ?
                      AND node_id=? AND target=? AND json_valid(raw_json)
                      AND json_extract(raw_json, '$.event_kind')='auto_restart'""",
                (ts - 600, ts - 6 * 3600, ts, node_id, target)).fetchone()
        return not row["alerted"] and row["restarts"] + count >= 3

    def get_latest_offline_event(self, node_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                """SELECT * FROM events
                   WHERE node_id = ? AND rule_id = 'NODE-902' AND presence_state IN ('active', 'unknown')
                   ORDER BY id DESC LIMIT 1""",
                (node_id,),
            ).fetchone()
            return self._serialize_event(row) if row else None

    def has_sent_outage_delivery(
        self,
        *,
        channel: str,
        destination: str,
        rule_id: str,
        node_id: str,
        target: str = "",
        source_event_id: Optional[int] = None,
    ) -> bool:
        with self._lock:
            if rule_id in NODE_STATE_RULES:
                if type(source_event_id) is int and source_event_id > 0:
                    row = self._conn.execute(
                        """SELECT 1 FROM notification_outbox
                           WHERE event_id = ? AND channel = ? AND destination = ? AND state = 'sent'
                           LIMIT 1""",
                        (source_event_id, channel, destination),
                    ).fetchone()
                elif rule_id != "NODE-902":
                    return False
                else:
                    row = self._conn.execute(
                        """SELECT 1 FROM notification_outbox o
                           WHERE o.channel = ? AND o.destination = ? AND o.state = 'sent'
                             AND o.event_id = (
                               SELECT MAX(id) FROM events
                               WHERE node_id = ? AND rule_id = 'NODE-902'
                                 AND (severity != 'info' OR (json_valid(raw_json) AND json_extract(raw_json, '$.recovered') IS NOT 1))
                             )
                           LIMIT 1""",
                        (channel, destination, node_id),
                    ).fetchone()
                return row is not None
            if rule_id == "NET-305":
                row = self._conn.execute(
                    """SELECT 1 FROM notification_outbox o
                       WHERE o.channel = ? AND o.destination = ? AND o.state = 'sent'
                         AND o.event_id = (
                           SELECT MAX(id) FROM events
                           WHERE node_id = ? AND rule_id = 'NET-304' AND target = ?
                         )
                       LIMIT 1""",
                    (channel, destination, node_id, target),
                ).fetchone()
                return row is not None
            return False

    def auto_resolve_offline_events(self, node_id: str) -> int:
        with self.tx() as conn:
            changed = conn.execute(
                """UPDATE events
                   SET presence_state = 'gone',
                       status = CASE WHEN status = 'open' AND reopened = 0 THEN 'resolved' ELSE status END
                   WHERE node_id = ? AND rule_id = 'NODE-902' AND presence_state IN ('active', 'unknown')""",
                (node_id,),
            ).rowcount
            if changed:
                self._mark_events_changed()
            return changed

    def insert_event(
        self,
        *,
        node_id: str,
        node_name: str,
        rule_id: str,
        ts: int,
        severity: str,
        category: str,
        title: str,
        summary: str,
        src_ip: str,
        target: str,
        count: int,
        status: str,
        whitelisted: int,
        raw: Dict[str, Any],
    ) -> Dict[str, Any]:
        now = int(time.time())
        title, summary, target, node_name = map(redact_node_secret, (title, summary, target, node_name))
        raw = redact_fields(raw)
        stateful = rule_id in self.STATEFUL_RULES or rule_id in NODE_STATE_RULES
        presence = "active" if stateful else "na"
        if stateful and (raw.get("target_gone_at_ingest") or (rule_id in NODE_STATE_RULES and raw.get("recovered"))):
            presence = "gone"
        key = finding_key(rule_id, target, raw) if stateful else None
        evidence = json.dumps(raw, ensure_ascii=False)
        ids, samples = _instance_evidence(rule_id, raw)
        with self.tx() as conn:
            cur = conn.execute(
                """
                INSERT INTO events(
                    node_id, node_name, rule_id, ts, severity, category,
                    title, summary, src_ip, target, count, status, whitelisted, raw_json, created_at,
                    presence_state, finding_key, first_seen_at, first_raw_json, instance_ids, instance_samples_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    node_id,
                    node_name[:80],
                    rule_id[:32],
                    ts,
                    severity,
                    category,
                    title[:200],
                    summary[:1000],
                    src_ip[:64],
                    target[:300],
                    max(1, min(MAX_EVENT_COUNT, int(count))),
                    status,
                    whitelisted, evidence, now, presence, key, ts, evidence, ids,
                    json.dumps(samples, ensure_ascii=False),
                ),
            )
            event_id = int(cur.lastrowid)
            self._mark_events_changed()
        event = self.get_event(event_id)
        assert event is not None
        return event

    def get_event(self, event_id: int, *, guest: bool = False) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT e.*, g.country_code, g.country_name, g.city, g.country_en, g.city_en, g.asn, g.org, g.is_private
                FROM events e
                LEFT JOIN geoip_cache g ON g.ip = e.src_ip
                WHERE e.id = ? {_guest_filter(guest)}
                """,
                (event_id,),
            ).fetchone()
            return self._serialize_event(row) if row else None

    def recent_clues(self, event: Dict[str, Any], *, guest: bool = False) -> Optional[Dict[str, Any]]:
        return i18n.clues(self.recent_clue_data(event, guest=guest), "zh")

    def recent_clue_data(self, event: Dict[str, Any], *, guest: bool = False) -> Optional[Dict[str, Any]]:
        """Only called for one drawer. Group by rule so bursts cannot bury a successful login."""
        if not event.get("src_ip") or not event.get("node_id"):
            return None
        if guest and event.get("rule_id") == "SVC-501":
            return None
        visitor_filter = " AND " + GUEST_VISITOR_FILTER if guest else ""
        node, ts = event["node_id"], event["ts"]
        window = (ts - 1800, ts + 1800)
        with self._lock:
            rows = self._conn.execute(
                f"""SELECT rule_id, {FAIL2BAN_ACTION_SQL} AS action,
                           MIN(ts) AS first_ts, MAX(ts) AS last_ts, SUM({_event_count_sql('count')}) AS count
                    FROM events WHERE node_id=? AND src_ip=? AND ts BETWEEN ? AND ? AND id!=? {_guest_filter(guest)}{visitor_filter}
                    GROUP BY rule_id, action ORDER BY first_ts, rule_id""",
                (node, event["src_ip"], *window, event["id"]),
            ).fetchall()
            # SQLite takes title and raw_json from the row with the single MAX(ts).
            gaps = self._conn.execute(
                """SELECT target, title, raw_json, MAX(ts) AS ts FROM events
                   WHERE node_id=? AND rule_id='AGENT-801' AND ts BETWEEN ? AND ?
                   GROUP BY target, CASE WHEN json_valid(raw_json) THEN json_extract(raw_json, '$.collector') END
                   ORDER BY ts DESC LIMIT 5""", (node, *window)
            ).fetchall()
            health = self._conn.execute(
                "SELECT collector_health_json FROM nodes WHERE id=?", (node,)
            ).fetchone()

        events = [dict(row) for row in rows]
        records = _safe_json_loads(health[0], {}) if health else {}
        covered = set()
        for gap in gaps:
            raw = _safe_json_loads(gap["raw_json"], {})
            source, _ = gap_source_code(dict(gap), raw if isinstance(raw, dict) else {})
            covered.add(source)
        degraded = [key for key in collector_health.log_issue_codes_at(records, ts) if key not in covered]
        return {"events": events, "gaps": [dict(target=g["target"], ts=g["ts"]) for g in gaps], "degraded": degraded}

    def query_events(
        self,
        *,
        node_id: str = "",
        severity: str = "",
        category: str = "",
        rule_id: str = "",
        status: str = "",
        src_ip: str = "",
        q: str = "",
        since_hours: int = 0,
        limit: int = 50,
        offset: int = 0,
        guest: bool = False,
    ) -> Tuple[List[Dict[str, Any]], int]:
        where: List[str] = [GUEST_EVENT_FILTER] if guest else []
        params: List[Any] = []

        if node_id:
            where.append("e.node_id = ?")
            params.append(node_id)
        if severity:
            sevs = [s.strip().lower() for s in severity.split(",") if s.strip()]
            if len(sevs) == 1:
                where.append("e.severity = ?")
                params.append(sevs[0])
            elif len(sevs) > 1:
                placeholders = ",".join("?" for _ in sevs)
                where.append(f"e.severity IN ({placeholders})")
                params.extend(sevs)
        if category:
            where.append("e.category = ?")
            params.append(category)
        if rule_id:
            rules_list = [r.strip() for r in rule_id.split(",") if r.strip()]
            if len(rules_list) == 1:
                where.append("e.rule_id = ?")
                params.append(rules_list[0])
            elif len(rules_list) > 1:
                placeholders = ",".join("?" for _ in rules_list)
                where.append(f"e.rule_id IN ({placeholders})")
                params.extend(rules_list)
        if status:
            where.append("e.status = ?")
            params.append(status)
        if src_ip:
            where.append("e.src_ip = ?")
            params.append(src_ip)
            if guest:
                where.append("e." + GUEST_VISITOR_FILTER)
        if since_hours > 0:
            where.append("e.ts >= ?")
            params.append(int(time.time()) - since_hours * 3600)
        if q:
            like = f"%{q}%"
            private = "(e.summary LIKE ? OR e.src_ip LIKE ?)"
            if guest:
                private = f"(e.{GUEST_VISITOR_FILTER} AND {private})"
            where.append(f"(e.title LIKE ? OR {private} OR e.target LIKE ? OR e.rule_id LIKE ?)")
            params.extend([like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(where)}" if where else ""
        limit = max(1, min(200, int(limit)))
        offset = max(0, int(offset))

        with self._lock:
            total_row = self._conn.execute(f"SELECT COUNT(*) AS c FROM events e {where_sql}", params).fetchone()
            total = int(total_row["c"]) if total_row else 0
            rows = self._conn.execute(
                f"""
                SELECT e.*, g.country_code, g.country_name, g.city, g.country_en, g.city_en, g.asn, g.org, g.is_private
                FROM events e
                LEFT JOIN geoip_cache g ON g.ip = e.src_ip
                {where_sql}
                ORDER BY e.ts DESC, e.id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            return [self._serialize_event(r) for r in rows], total

    def update_event_status(self, event_id: int, status: str) -> bool:
        with self.tx() as conn:
            cur = conn.execute(
                """UPDATE events SET
                       reopened = CASE WHEN status != 'open' AND ? = 'open' THEN 1 ELSE reopened END,
                       status = ?, reviewed_at = ?
                   WHERE id = ?""",
                (status, status, None if status == "open" else int(time.time()), event_id),
            )
            if cur.rowcount > 0:
                self._mark_events_changed()
            return cur.rowcount > 0

    def update_event_status_if_open(self, event_id: int, status: str) -> bool:
        with self.tx() as conn:
            cur = conn.execute(
                """UPDATE events SET
                       reopened = CASE WHEN status != 'open' AND ? = 'open' THEN 1 ELSE reopened END,
                       status = ?, reviewed_at = ?
                   WHERE id = ? AND status = 'open'""",
                (status, status, None if status == "open" else int(time.time()), event_id),
            )
            if cur.rowcount > 0:
                self._mark_events_changed()
            return cur.rowcount > 0

    def whitelist_event_source(
        self, event_id: int, *, note: str = "",
    ) -> Tuple[str, Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """Atomically scope-whitelist an open event's source IP and mark it ignored."""
        now = int(time.time())
        with self.tx(immediate=True) as conn:
            row = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
            if not row:
                return "not_found", None, None
            if row["status"] != "open":
                return "already_handled", self.get_event(event_id), None
            node_id = str(row["node_id"] or "").strip()
            rule_id = str(row["rule_id"] or "").strip()
            if not can_whitelist_source(node_id, rule_id, row["src_ip"]):
                return "unsupported", self.get_event(event_id), None
            addr = parse_ip(row["src_ip"])
            src_ip = str(addr)
            existing = conn.execute(
                """SELECT id, node_id, src_ip_or_cidr, rule_id, category, keyword, action, note, created_at
                   FROM whitelist_rules WHERE node_id = ? AND rule_id = ? AND action = 'ignore'""",
                (node_id, rule_id),
            ).fetchall()
            matched = next((dict(r) for r in existing if parse_ip(r["src_ip_or_cidr"]) == addr), None)
            if matched is None:
                clean_note = redact_node_secret(note or "")[:300]
                cur = conn.execute(
                    """INSERT INTO whitelist_rules(node_id, src_ip_or_cidr, rule_id, category, keyword, action, note, created_at)
                       VALUES (?, ?, ?, '', '', 'ignore', ?, ?)""",
                    (node_id, src_ip, rule_id, clean_note, now),
                )
                matched = {
                    "id": int(cur.lastrowid), "node_id": node_id, "src_ip_or_cidr": src_ip,
                    "rule_id": rule_id, "category": "", "keyword": "", "action": "ignore",
                    "note": clean_note, "created_at": now,
                }
            if not self.update_event_status_if_open(event_id, "ignored"):
                raise RuntimeError("Event whitelist status update failed")
            conn.execute("UPDATE events SET whitelisted=1 WHERE id=?", (event_id,))
            return "ok", self.get_event(event_id), matched

    def event_statuses(self, event_ids: List[int]) -> Dict[int, str]:
        """Read back an uncertain write without fetching event evidence."""
        if not event_ids:
            return {}
        placeholders = ",".join("?" for _ in event_ids)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT id, status FROM events WHERE id IN ({placeholders})", event_ids,
            )
            return {row["id"]: row["status"] for row in rows}

    def batch_update_event_status(
        self, event_ids: List[int], status: str, *, expected_status: Optional[str] = None,
    ) -> int:
        if not event_ids:
            return 0
        placeholders = ",".join("?" for _ in event_ids)
        sql = f"""UPDATE events SET
                      reopened = CASE WHEN status != 'open' AND ? = 'open' THEN 1 ELSE reopened END,
                      status = ?, reviewed_at = ?
                  WHERE id IN ({placeholders})"""
        params: List[Any] = [status, status, None if status == "open" else int(time.time()), *event_ids]
        if expected_status is not None:
            sql += " AND status = ?"
            params.append(expected_status)
        with self.tx() as conn:
            cur = conn.execute(sql, params)
            if cur.rowcount > 0:
                self._mark_events_changed()
            return int(cur.rowcount)

    def get_max_event_id(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COALESCE(MAX(id), 0) AS m FROM events").fetchone()
            return int(row["m"]) if row and row["m"] is not None else 0

    def count_prior_ssh_explicit_fails(
        self, node_id: str, src_ip: str, since_ts: int, before_ts: int,
        *, max_id: Optional[int] = None,
    ) -> Dict[str, int]:
        """Count prior SSH-101 explicit auth failures (password_fail + pubkey_fail) strictly before before_ts."""
        if not node_id or not src_ip or since_ts >= before_ts:
            return {"total": 0, "password_fail": 0, "pubkey_fail": 0}
        sql = """SELECT raw_json FROM events
                 WHERE node_id = ? AND src_ip = ? AND rule_id = 'SSH-101'
                   AND ts >= ? AND ts < ? AND status != 'ignored' AND whitelisted = 0"""
        params: List[Any] = [node_id, src_ip, since_ts, before_ts]
        if max_id is not None:
            sql += " AND id <= ?"
            params.append(int(max_id))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return _sum_ssh_fails(rows)

    def ssh_fails_on_other_nodes(
        self, node_id: str, src_ip: str, since_ts: int, until_ts: int,
    ) -> Tuple[Dict[str, int], List[str]]:
        """Sum explicit SSH failures from one source on every other node, with the most attacked first."""
        with self._lock:
            rows = self._conn.execute(
                """SELECT e.node_id, COALESCE(n.name, e.node_name) AS name, e.raw_json
                   FROM events e LEFT JOIN nodes n ON n.id = e.node_id
                   WHERE e.rule_id = 'SSH-101' AND e.src_ip = ? AND e.ts BETWEEN ? AND ?
                     AND e.node_id != ? AND e.status != 'ignored' AND e.whitelisted = 0""",
                (src_ip, since_ts, until_ts, node_id),
            ).fetchall()
        by_node: Dict[str, List[sqlite3.Row]] = {}
        for row in rows:
            by_node.setdefault(row["node_id"], []).append(row)
        totals = {nid: _sum_ssh_fails(items)["total"] for nid, items in by_node.items()}
        ranked = sorted((nid for nid in by_node if totals[nid]), key=lambda nid: -totals[nid])
        return _sum_ssh_fails(rows), [by_node[nid][0]["name"] for nid in ranked]

    @staticmethod
    def _serialize_event(row: sqlite3.Row) -> Dict[str, Any]:
        geo = None
        if row["src_ip"] and row["country_name"] is not None:
            geo = _geo_fields(row)
        event_dict = {
            "id": int(row["id"]),
            "node_id": row["node_id"],
            "node_name": row["node_name"],
            "rule_id": row["rule_id"],
            "ts": int(row["ts"]),
            "severity": row["severity"],
            "category": row["category"],
            "title": row["title"],
            "summary": row["summary"],
            "src_ip": row["src_ip"],
            "target": row["target"],
            "count": _read_event_count(row["count"]),
            "status": row["status"],
            "review_status": row["status"],
            "reviewed_at": row["reviewed_at"],
            "reopened": bool(row["reopened"]),
            "presence_state": row["presence_state"],
            "finding_key": row["finding_key"],
            "first_seen_at": row["first_seen_at"],
            "first_raw": _safe_json_loads(row["first_raw_json"], None) if row["first_raw_json"] else None,
            "instance_count": len(row["instance_ids"]) // 16,
            "instances_truncated": len(row["instance_ids"]) > 5 * 16,
            "instance_samples": json.loads(row["instance_samples_json"]),
            "whitelisted": bool(row["whitelisted"]),
            "raw": _safe_json_loads(row["raw_json"], {}),
            "geo": geo,
            "created_at": int(row["created_at"]),
        }
        status_badge, status_reason = describe_event_resolution(event_dict)
        event_dict["status_badge"] = status_badge
        event_dict["status_reason"] = status_reason
        return event_dict

    # --- Whitelist ---

    def list_whitelist(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM whitelist_rules ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    def create_whitelist(
        self,
        *,
        node_id: str = "",
        src_ip_or_cidr: str = "",
        rule_id: str = "",
        category: str = "",
        keyword: str = "",
        action: str = "ignore",
        note: str = "",
    ) -> Dict[str, Any]:
        now = int(time.time())
        with self.tx() as conn:
            cur = conn.execute(
                """
                INSERT INTO whitelist_rules(node_id, src_ip_or_cidr, rule_id, category, keyword, action, note, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    node_id.strip(),
                    src_ip_or_cidr.strip(),
                    rule_id.strip(),
                    category.strip().lower(),
                    keyword.strip(),
                    action if action in {"ignore", "downgrade_info"} else "ignore",
                    note.strip()[:200],
                    now,
                ),
            )
            rid = int(cur.lastrowid)
        with self._lock:
            row = self._conn.execute("SELECT * FROM whitelist_rules WHERE id = ?", (rid,)).fetchone()
            assert row is not None
            return dict(row)

    def delete_whitelist(self, rule_db_id: int) -> bool:
        with self.tx() as conn:
            cur = conn.execute("DELETE FROM whitelist_rules WHERE id = ?", (rule_db_id,))
            deleted = cur.rowcount > 0
        return deleted

    # --- GeoIP Cache ---

    def get_geoip(self, ip: str, max_age_seconds: int = 30 * 24 * 3600) -> Optional[Dict[str, Any]]:
        cutoff = int(time.time()) - max_age_seconds
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM geoip_cache WHERE ip = ? AND updated_at >= ?",
                (ip, cutoff),
            ).fetchone()
            return dict(row) if row else None

    def upsert_geoip(
        self,
        ip: str,
        *,
        country_code: str = "",
        country_name: str = "",
        city: str = "",
        asn: str = "",
        org: str = "",
        is_private: bool = False,
        lang: str = "zh",
    ) -> None:
        """Store names in one language. The other language is kept while the country is unchanged."""
        now = int(time.time())
        zh, en = ((country_name, city), ("", "")) if lang == "zh" else (("", ""), (country_name, city))
        own, other = ("country_name", "city"), ("country_en", "city_en")
        if lang != "zh":
            own, other = other, own
        names = ",\n                    ".join(
            [f"{col} = excluded.{col}" for col in own]
            + [f"{col} = CASE WHEN country_code = excluded.country_code THEN {col} ELSE '' END" for col in other])
        with self.tx() as conn:
            conn.execute(
                f"""
                INSERT INTO geoip_cache(ip, country_code, country_name, city, country_en, city_en,
                                        asn, org, is_private, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    {names},
                    country_code = excluded.country_code,
                    asn = excluded.asn,
                    org = excluded.org,
                    is_private = excluded.is_private,
                    updated_at = excluded.updated_at
                """,
                (ip, country_code, *zh, *en, asn, org, 1 if is_private else 0, now),
            )
            self._mark_events_changed()

    def get_telegram_cursor(self, bot_key: str) -> Optional[Tuple[int, int]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT update_id, processed_at FROM telegram_cursors WHERE bot_key = ?", (bot_key,),
            ).fetchone()
            return (row["update_id"], row["processed_at"]) if row else None

    def record_telegram_update(self, bot_key: str, update_id: int, now: int) -> None:
        with self.tx() as conn:
            conn.execute(
                """INSERT INTO telegram_cursors VALUES (?, ?, ?) ON CONFLICT(bot_key)
                   DO UPDATE SET update_id = excluded.update_id, processed_at = excluded.processed_at""",
                (bot_key, update_id, now),
            )

    def record_telegram_callback(self, bot_key: str, callback_id: str, now: int) -> bool:
        with self.tx() as conn:
            conn.execute("DELETE FROM telegram_callbacks WHERE processed_at <= ?", (now - 7 * 86400,))
            inserted = conn.execute(
                "INSERT OR IGNORE INTO telegram_callbacks VALUES (?, ?, ?)", (bot_key, callback_id, now),
            ).rowcount
            if inserted:
                conn.execute(
                    """DELETE FROM telegram_callbacks WHERE rowid IN (
                         SELECT rowid FROM telegram_callbacks WHERE bot_key = ?
                         ORDER BY processed_at DESC, rowid DESC LIMIT -1 OFFSET 512)""", (bot_key,),
                )
            return bool(inserted)

    # --- Settings ---

    def _read_ui_language_unlocked(self) -> str:
        row = self._conn.execute("SELECT value FROM settings WHERE key='ui_lang'").fetchone()
        return row[0] if row and row[0] in i18n.LANGUAGES else ""

    def ui_language(self) -> str:
        cached = self._ui_lang_cache
        if cached is not None and self._ui_lang_tx_owner != threading.get_ident():
            return cached
        with self._lock:
            return self._read_ui_language_unlocked()

    def initialize_language(self, lang: str) -> None:
        normalized = lang if lang in i18n.LANGUAGES else "zh"
        with self.tx() as conn:
            cur = conn.execute("INSERT OR IGNORE INTO settings(key,value,updated_at) VALUES ('ui_lang',?,?)",
                               (normalized, int(time.time())))
            if cur.rowcount:
                self._ui_lang_tx_owner = threading.get_ident()
                self._tx_pending_ui_lang = normalized

    def get_settings(self) -> Dict[str, str]:
        with self._lock:
            rows = self._conn.execute("SELECT key, value FROM settings").fetchall()
            return {r["key"]: r["value"] for r in rows}

    def set_settings(self, items: Dict[str, str]) -> None:
        now = int(time.time())
        with self.tx() as conn:
            changed = False
            ui_lang_updated: Optional[str] = None
            for k, v in items.items():
                updated = conn.execute(
                    """
                    INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                    WHERE settings.value != excluded.value
                    """,
                    (k, str(v), now),
                )
                if updated.rowcount and k == "ui_lang":
                    ui_lang_updated = str(v) if str(v) in i18n.LANGUAGES else ""
                if updated.rowcount and k in {
                    "telegram_bot_token", "telegram_chat_id", "telegram_interactive", "telegram_group_actions",
                    "telegram_allowed_user_ids", "webhook_url", "notify_cooldown_seconds", "notify_recovery",
                }:
                    changed = True
            if changed:
                conn.execute(
                    """INSERT INTO settings VALUES ('notification_settings_version', '1', ?)
                       ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1,
                       updated_at = excluded.updated_at""", (now,),
                )
            if ui_lang_updated is not None:
                self._ui_lang_tx_owner = threading.get_ident()
                self._tx_pending_ui_lang = ui_lang_updated

    # --- Dashboard & Retention ---

    def get_dashboard_summary(self, node_id: str = "", mask_node_ip: bool = False, *, guest: bool = False) -> Dict[str, Any]:
        """Share one result between viewers. Any write through this connection makes it stale."""
        key = (node_id, mask_node_ip, guest)
        now = int(time.time())
        with self._lock:
            in_tx = self._conn.in_transaction
            before_changes = self._conn.total_changes
            before_event_ver = self._event_version
            cached = self._summary_cache.get(key)
            if (
                cached
                and not in_tx
                and cached[0] == before_changes
                and 0 <= now - cached[1] < SUMMARY_CACHE_SECONDS
            ):
                data = cached[2]
                hit = True
            else:
                data = None
                hit = False
        if hit:
            return copy.deepcopy(data)
        built = self._build_dashboard_summary(node_id, mask_node_ip, guest=guest)
        with self._lock:
            if (
                not self._conn.in_transaction
                and self._conn.total_changes == before_changes
                and self._event_version == before_event_ver
            ):
                if len(self._summary_cache) >= 32:
                    self._summary_cache.clear()
                self._summary_cache[key] = (before_changes, now, built)
        # Callers trim and annotate the result.
        return copy.deepcopy(built)

    def _get_event_stats(self, node_id: str, guest: bool, now: int) -> Dict[str, Any]:
        """Cache 24h event aggregates independently of node heartbeats with version-bound singleflight."""
        stats_key = (node_id, guest)
        while True:
            with self._lock:
                in_tx = self._conn.in_transaction
                before_ver = self._event_version
                cached = self._event_stats_cache.get(stats_key)
                if cached and not in_tx and cached[0] == before_ver and 0 <= now - cached[1] < SUMMARY_STATS_CACHE_SECONDS:
                    return cached[2]
            if in_tx:
                return self._build_event_stats(node_id, guest, now)
            flight_key = (node_id, guest, before_ver)
            with self._stats_inflight_lock:
                slot = self._stats_inflight.get(flight_key)
                if slot is None:
                    slot = [threading.Event(), None]
                    self._stats_inflight[flight_key] = slot
                    owner = True
                else:
                    owner = False
            if not owner:
                slot[0].wait()
                if slot[1] is not None:
                    return slot[1]
                # Owner failed without producing stats; re-compete cleanly instead of storming.
                continue
            try:
                stats = self._build_event_stats(node_id, guest, now)
                with self._lock:
                    if not self._conn.in_transaction and self._event_version == before_ver:
                        if len(self._event_stats_cache) >= 32:
                            self._event_stats_cache.clear()
                        self._event_stats_cache[stats_key] = (before_ver, now, stats)
                slot[1] = stats
                return stats
            finally:
                with self._stats_inflight_lock:
                    if self._stats_inflight.get(flight_key) is slot:
                        self._stats_inflight.pop(flight_key, None)
                    slot[0].set()

    def _build_event_stats(self, node_id: str, guest: bool, now: int) -> Dict[str, Any]:
        since_24h = now - 24 * 3600
        latest_ts = now + 300
        node_filter_sql = " AND node_id = ?" if node_id else ""
        node_filter_sql += _guest_filter(guest)
        node_params: Tuple[Any, ...] = (node_id,) if node_id else ()

        attack_rules = (
            "'SSH-101','SSH-102','PRIV-103','ACCT-104','FIM-201',"
            "'PROC-301','PROC-302','FW-401','FW-402','WEB-401','WEB-402','WEB-403',"
            "'DOCK-501','FRP-601','HUB-901'"
        )
        current_hour = (now // 3600) * 3600
        start_hour = current_hour - 23 * 3600

        with self._lock:
            open_counts = {
                r["node_id"]: int(r["c"])
                for r in self._conn.execute(
                    f"""SELECT node_id, COUNT(*) AS c FROM events WHERE status = 'open'
                        AND severity IN ('critical', 'high') {_guest_filter(guest)} GROUP BY node_id"""
                ).fetchall()
            }
            bucket_rows = self._conn.execute(
                f"""
                SELECT (ts / 3600) * 3600 AS h, severity, COUNT(*) AS total
                FROM events
                WHERE ts BETWEEN ? AND ? AND status != 'ignored'{EXCLUDE_UNBAN_SQL}{node_filter_sql}
                GROUP BY h, severity
                """,
                (start_hour, latest_ts, *node_params),
            ).fetchall()
            attack_ip_rows = self._conn.execute(
                f"""
                SELECT src_ip, COUNT(*) AS rows_c,
                       COALESCE(SUM({_event_count_sql('count')}), 0) AS hits,
                       COUNT(DISTINCT node_id) AS node_count,
                       MAX(ts) AS last_ts,
                       GROUP_CONCAT(DISTINCT rule_id) AS rules
                FROM events
                WHERE ts BETWEEN ? AND ? AND status != 'ignored' AND severity != 'info'
                  AND NOT (rule_id = 'SSH-102' AND status = 'resolved')
                  AND rule_id IN ({attack_rules}){EXCLUDE_UNBAN_SQL}{node_filter_sql}
                GROUP BY src_ip
                """,
                (since_24h, latest_ts, *node_params),
            ).fetchall()

        open_high_alerts = open_counts.get(node_id, 0) if node_id else sum(open_counts.values())
        buckets_map: Dict[int, Dict[str, int]] = {
            start_hour + i * 3600: {"ts": start_hour + i * 3600, "high": 0, "other": 0}
            for i in range(24)
        }
        for r in bucket_rows:
            h = int(r["h"])
            if h in buckets_map:
                if r["severity"] in ("critical", "high"):
                    buckets_map[h]["high"] += int(r["total"])
                else:
                    buckets_map[h]["other"] += int(r["total"])

        attacks_24h = 0
        unique_attack_ips_24h = 0
        non_empty_ip_rows = []
        for r in attack_ip_rows:
            attacks_24h += int(r["rows_c"])
            if r["src_ip"]:
                unique_attack_ips_24h += 1
                non_empty_ip_rows.append(r)

        non_empty_ip_rows.sort(key=lambda r: (-int(r["hits"]), -int(r["last_ts"]), r["src_ip"]))
        top_rows = non_empty_ip_rows[:12]

        top_geo_map: Dict[str, Any] = {}
        if top_rows:
            top_ips_keys = [r["src_ip"] for r in top_rows]
            placeholders = ",".join("?" for _ in top_ips_keys)
            with self._lock:
                for gr in self._conn.execute(
                    f"SELECT ip, country_code, country_name, city, country_en, city_en, asn, org, is_private FROM geoip_cache WHERE ip IN ({placeholders})",
                    top_ips_keys,
                ).fetchall():
                    top_geo_map[gr["ip"]] = gr

        empty_geo = {
            "country_code": None, "country_name": None, "city": None,
            "country_en": None, "city_en": None, "asn": None, "org": None, "is_private": None,
        }
        top_ips = [
            {
                "ip": r["src_ip"],
                "hits": int(r["hits"]),
                "node_count": int(r["node_count"]),
                "last_ts": int(r["last_ts"]),
                "rules": sorted({x for x in (r["rules"] or "").split(",") if x}),
                **_geo_fields(top_geo_map.get(r["src_ip"], empty_geo)),
            }
            for r in top_rows
        ]
        return {
            "open_counts": open_counts,
            "open_high_alerts": open_high_alerts,
            "attacks_24h": attacks_24h,
            "unique_attack_ips_24h": unique_attack_ips_24h,
            "trend_24h": [buckets_map[k] for k in sorted(buckets_map.keys())],
            "top_ips": top_ips,
        }

    def _build_dashboard_summary(self, node_id: str = "", mask_node_ip: bool = False, *, guest: bool = False) -> Dict[str, Any]:
        now = int(time.time())
        consistent = False
        for _ in range(2):
            with self._lock:
                ver_before = self._event_version
            stats = self._get_event_stats(node_id, guest, now)
            nodes = self.list_nodes(mask_ip=mask_node_ip, guest=guest, open_counts=stats["open_counts"])
            with self._lock:
                if self._conn.in_transaction or self._event_version == ver_before:
                    consistent = True
                    break
        if not consistent:
            with self._lock:
                stats = self._build_event_stats(node_id, guest, now)
                nodes = self.list_nodes(mask_ip=mask_node_ip, guest=guest, open_counts=stats["open_counts"])
        online_count = sum(1 for n in nodes if n["status"] == "online" and n["enabled"])
        offline_count = sum(1 for n in nodes if n["status"] == "offline" and n["enabled"])

        # Aggregate active service visitors (e.g. xray/sing-box) across online nodes (filtered if node_id set)
        active_visitors: List[Dict[str, Any]] = []
        geo_lookup_ips = set()
        for n in nodes:
            if node_id and n["id"] != node_id:
                continue
            if not n["enabled"] or n["status"] != "online":
                continue
            for client in n.get("service_clients", []):
                ip = client.get("ip", "")
                if ip:
                    geo_lookup_ips.add(ip)
                active_visitors.append({
                    "node_id": n["id"],
                    "node_seq": n.get("seq", 0),
                    "node_name": n["name"],
                    "service": client.get("service", ""),
                    "port": client.get("port", 0),
                    "ip": ip,
                    "connections": client.get("connections", 1),
                })

        active_visitors.sort(key=lambda item: (-int(item.get("connections", 0)), int(item.get("node_seq", 0))))

        geo_map: Dict[str, Dict[str, Any]] = {}
        if geo_lookup_ips:
            with self._lock:
                placeholders = ",".join("?" for _ in geo_lookup_ips)
                for gr in self._conn.execute(
                    f"SELECT ip, country_code, country_name, city, country_en, city_en, asn, org, is_private FROM geoip_cache WHERE ip IN ({placeholders})",
                    list(geo_lookup_ips),
                ).fetchall():
                    geo_map[gr["ip"]] = dict(gr)

        for v in active_visitors:
            g = geo_map.get(v["ip"])
            v["geo"] = g if g else None

        return {
            "selected_node_id": node_id,
            "kpi": {
                "total_nodes": len(nodes),
                "online_nodes": online_count,
                "offline_nodes": offline_count,
                "open_high_alerts": stats["open_high_alerts"],
                "attacks_24h": stats["attacks_24h"],
                "unique_attack_ips_24h": stats["unique_attack_ips_24h"],
            },
            "nodes": nodes,
            "trend_24h": stats["trend_24h"],
            "top_ips": stats["top_ips"],
            "active_service_visitors": active_visitors,
        }

    def cleanup_expired(
        self,
        *,
        high_days: int,
        medium_days: int,
        info_days: int,
        stop_event: Optional[threading.Event] = None,
    ) -> int:
        now = int(time.time())
        high_cutoff = now - high_days * 86400
        medium_cutoff = now - medium_days * 86400
        info_cutoff = now - info_days * 86400
        attempt_cutoff = now - 7 * 86400

        if stop_event is not None and stop_event.is_set():
            return 0
        with self.tx(immediate=True) as conn:
            views, dirty = self._load_collector_issue_views(conn, now)
            if dirty:
                self._save_collector_issue_views(conn, views, now)

        # Keep write locks short even on the first cleanup after an extended outage.
        for _ in range(64):
            if stop_event is not None and stop_event.is_set():
                return 0
            with self.tx() as conn:
                removed = conn.execute(
                    """DELETE FROM ingest_receipts WHERE (node_id,event_uid) IN
                       (SELECT node_id,event_uid FROM ingest_receipts WHERE received_at < ?
                        ORDER BY received_at LIMIT 2000)""", (now - RECEIPT_DAYS * 86400,),
                ).rowcount
            if removed < 2000:
                break
            time.sleep(0.01)
        while True:
            if stop_event is not None and stop_event.is_set():
                return 0
            with self.tx() as conn:
                removed = conn.execute(
                    """DELETE FROM node_traffic_5m WHERE (node_id,bucket_ts) IN
                       (SELECT node_id,bucket_ts FROM node_traffic_5m WHERE bucket_ts < ?
                        ORDER BY bucket_ts LIMIT 1000)""", (now - 48 * 3600,),
                ).rowcount
            if removed < 1000:
                break
            time.sleep(0.01)
        # Expire stale work even when dispatch is backed up. Don't race a live lease.
        for _ in range(32):
            if stop_event is not None and stop_event.is_set():
                return 0
            with self.tx() as conn:
                expired = conn.execute(
                    """UPDATE notification_outbox SET state='expired', payload='', finished_at=?
                       WHERE id IN (SELECT id FROM notification_outbox WHERE state='pending'
                         AND created_at<=? AND due_at<=? ORDER BY created_at LIMIT 1000)""",
                    (now, now - OUTBOX_MAX_AGE, now),
                ).rowcount
            if expired:
                LOG.error("Expired %d overdue notification tasks", expired)
            if expired < 1000:
                break
            time.sleep(0.01)
        for _ in range(32):
            if stop_event is not None and stop_event.is_set():
                return 0
            with self.tx() as conn:
                removed = conn.execute(
                    """DELETE FROM notification_outbox WHERE id IN (
                       SELECT id FROM notification_outbox WHERE finished_at < ? LIMIT 1000)""",
                    (now - OUTBOX_HISTORY_DAYS * 86400,),
                ).rowcount
            if removed < 1000:
                break
            time.sleep(0.01)
        deleted = 0
        for table, condition, params in (
            ("events", "severity IN ('critical', 'high') AND status IN ('resolved','ignored') "
             "AND presence_state IN ('na','gone') AND created_at < ?", (high_cutoff,)),
            ("events", "severity = 'medium' AND presence_state IN ('na','gone') AND created_at < ?", (medium_cutoff,)),
            ("events", "severity = 'info' AND presence_state IN ('na','gone') AND created_at < ?", (info_cutoff,)),
            ("sessions", "expires_at <= ?", (now,)),
            ("login_attempts", "ts < ?", (attempt_cutoff,)),
            ("known_login_ips", "last_seen < ?", (now - KNOWN_IP_SECONDS,)),
            ("geoip_cache", "updated_at < ?", (now - 30 * 86400,)),
        ):
            while True:
                guard = self.active(stop_event) if stop_event is not None else nullcontext(True)
                with guard as active:
                    if not active:
                        return deleted
                    with self.tx() as conn:
                        cur = conn.execute(
                            f"""DELETE FROM {table} WHERE rowid IN (
                                   SELECT rowid FROM {table} WHERE {condition} LIMIT 2000
                               )""",
                            params,
                        )
                        batch_size = int(cur.rowcount)
                        if batch_size and table in ("events", "geoip_cache"):
                            self._mark_events_changed()
                if table == "events":
                    deleted += batch_size
                if batch_size < 2000:
                    break
                time.sleep(0.01)
        guard = self.active(stop_event) if stop_event is not None else nullcontext(True)
        with guard as active, self._lock:
            if active:
                with self.tx() as conn:
                    conn.execute("DELETE FROM telegram_messages WHERE event_id NOT IN (SELECT id FROM events)")
                self._conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
        return deleted
