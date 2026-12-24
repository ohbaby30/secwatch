"""Temporary viewers. Guest credentials and sessions never enter the admin tables."""
import ipaddress
import re
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS guests (
 id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL, note TEXT NOT NULL, expires_at INTEGER NOT NULL,
 enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, version INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS guest_sessions (
 token_hash TEXT PRIMARY KEY, guest_id INTEGER NOT NULL REFERENCES guests(id) ON DELETE CASCADE,
 expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS guest_sess_user ON guest_sessions(guest_id);
CREATE TABLE IF NOT EXISTS guest_audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
 action TEXT NOT NULL, target TEXT NOT NULL, ip TEXT NOT NULL
);
"""


def audit(conn, actor, action, target, ip):
    conn.execute("INSERT INTO guest_audit(ts,actor,action,target,ip) VALUES(?,?,?,?,?)",
                 (int(time.time()), actor, action, target, (ip or "")[:64]))
    conn.execute("DELETE FROM guest_audit WHERE id <= (SELECT MAX(id) FROM guest_audit) - 2000")


def accounts(db):
    with db.tx() as conn:
        rows = conn.execute("""SELECT id,username,note,enabled,expires_at,created_at
                               FROM guests ORDER BY id DESC""")
        items = [dict(r) for r in rows]
        log = conn.execute("SELECT ts,actor,action,target,ip FROM guest_audit ORDER BY id DESC LIMIT 100")
        return dict(accounts=items, audit=[dict(r) for r in log], now=int(time.time()))


def change(db, data, actor, ip, password_hash=None):
    """Called under the admin session revalidation transaction."""
    action = data.get("action")
    hours = data.get("hours")
    if action not in ("create", "extend", "enable", "disable", "delete"):
        raise ValueError("未知操作")
    if action in ("create", "extend") and (type(hours) is not int or not 1 <= hours <= 8760):
        raise ValueError("有效期须为 1 至 8760 个整小时")
    now = int(time.time())
    with db.tx() as conn:
        if action == "create":
            name, note = data.get("username"), data.get("note", "")
            if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,48}", name):
                raise ValueError("账号限 1 至 48 位英文字母、数字、点、下划线或短横线")
            if not isinstance(note, str) or len(note) > 120 or not password_hash:
                raise ValueError("请检查密码和备注（最多 120 字）")
            if conn.execute("SELECT 1 FROM users WHERE username=? COLLATE NOCASE UNION ALL "
                            "SELECT 1 FROM guests WHERE username=?", (name, name)).fetchone():
                raise ValueError("账号已存在")
            conn.execute("INSERT INTO guests(username,password_hash,note,expires_at,created_at) VALUES(?,?,?,?,?)",
                         (name, password_hash, note.strip(), now + hours * 3600, now))
        else:
            gid = data.get("id")
            if type(gid) is not int or not 0 < gid < 2**63:
                raise ValueError("无效的体验账号")
            row = conn.execute("SELECT * FROM guests WHERE id=?", (gid,)).fetchone()
            if not row:
                raise ValueError("体验账号不存在")
            name = row["username"]
            # Never revive a previously expired or revoked session on renewal.
            if action != "extend" or row["expires_at"] <= now:
                conn.execute("DELETE FROM guest_sessions WHERE guest_id=?", (gid,))
            if action == "delete":
                conn.execute("DELETE FROM guests WHERE id=?", (gid,))
            elif action == "extend":
                expiry = max(now, row["expires_at"]) + hours * 3600
                if expiry > now + 8760 * 3600:
                    raise ValueError("剩余有效期不能超过 365 天")
                conn.execute("UPDATE guests SET expires_at=?,version=version+1 WHERE id=?", (expiry, gid))
            else:
                conn.execute("UPDATE guests SET enabled=?,version=version+1 WHERE id=?", (action == "enable", gid))
        audit(conn, actor, action, name, ip)


def credential(db, username):
    with db.tx() as conn:
        row = conn.execute("SELECT id,username,password_hash,version FROM guests WHERE username=? "
                           "AND enabled=1 AND expires_at>?", (username, int(time.time()))).fetchone()
        return dict(row) if row else None


def sign_in(db, guest, digest, ttl, ip):
    with db.tx() as conn:
        now = int(time.time())
        conn.execute("DELETE FROM guest_sessions WHERE expires_at<=?", (now,))
        res = conn.execute("""INSERT INTO guest_sessions(token_hash,guest_id,expires_at)
                            SELECT ?,id,? FROM guests WHERE id=? AND version=? AND enabled=1 AND expires_at>?""",
                           (digest, now + ttl, guest["id"], guest["version"], now))
        if not res.rowcount:
            return False
        audit(conn, guest["username"], "login", guest["username"], ip)
        return True


def session(db, digest):
    with db.tx() as conn:
        now = int(time.time())
        row = conn.execute("""SELECT g.username,g.expires_at,s.expires_at AS session_end
                             FROM guest_sessions s JOIN guests g ON g.id=s.guest_id
                             WHERE s.token_hash=? AND g.enabled=1 AND g.expires_at>? AND s.expires_at>?""",
                           (digest, now, now)).fetchone()
        return dict(row, now=now, guest=True) if row else None


HEALTH = ("ssh", "fim", "proc", "network", "docker", "web", "firewall", "frp")
SERVICES = ("xray sing-box v2ray frps hysteria hysteria2 tuic trojan realm gost snell-server "
            "ssserver ss-server go-shadowsocks2 trojan-go tuic-server brook anytls-server shadow-tls "
            "danted 3proxy").split()


def dashboard(db, public_node, selected):
    """Explicit allow-list, no raw node data, browser IDs, event details or agent labels."""
    data = db.get_dashboard_summary(mask_node_ip=True, guest=True)
    nodes = []
    aliases = {}
    ids = []
    for n in data["nodes"]:
        if not n["enabled"]:
            continue
        ids.append(n["id"])
        aliases[n["id"]] = len(ids)
        public_node(n)
        health = {}
        for key, rec in n.get("collector_health", {}).items():
            if key not in HEALTH:
                continue
            if not rec.get("degraded") and rec.get("reason") in ("not_configured", "not_installed"):
                continue
            health[key] = bool(rec.get("status") == "ok" and not rec.get("degraded") and not rec.get("stale"))
        online = n["status"] == "online"
        services = sorted({s["name"] for s in n.get("monitored_services", []) if s["name"] in SERVICES})
        nodes.append(dict(online=online, health=health,
                          services=services if online and health.get("network") else [],
                          metrics={k: n["metrics"].get(k) for k in ("cpu_pct", "mem_pct", "disk_pct")},
                          traffic={k: n["traffic"].get(k) for k in ("today_total_bytes", "rx_bps", "tx_bps")}))
    selected = selected if 1 <= selected <= len(ids) else 1
    day = db.traffic_today(ids[selected - 1]) if ids else None
    points = [[p["ts"], p["rx_bytes_per_sec"], p["tx_bytes_per_sec"]] for p in day["points"]] if day else []
    visitors = {}
    for v in data["active_service_visitors"]:
        if v["node_id"] not in aliases:
            continue
        key = (aliases[v["node_id"]], v["ip"])
        visitors[key] = visitors.get(key, 0) + v["connections"]
    return dict(nodes=nodes, selected=selected, points=points,
                attacks=data["kpi"]["attacks_24h"],
                trend=[[p["high"], p["other"]] for p in data["trend_24h"]],
                visitors=[dict(node=k[0], connections=count) for k, count in visitors.items()])


_IPV4 = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")


def redact(db, payload):
    """Project a fresh response, including addresses embedded in logs and exports."""
    with db.tx() as conn:
        hosts = {r[0] for r in conn.execute("SELECT ip FROM nodes WHERE ip != ''")}

    def mask(ip):
        if _IPV4.fullmatch(ip):
            return ip.rsplit(".", 2)[0] + ".*.*"
        return "***" if ip else ""

    def visitor_pattern(ip):
        """Match every spelling of a service visitor address, including compressed IPv6."""
        forms = {ip}
        try:
            addr = ipaddress.ip_address(ip)
            forms |= {str(addr), addr.exploded}
        except ValueError:
            pass
        return re.compile("|".join(re.escape(form) for form in sorted(forms, key=len, reverse=True)), re.I)

    def visit(value, context="", visitor=None):
        def text(item):
            if visitor:
                item = visitor.sub(lambda m: mask(m[0]), item)
            return _IPV4.sub(lambda m: mask(m[0]) if m[0] in hosts else m[0], item)

        if isinstance(value, list):
            return [visit(item, context, visitor) for item in value]
        if isinstance(value, dict):
            if value.get("rule_id") == "SVC-501" and value.get("src_ip"):
                visitor = visitor_pattern(str(value["src_ip"]))
            result = {}
            for key, item in value.items():
                field = key.lower()
                if field in ("node_ip", "vps_ip", "visitor_ip") or (
                    field == "ip" and context in ("nodes", "node", "active_service_visitors", "service_clients")
                ):
                    result[key] = mask(item) if isinstance(item, str) else ""
                else:
                    result[text(key)] = visit(item, field, visitor)
            return result
        return text(value) if isinstance(value, str) else value

    return visit(payload)
