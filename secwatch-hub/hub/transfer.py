"""Short-lived, owner-bound baselines for the dashboard and Agent transport."""
from collections import OrderedDict
import gzip
import json
import re
import secrets
import threading
import time
import zlib


def encode(value):
    return json.dumps(value, allow_nan=False, ensure_ascii=False, separators=(",", ":")).encode()


class Baselines:
    """Keep serialized snapshots, never live objects that a handler could mutate."""

    def __init__(self, budget=8 * 1024 * 1024, lifetime=600):
        self.budget = budget
        self.lifetime = lifetime
        self._items = OrderedDict()
        self._size = 0
        self._lock = threading.Lock()

    def put(self, owner, raw, replace=None):
        if len(raw) > min(self.budget, 512 * 1024):
            return ""
        key = secrets.token_urlsafe(16)
        with self._lock:
            now = time.monotonic()
            old = self._items.get(replace) if isinstance(replace, str) else None
            if old and old[1] == owner:
                if old[0] > now and old[2] == raw:
                    return replace
                self._size -= len(self._items.pop(replace)[2])
            while self._items and (self._size + len(raw) > self.budget or len(self._items) >= 512
                                   or next(iter(self._items.values()))[0] <= now):
                self._size -= len(self._items.popitem(last=False)[1][2])
            self._items[key] = (now + self.lifetime, owner, raw)
            self._size += len(raw)
        return key

    def get(self, owner, key):
        if not isinstance(key, str) or len(key) != 22:
            return None
        with self._lock:
            item = self._items.get(key)
            if not item or item[0] <= time.monotonic() or item[1] != owner:
                return None
        return json.loads(item[2])


def inflate(raw, limit):
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    data = decoder.decompress(raw, limit + 1)
    if len(data) > limit:
        raise OverflowError
    if not decoder.eof or decoder.unused_data:
        raise ValueError("invalid gzip member")
    return data


def accepts_gzip(header):
    for value in header.lower().split(","):
        parts = [part.strip() for part in value.split(";")]
        if parts == ["gzip"]:
            return True
        if len(parts) == 2 and parts[0] == "gzip" and re.fullmatch(r"q=(?:0(?:\.\d{0,3})?|1(?:\.0{0,3})?)", parts[1]):
            return float(parts[1][2:]) > 0
    return False


def _changes(old, new, path, out):
    if type(old) is type(new):
        if isinstance(new, dict) and old.keys() == new.keys():
            for key, value in new.items():
                _changes(old[key], value, path + [key], out)
            return
        if isinstance(new, list) and len(old) == len(new):
            for index, value in enumerate(new):
                _changes(old[index], value, path + [index], out)
            return
        if old == new and not isinstance(new, (list, dict)):
            return
    out.append([path, new])


def compact_nodes(nodes):
    # Only for the opt-in dashboard. Diagnostics and management keep full records.
    for node in nodes:
        node.setdefault("visitor_count", len(node.pop("service_clients", [])))
        node.pop("monitored_services", None)
        node.pop("bridge_partial", None)
        node.pop("listening_ports", None)
        node["metrics"] = {k: v for k, v in node["metrics"].items()
                           if k in ("cpu_pct", "mem_pct", "disk_pct")}
        for record in node["collector_health"].values():
            for key in ("received_at", "last_ok_ts", "last_run_ts", "run_received_at", "ok_received_at"):
                record.pop(key, None)
        for key in ("today_rx_bytes", "today_tx_bytes"):
            node["traffic"].pop(key, None)


def dashboard_body(cache, owner, base, data, compress):
    snapshot = encode(data)
    previous = cache.get(owner, base)
    revision = cache.put(owner, snapshot, replace=base)
    result = {"revision": revision, "full": data}
    if revision and previous is not None:
        changes = []
        delta = {"revision": revision, "base": base, "changes": changes}
        if data.keys() == {"events", "total"}:
            # A new row shifts the entire page. Reuse unchanged rows by position
            # in the exact previous page, preserving server-side sort and filters.
            rows = previous["events"]
            by_id = {row["id"]: i for i, row in enumerate(rows)}
            if rows != data["events"]:
                order = []
                for row in data["events"]:
                    index = by_id.get(row["id"])
                    order.append(index if index is not None and rows[index] == row else row)
                delta["rows"] = order
            if previous["total"] != data["total"]:
                changes.append([["total"], data["total"]])
        else:
            _changes(previous, data, [], changes)
        if len(encode(delta)) < len(snapshot):
            result = delta
    raw = encode(result)
    if compress and len(raw) >= 384:
        packed = gzip.compress(raw, compresslevel=3)
        if len(packed) < len(raw):
            return packed, True
    return raw, False


# Events and acknowledgements always travel in full. Never reuse a partial report
# without an explicit base and an explicit list of fields to copy.
SNAPSHOT_FIELDS = frozenset(("os_info", "node_name", "collectors", "listening_ports",
                             "service_clients", "collector_health", "active_findings",
                             "active_finding_keys"))


def expand_report(cache, owner, body, limit):
    previous = cache.get(owner, body.pop("base", None))
    if previous is None:
        raise LookupError
    reuse = body.pop("reuse", None)
    if not isinstance(reuse, list) or len(reuse) > len(SNAPSHOT_FIELDS):
        raise ValueError
    for name in reuse:
        if not isinstance(name, str) or name not in SNAPSHOT_FIELDS or name not in previous or name in body:
            raise ValueError
        body[name] = previous[name]
    if len(encode(body)) > limit:
        raise OverflowError
