"""On-demand asynchronous GeoIP / ASN lookup with SQLite cache."""

import ipaddress
import json
import logging
import queue
import re
import threading
import time
from typing import Any, Callable, Dict, Optional
import urllib.request
from urllib.parse import urlsplit

from hub.config import HubConfig
from hub import i18n
from hub.db import Database
from hub.notifier import NoRedirectHandler, is_http_url

LOG = logging.getLogger(__name__)
MAX_RESPONSE_BYTES = 64 * 1024
GEOIP_PENDING_PER_NODE = 16
GEOIP_LOOKUPS_PER_NODE_PER_MINUTE = 32
MAX_FAILURE_BACKOFF = 60
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def is_private_or_special_ip(ip_str: str) -> bool:
    """Return True if the IP is private, loopback, link-local, multicast, or invalid."""
    if not ip_str:
        return True
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return True
    check_addr = getattr(addr, "ipv4_mapped", None) or addr
    return (
        (isinstance(check_addr, ipaddress.IPv4Address) and check_addr in CGNAT_NETWORK)
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def default_http_fetcher(url: str, timeout: float = 4.0) -> Dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": "SecWatch-Hub/1.0"})
    deadline = time.monotonic() + timeout
    with urllib.request.build_opener(NoRedirectHandler()).open(req, timeout=timeout) as resp:
        raw = bytearray()
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError("GeoIP response deadline exceeded")
            chunk = resp.read1(min(8192, MAX_RESPONSE_BYTES + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise ValueError("GeoIP response exceeds 64 KiB")
        return json.loads(raw.decode("utf-8"))


class GeoIPWorker:
    """Background worker that resolves and caches public IP geo/ASN metadata."""

    def __init__(
        self,
        db: Database,
        config: HubConfig,
        fetcher: Optional[Callable[[str], Dict[str, Any]]] = None,
        *, stop_event: Optional[threading.Event] = None,
    ) -> None:
        self.db = db
        self.config = config
        endpoint = config.geoip_endpoint
        self._endpoint = ""
        if config.geoip_enabled and endpoint:
            try:
                url = urlsplit(endpoint)
                if (url.scheme == "https" and is_http_url(endpoint) and not url.username
                        and url.password is None and "{" not in url.netloc):
                    self._endpoint = endpoint
                else:
                    LOG.warning("GeoIP disabled: endpoint must use HTTPS with a fixed host")
            except ValueError:
                LOG.warning("GeoIP disabled: invalid endpoint")
        self.fetcher = fetcher or default_http_fetcher
        self._q: "queue.Queue[Optional[tuple[str, str]]]" = queue.Queue(maxsize=1024)
        self._inflight: set[str] = set()
        self._pending: Dict[str, int] = {}
        self._node_usage: Dict[str, int] = {}
        self._minute = -1
        self._lock = threading.Lock()
        self._stop = stop_event or threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name="geoip-worker", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._q.put_nowait(None)
        except queue.Full:
            pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def enqueue(self, ip_str: str, *, node_id: str = "hub") -> None:
        """Schedule an IP for geo resolution if not cached in the Hub language."""
        if not ip_str or len(ip_str) > 45 or "%" in ip_str or self._stop.is_set():
            return
        try:
            normalized = str(ipaddress.ip_address(ip_str.strip()))
        except ValueError:
            return

        private = is_private_or_special_ip(normalized)
        if not private and not self._endpoint:
            return

        with self.db.active(self._stop) as active:
            if not active:
                return
            lang = self.db.ui_language() or "zh"
            cached = self.db.get_geoip(normalized)
            if cached is not None:
                stale_apnic = (
                    not cached.get("is_private")
                    and not (cached.get("city") or cached.get("city_en"))
                    and str(cached.get("org") or "").strip().lower() == "asia pacific network information centre"
                )
                if not stale_apnic and not i18n.geo_missing(cached, lang):
                    return

        with self._lock:
            minute = int(time.monotonic()) // 60
            if minute != self._minute:
                self._minute = minute
                self._node_usage.clear()
            count = self._node_usage.get(node_id, 0)
            pending = self._pending.get(node_id, 0)
            if (
                normalized in self._inflight or count >= GEOIP_LOOKUPS_PER_NODE_PER_MINUTE
                or pending >= GEOIP_PENDING_PER_NODE
            ):
                return
            if not private:
                try:
                    self._q.put_nowait((normalized, node_id))
                except queue.Full:
                    return
            self._inflight.add(normalized)
            self._pending[node_id] = pending + 1
            self._node_usage[node_id] = count + 1
        if private:
            try:
                with self.db.active(self._stop) as active:
                    if active:
                        self.db.upsert_geoip(normalized, country_code="LAN", country_name="内网 / 保留地址", is_private=True)
            finally:
                self._finish(normalized, node_id)

    def _finish(self, ip_str: str, node_id: str) -> None:
        with self._lock:
            self._inflight.discard(ip_str)
            if self._pending[node_id] == 1:
                self._pending.pop(node_id)
            else:
                self._pending[node_id] -= 1

    def resolve_one(self, ip_str: str) -> bool:
        """Synchronously resolve and cache one public IP."""
        if self._stop.is_set() or not self._endpoint:
            return False
        try:
            url = self._endpoint.format(ip=ip_str)
            lang = self.db.ui_language() or "zh"
            if lang == "en":
                url = re.sub(r"([?&]lang=)[^&#]*", r"\g<1>en", url)
            data = self.fetcher(url)
            if not isinstance(data, dict) or data.get("success") is False or data.get("status", "success") != "success":
                return False
            connection = data.get("connection")
            if not isinstance(connection, dict):
                connection = {}
            code = str(data.get("country_code") or data.get("countryCode") or "")[:8]
            country = str(data.get("country") or "")[:64]
            city = str(data.get("city") or data.get("region") or data.get("regionName") or "")[:64]
            if lang == "en":
                # Custom endpoints may ignore the language.
                country, city = ("" if i18n.HAN.search(name) else name for name in (country, city))
            # "-" records a completed lookup without a usable name. The dashboard falls back to the country code.
            country = country or "-"
            with self.db.active(self._stop) as active:
                if not active:
                    return False
                self.db.upsert_geoip(
                    ip_str,
                    country_code=code,
                    country_name=country,
                    city=city,
                    lang=lang,
                    asn=str(connection.get("asn") or data.get("as") or "")[:120],
                    org=str(connection.get("isp") or data.get("isp") or connection.get("org") or data.get("org") or "")[:120],
                    is_private=False,
                )
            return True
        except Exception as exc:
            LOG.warning("GeoIP lookup failed (%s)", type(exc).__name__)
            return False

    def _run(self) -> None:
        backoff = 0
        while not self._stop.is_set():
            try:
                item = self._q.get(timeout=1.0)
            except queue.Empty:
                continue
            if item is None:
                break
            ip_str, node_id = item
            try:
                if self._stop.is_set():
                    break
                success = self.resolve_one(ip_str)
            finally:
                self._finish(ip_str, node_id)
            backoff = 0 if success else min(MAX_FAILURE_BACKOFF, max(1, backoff * 2))
            if backoff and self._stop.wait(backoff):
                break
