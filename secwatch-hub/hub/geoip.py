"""On-demand asynchronous GeoIP / ASN lookup with SQLite cache."""

import ipaddress
import json
import queue
import threading
from typing import Any, Callable, Dict, Optional
import urllib.request

from hub.config import HubConfig
from hub.db import Database


def is_private_or_special_ip(ip_str: str) -> bool:
    """Return True if the IP is private, loopback, link-local, multicast, or invalid."""
    if not ip_str:
        return True
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def default_http_fetcher(url: str, timeout: float = 4.0) -> Dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": "SecWatch-Hub/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


class GeoIPWorker:
    """Background worker that resolves and caches public IP geo/ASN metadata."""

    def __init__(
        self,
        db: Database,
        config: HubConfig,
        fetcher: Optional[Callable[[str], Dict[str, Any]]] = None,
    ) -> None:
        self.db = db
        self.config = config
        self.fetcher = fetcher or default_http_fetcher
        self._q: "queue.Queue[Optional[str]]" = queue.Queue(maxsize=1024)
        self._inflight: set[str] = set()
        self._lock = threading.Lock()
        self._stop = threading.Event()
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

    def enqueue(self, ip_str: str) -> None:
        """Schedule an IP for geo resolution if not cached."""
        if not ip_str:
            return
        try:
            normalized = str(ipaddress.ip_address(ip_str.strip()))
        except ValueError:
            return

        if is_private_or_special_ip(normalized):
            if self.db.get_geoip(normalized) is None:
                self.db.upsert_geoip(
                    normalized,
                    country_code="LAN",
                    country_name="内网 / 保留地址",
                    is_private=True,
                )
            return

        if not self.config.geoip_enabled or not self.config.geoip_endpoint:
            return

        if self.db.get_geoip(normalized) is not None:
            return

        with self._lock:
            if normalized in self._inflight:
                return
            self._inflight.add(normalized)
        try:
            self._q.put_nowait(normalized)
        except queue.Full:
            with self._lock:
                self._inflight.discard(normalized)

    def resolve_one(self, ip_str: str) -> None:
        """Synchronously resolve and cache one public IP."""
        try:
            url = self.config.geoip_endpoint.format(ip=ip_str)
            data = self.fetcher(url)
            if isinstance(data, dict) and data.get("status", "success") == "success":
                self.db.upsert_geoip(
                    ip_str,
                    country_code=str(data.get("countryCode") or "")[:8],
                    country_name=str(data.get("country") or "")[:64],
                    city=str(data.get("city") or "")[:64],
                    asn=str(data.get("as") or "")[:120],
                    org=str(data.get("org") or "")[:120],
                    is_private=False,
                )
        except Exception:
            pass

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                ip_str = self._q.get(timeout=1.0)
            except queue.Empty:
                continue
            if ip_str is None:
                break
            try:
                self.resolve_one(ip_str)
            finally:
                with self._lock:
                    self._inflight.discard(ip_str)
