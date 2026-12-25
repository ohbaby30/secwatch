"""Configuration loader for SecWatch Hub."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import math
import os
import re


HUB_VERSION = "4.13.3"
MAX_NOTIFY_COOLDOWN = 7 * 86400
TELEGRAM_TOKEN_PATTERN = re.compile(r"[0-9]+:[A-Za-z0-9_-]{20,}")


def parse_telegram_user_ids(value: str) -> tuple[int, ...]:
    if isinstance(value, str):
        if not value.strip():
            return ()
        ids = [part.strip() for part in value.split(",")]
        if len(ids) <= 256 and all(re.fullmatch(r"[0-9]{1,16}", part) and int(part) > 0 for part in ids):
            return tuple(dict.fromkeys(map(int, ids)))
    raise ValueError("Telegram 用户 ID 必须是逗号分隔的正整数，最多填写 256 个")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(value, minimum)


def _env_float(name: str, default: float, minimum: float = 0.0, maximum: float = 1_000_000.0) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = float(raw.strip())
    except ValueError:
        return default
    if not math.isfinite(value) or value < minimum or value > maximum:
        return default
    return value


@dataclass(frozen=True)
class HubConfig:
    """Immutable runtime configuration for SecWatch Hub."""

    host: str
    port: int
    db_path: str
    admin_user: str
    admin_pass: str
    trust_proxy: bool
    secure_cookie: bool
    offline_seconds: int
    retention_high_days: int
    retention_medium_days: int
    retention_info_days: int
    geoip_enabled: bool
    geoip_endpoint: str
    telegram_bot_token: str
    telegram_chat_id: str
    webhook_url: str
    notify_cooldown_seconds: int
    mask_node_ip: bool = True
    max_body_bytes: int = 2 * 1024 * 1024
    max_sse_clients: int = 32
    session_ttl_seconds: int = 7 * 24 * 3600
    login_window_seconds: int = 15 * 60
    login_max_failures: int = 5
    login_lock_seconds: int = 15 * 60
    login_username_window_seconds: int = 5 * 60
    login_username_max_failures: int = 10
    login_username_lock_seconds: int = 60
    login_global_window_seconds: int = 60
    login_global_soft_failures: int = 20
    login_global_max_failures: int = 60
    trusted_proxies: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    ingest_requests_per_minute: int = 60
    ingest_events_per_minute: int = 2000
    telegram_interactive: bool = True
    telegram_group_actions: bool = False
    telegram_allowed_user_ids: tuple[int, ...] = ()
    allow_private_webhook: bool = False
    daily_traffic_alert_gb: float = 100.0
    disk_alert_pct: float = 90.0
    memory_alert_pct: float = 95.0
    load_alert_pct: float = 100.0
    notify_recovery: bool = True


def load_config() -> HubConfig:
    """Load configuration from environment variables with safe defaults."""
    proxy_entries = os.environ.get("SECWATCH_TRUSTED_PROXIES", "").strip()
    try:
        if "%" in proxy_entries:
            raise ValueError
        trusted_proxies = tuple(
            ipaddress.ip_network(entry.strip(), strict=False)
            for entry in proxy_entries.split(",") if entry.strip()
        )
        if proxy_entries and not trusted_proxies:
            raise ValueError
    except ValueError:
        raise ValueError("SECWATCH_TRUSTED_PROXIES 必须为逗号分隔的 IP 或 CIDR") from None
    return HubConfig(
        host=os.environ.get("SECWATCH_HOST", "0.0.0.0").strip() or "0.0.0.0",
        port=_env_int("SECWATCH_PORT", 8780, minimum=1),
        db_path=os.environ.get("SECWATCH_DB_PATH", "/data/secwatch.db").strip() or "/data/secwatch.db",
        admin_user=os.environ.get("SECWATCH_ADMIN_USER", "admin").strip() or "admin",
        admin_pass=os.environ.get("SECWATCH_ADMIN_PASS", "").strip(),
        trust_proxy=_env_bool("SECWATCH_TRUST_PROXY", True),
        secure_cookie=_env_bool("SECWATCH_SECURE_COOKIE", True),
        offline_seconds=_env_int("SECWATCH_OFFLINE_SECONDS", 90, minimum=15),
        retention_high_days=_env_int("SECWATCH_RETENTION_HIGH_DAYS", 30, minimum=1),
        retention_medium_days=_env_int("SECWATCH_RETENTION_MEDIUM_DAYS", 14, minimum=1),
        retention_info_days=_env_int("SECWATCH_RETENTION_INFO_DAYS", 7, minimum=1),
        geoip_enabled=_env_bool("SECWATCH_GEOIP_ENABLED", True),
        geoip_endpoint=os.environ.get(
            "SECWATCH_GEOIP_ENDPOINT",
            "https://ipwho.is/{ip}?lang=zh-CN",
        ).strip(),
        telegram_bot_token=os.environ.get("SECWATCH_TELEGRAM_BOT_TOKEN", "").strip(),
        telegram_chat_id=os.environ.get("SECWATCH_TELEGRAM_CHAT_ID", "").strip(),
        telegram_interactive=_env_bool("SECWATCH_TELEGRAM_INTERACTIVE", True),
        telegram_group_actions=_env_bool("SECWATCH_TELEGRAM_GROUP_ACTIONS", False),
        telegram_allowed_user_ids=parse_telegram_user_ids(os.environ.get("SECWATCH_TELEGRAM_ALLOWED_USER_IDS", "")),
        webhook_url=os.environ.get("SECWATCH_WEBHOOK_URL", "").strip(),
        notify_cooldown_seconds=_env_int("SECWATCH_NOTIFY_COOLDOWN_SECONDS", 300, minimum=0),
        notify_recovery=_env_bool("SECWATCH_NOTIFY_RECOVERY", True),
        daily_traffic_alert_gb=_env_float("SECWATCH_DAILY_TRAFFIC_ALERT_GB", 100.0, minimum=0.0),
        disk_alert_pct=_env_float("SECWATCH_DISK_ALERT_PCT", 90.0, maximum=100.0),
        memory_alert_pct=_env_float("SECWATCH_MEMORY_ALERT_PCT", 95.0, maximum=100.0),
        load_alert_pct=_env_float("SECWATCH_LOAD_ALERT_PCT", 100.0, maximum=100.0),
        mask_node_ip=_env_bool("SECWATCH_MASK_NODE_IP", True),
        login_username_max_failures=_env_int("SECWATCH_LOGIN_USERNAME_MAX_FAILURES", 10, minimum=0),
        login_username_lock_seconds=_env_int("SECWATCH_LOGIN_USERNAME_LOCK_SECONDS", 60, minimum=1),
        login_global_soft_failures=_env_int("SECWATCH_LOGIN_GLOBAL_SOFT_FAILURES", 20, minimum=0),
        login_global_max_failures=_env_int("SECWATCH_LOGIN_GLOBAL_MAX_FAILURES", 60, minimum=0),
        allow_private_webhook=_env_bool("SECWATCH_ALLOW_PRIVATE_WEBHOOK", False),
        trusted_proxies=trusted_proxies,
    )
