"""Telegram Bot and generic Webhook notifier with cooldown deduplication."""

import json
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple
import urllib.request

from hub.config import HubConfig
from hub.db import Database


def default_http_post(url: str, payload: Dict[str, Any], timeout: float = 5.0) -> Tuple[bool, str]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "SecWatch-Hub/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return 200 <= resp.status < 300, f"HTTP {resp.status}"


class Notifier:
    """Dispatches high-severity alerts with per-(node, rule, src_ip) cooldown."""

    def __init__(
        self,
        db: Database,
        config: HubConfig,
        poster: Optional[Callable[[str, Dict[str, Any]], Tuple[bool, str]]] = None,
    ) -> None:
        self.db = db
        self.config = config
        self.poster = poster or default_http_post
        self._lock = threading.Lock()
        self._last_sent: Dict[Tuple[str, str, str], float] = {}

    def get_effective_settings(self) -> Dict[str, Any]:
        stored = self.db.get_settings()
        tg_token = stored.get("telegram_bot_token") if "telegram_bot_token" in stored else self.config.telegram_bot_token
        tg_chat = stored.get("telegram_chat_id") if "telegram_chat_id" in stored else self.config.telegram_chat_id
        webhook = stored.get("webhook_url") if "webhook_url" in stored else self.config.webhook_url
        cooldown_raw = stored.get("notify_cooldown_seconds")
        try:
            cooldown = int(cooldown_raw) if cooldown_raw is not None else self.config.notify_cooldown_seconds
        except ValueError:
            cooldown = self.config.notify_cooldown_seconds

        return {
            "telegram_bot_token": tg_token or "",
            "telegram_chat_id": tg_chat or "",
            "webhook_url": webhook or "",
            "notify_cooldown_seconds": max(0, cooldown),
        }

    def should_notify(self, event: Dict[str, Any]) -> bool:
        if event.get("status") == "ignored":
            return False
        if event.get("severity") not in {"critical", "high"}:
            return False

        cfg = self.get_effective_settings()
        has_tg = bool(cfg["telegram_bot_token"] and cfg["telegram_chat_id"])
        has_wh = bool(cfg["webhook_url"])
        if not (has_tg or has_wh):
            return False

        cooldown = int(cfg["notify_cooldown_seconds"])
        key = (
            str(event.get("node_id") or ""),
            str(event.get("rule_id") or ""),
            str(event.get("src_ip") or ""),
        )
        now = time.monotonic()
        with self._lock:
            last = self._last_sent.get(key)
            if last is not None and (now - last) < cooldown:
                return False
            self._last_sent[key] = now
        return True

    def notify_event_async(self, event: Dict[str, Any]) -> None:
        if not self.should_notify(event):
            return
        threading.Thread(
            target=self._send_all,
            args=(event,),
            name="notifier-send",
            daemon=True,
        ).start()

    def _format_text(self, event: Dict[str, Any]) -> str:
        sev = str(event.get("severity") or "").upper()
        node = event.get("node_name") or event.get("node_id") or "-"
        rule_id = event.get("rule_id") or "-"
        title = event.get("title") or "-"
        src_ip = event.get("src_ip") or "-"
        summary = event.get("summary") or ""
        return (
            f"[SecWatch {sev}] {title}\n"
            f"节点: {node}\n"
            f"规则: {rule_id}\n"
            f"来源IP: {src_ip}\n"
            f"详情: {summary}"
        )

    def _send_all(self, event: Dict[str, Any]) -> Dict[str, str]:
        cfg = self.get_effective_settings()
        results: Dict[str, str] = {}
        text = self._format_text(event)

        if cfg["telegram_bot_token"] and cfg["telegram_chat_id"]:
            tg_url = f"https://api.telegram.org/bot{cfg['telegram_bot_token']}/sendMessage"
            try:
                ok, msg = self.poster(
                    tg_url,
                    {
                        "chat_id": cfg["telegram_chat_id"],
                        "text": text,
                        "disable_web_page_preview": True,
                    },
                )
                results["telegram"] = "ok" if ok else f"failed: {msg}"
            except Exception as exc:
                results["telegram"] = f"error: {exc}"

        if cfg["webhook_url"]:
            try:
                ok, msg = self.poster(
                    cfg["webhook_url"],
                    {
                        "source": "secwatch",
                        "text": text,
                        "event": event,
                    },
                )
                results["webhook"] = "ok" if ok else f"failed: {msg}"
            except Exception as exc:
                results["webhook"] = f"error: {exc}"

        return results

    def send_test(self) -> Dict[str, Any]:
        cfg = self.get_effective_settings()
        if not ((cfg["telegram_bot_token"] and cfg["telegram_chat_id"]) or cfg["webhook_url"]):
            return {"ok": False, "error": "尚未配置 Telegram Bot 或 Webhook URL"}

        sample = {
            "node_id": "hub",
            "node_name": "SecWatch Hub",
            "rule_id": "TEST-000",
            "severity": "high",
            "title": "SecWatch 测试告警消息",
            "src_ip": "127.0.0.1",
            "summary": "这是一条来自 SecWatch 安全看板的连通性测试消息。",
        }
        results = self._send_all(sample)
        all_ok = bool(results) and all(v == "ok" for v in results.values())
        return {"ok": all_ok, "results": results}
