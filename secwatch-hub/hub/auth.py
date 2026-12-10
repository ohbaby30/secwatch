"""Authentication, anti-bruteforce, RFC 6238 TOTP 2FA, CSRF, and agent token helpers."""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Any, Callable, Dict, Optional, Tuple
import urllib.parse

from hub.config import HubConfig
from hub.db import Database


PBKDF2_ITERATIONS = 200_000


def hash_password(password: str) -> str:
    """Hash password with PBKDF2-HMAC-SHA256 and random 16-byte salt."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return (
        f"pbkdf2_sha256${PBKDF2_ITERATIONS}$"
        f"{base64.b64encode(salt).decode('ascii')}$"
        f"{base64.b64encode(dk).decode('ascii')}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification against PBKDF2 hash."""
    try:
        scheme, iters_str, salt_b64, dk_b64 = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iters = int(iters_str)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
    except Exception:
        return False

    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
    return hmac.compare_digest(actual, expected)


def sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# --- RFC 6238 TOTP (2FA) using stdlib only ---


def generate_totp_secret() -> str:
    """Generate a 160-bit Base32 TOTP secret (unpadded)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _decode_base32(secret: str) -> bytes:
    cleaned = secret.strip().replace(" ", "").upper()
    pad_len = (-len(cleaned)) % 8
    return base64.b32decode(cleaned + ("=" * pad_len), casefold=True)


def totp_code(secret: str, for_time: Optional[int] = None, step: int = 30, digits: int = 6) -> str:
    """Compute a 6-digit TOTP code for the given Base32 secret."""
    key = _decode_base32(secret)
    ts = int(time.time()) if for_time is None else int(for_time)
    counter = ts // step
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code_int).zfill(digits)


def verify_totp(secret: str, code: str, window: int = 1, for_time: Optional[int] = None) -> bool:
    """Verify a 6-digit TOTP code within +/- window 30s steps."""
    if not secret or not code:
        return False
    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False
    ts = int(time.time()) if for_time is None else int(for_time)
    try:
        for delta in range(-window, window + 1):
            expected = totp_code(secret, for_time=ts + delta * 30)
            if hmac.compare_digest(cleaned, expected):
                return True
    except Exception:
        return False
    return False


def build_otpauth_uri(username: str, secret: str, issuer: str = "SecWatch") -> str:
    label = urllib.parse.quote(f"{issuer}:{username}")
    iss_q = urllib.parse.quote(issuer)
    return f"otpauth://totp/{label}?secret={secret}&issuer={iss_q}&algorithm=SHA1&digits=6&period=30"


def ensure_initial_admin(db: Database, config: HubConfig) -> Optional[str]:
    """Ensure an admin account exists. Returns generated password once if created without env."""
    if db.count_users() > 0:
        return None
    if config.admin_pass:
        db.create_user(config.admin_user, hash_password(config.admin_pass))
        return None
    generated = secrets.token_urlsafe(16)
    db.create_user(config.admin_user, hash_password(generated))
    return generated


def check_login_rate_limit(db: Database, config: HubConfig, ip: str) -> Tuple[bool, int]:
    """Return (allowed, retry_after_seconds)."""
    now = int(time.time())
    window_start = now - config.login_window_seconds
    failures = db.count_recent_login_failures(ip, window_start)
    if failures < config.login_max_failures:
        return True, 0
    last_fail = db.last_login_failure_ts(ip)
    unlock_at = last_fail + config.login_lock_seconds
    if now < unlock_at:
        return False, unlock_at - now
    return True, 0


def attempt_login(
    db: Database,
    config: HubConfig,
    *,
    username: str,
    password: str,
    ip: str,
    user_agent: str,
    totp_input: str = "",
    on_lockout: Optional[Callable[[str, int], None]] = None,
) -> Dict[str, Any]:
    """Authenticate user with optional TOTP 2FA. Returns structured result dict."""
    allowed, retry_after = check_login_rate_limit(db, config, ip)
    if not allowed:
        return {
            "ok": False,
            "token": None,
            "error": f"登录失败次数过多，请在 {retry_after} 秒后重试",
            "status": 429,
            "totp_required": False,
            "is_new_ip": False,
        }

    user = db.get_user_by_username(username)
    if not user or not verify_password(password, user["password_hash"]):
        db.record_login_attempt(ip, success=False, username=username, user_agent=user_agent, reason="bad_password")
        failures = db.count_recent_login_failures(ip, int(time.time()) - config.login_window_seconds)
        if failures == config.login_max_failures and on_lockout is not None:
            on_lockout(ip, failures)
        return {
            "ok": False,
            "token": None,
            "error": "用户名或密码错误",
            "status": 401,
            "totp_required": False,
            "is_new_ip": False,
        }

    if user.get("totp_enabled") and user.get("totp_secret"):
        if not totp_input.strip():
            return {
                "ok": False,
                "token": None,
                "error": "请输入两步验证码",
                "status": 200,
                "totp_required": True,
                "is_new_ip": False,
            }
        if not verify_totp(str(user["totp_secret"]), totp_input):
            db.record_login_attempt(ip, success=False, username=username, user_agent=user_agent, reason="invalid_2fa")
            failures = db.count_recent_login_failures(ip, int(time.time()) - config.login_window_seconds)
            if failures == config.login_max_failures and on_lockout is not None:
                on_lockout(ip, failures)
            return {
                "ok": False,
                "token": None,
                "error": "两步验证码错误",
                "status": 401,
                "totp_required": True,
                "is_new_ip": False,
            }

    any_prior, ip_seen = db.has_prior_successful_login(ip)
    is_new_ip = bool(any_prior and not ip_seen)
    db.record_login_attempt(ip, success=True, username=username, user_agent=user_agent, reason="ok")
    token = secrets.token_urlsafe(32)
    expires_at = int(time.time()) + config.session_ttl_seconds
    db.create_session(sha256_hex(token), int(user["id"]), ip, user_agent, expires_at)
    return {
        "ok": True,
        "token": token,
        "error": "",
        "status": 200,
        "totp_required": False,
        "is_new_ip": is_new_ip,
    }


def generate_agent_token() -> Tuple[str, str]:
    """Return (plaintext_token, sha256_hash)."""
    token = secrets.token_hex(32)
    return token, sha256_hex(token)
