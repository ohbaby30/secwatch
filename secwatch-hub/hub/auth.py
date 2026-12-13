"""Authentication, anti-bruteforce, RFC 6238 TOTP 2FA, CSRF, and agent token helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
import urllib.parse

from hub.config import HubConfig
from hub.db import Database


PBKDF2_ITERATIONS = 200_000
DUMMY_PASSWORD_HASH = (
    f"pbkdf2_sha256${PBKDF2_ITERATIONS}$"
    "AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
)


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


def match_totp_step(
    secret: str, code: str, window: int = 1, for_time: Optional[int] = None,
) -> Optional[int]:
    """Return the matching counter within +/- window 30s steps."""
    if not secret or not code:
        return None
    cleaned = code.strip().replace(" ", "")
    if len(cleaned) != 6 or not cleaned.isascii() or not cleaned.isdigit():
        return None
    ts = int(time.time()) if for_time is None else int(for_time)
    try:
        # Use the newest match if adjacent counters happen to produce the same code.
        for counter in range(ts // 30 + window, max(-1, ts // 30 - window - 1), -1):
            expected = totp_code(secret, for_time=counter * 30)
            if hmac.compare_digest(cleaned, expected):
                return counter
    except (ValueError, struct.error):
        return None
    return None


def verify_totp(secret: str, code: str, window: int = 1, for_time: Optional[int] = None) -> bool:
    return match_totp_step(secret, code, window, for_time) is not None


def build_otpauth_uri(username: str, secret: str, issuer: str = "SecWatch") -> str:
    label = urllib.parse.quote(f"{issuer}:{username}")
    iss_q = urllib.parse.quote(issuer)
    return f"otpauth://totp/{label}?secret={secret}&issuer={iss_q}&algorithm=SHA1&digits=6&period=30"


# --- 128-bit single-use TOTP recovery codes (Crockford Base32) ---

CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
RECOVERY_CODE_LENGTH = 26  # 26 * 5 = 130 bits capacity for 128-bit random value
RECOVERY_CODE_COUNT = 10
RECOVERY_SESSION_TTL_SECONDS = 1800


def generate_recovery_code() -> str:
    """Generate one 128-bit cryptographically random Crockford Base32 recovery code."""
    value = int.from_bytes(secrets.token_bytes(16), "big")
    chars = []
    for _ in range(RECOVERY_CODE_LENGTH):
        chars.append(CROCKFORD_ALPHABET[value & 31])
        value >>= 5
    raw = "".join(reversed(chars))
    return f"{raw[0:5]}-{raw[5:10]}-{raw[10:15]}-{raw[15:20]}-{raw[20:26]}"


def normalize_recovery_code(code: str) -> str:
    """Normalize user-entered Crockford Base32 recovery code; return '' if invalid."""
    if not isinstance(code, str):
        return ""
    cleaned = code.strip().upper().replace("-", "").replace(" ", "")
    if not cleaned:
        return ""
    cleaned = cleaned.replace("O", "0").replace("I", "1").replace("L", "1")
    if len(cleaned) != RECOVERY_CODE_LENGTH or any(ch not in CROCKFORD_ALPHABET for ch in cleaned):
        return ""
    return cleaned


def hash_recovery_code(code: str) -> str:
    norm = normalize_recovery_code(code)
    return sha256_hex(norm) if norm else ""


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> Tuple[List[str], List[str]]:
    """Return (plaintext_codes, sha256_hashes) with guaranteed uniqueness."""
    codes: List[str] = []
    hashes: List[str] = []
    seen = set()
    while len(codes) < count:
        code = generate_recovery_code()
        digest = hash_recovery_code(code)
        if digest and digest not in seen:
            seen.add(digest)
            codes.append(code)
            hashes.append(digest)
    return codes, hashes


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


def check_login_rate_limit(
    db: Database, config: HubConfig, ip: str, account_id: Optional[int] = None,
) -> Tuple[bool, int]:
    """Return (allowed, retry_after_seconds)."""
    now = int(time.time())
    window_start = now - config.login_window_seconds
    retry_after = 0
    for scope in (None, account_id) if account_id is not None else (None,):
        failures = db.count_recent_login_failures(ip, window_start, account_id=scope)
        if failures >= config.login_max_failures:
            last_fail = db.last_login_failure_ts(ip, account_id=scope)
            retry_after = max(retry_after, last_fail + config.login_lock_seconds - now)
    return retry_after == 0, retry_after


def attempt_login(
    db: Database,
    config: HubConfig,
    *,
    username: str,
    password: str,
    ip: str,
    user_agent: str,
    totp_input: str = "",
    recovery_code: str = "",
    on_lockout: Optional[Callable[[str, int], None]] = None,
) -> Dict[str, Any]:
    """Authenticate user with optional TOTP 2FA or single-use recovery code."""
    def locked(retry_after: int) -> Dict[str, Any]:
        return {
            "ok": False,
            "token": None,
            "error": f"登录失败次数过多，请在 {retry_after} 秒后重试",
            "status": 429,
            "totp_required": False,
            "is_new_ip": False,
            "via_recovery": False,
        }

    allowed, retry_after = check_login_rate_limit(db, config, ip)
    if not allowed:
        return locked(retry_after)
    user = db.get_user_by_username(username)
    password_ok = verify_password(password, user["password_hash"] if user else DUMMY_PASSWORD_HASH)
    account_id = user["id"] if user and password_ok and user["totp_enabled"] else None

    lockout_failures = 0

    def failed(reason: str, error: str, *, totp_required: bool = False) -> Dict[str, Any]:
        nonlocal lockout_failures
        db.record_login_attempt(
            ip, success=False, username=username, user_agent=user_agent,
            reason=reason, account_id=account_id,
        )
        failures = db.count_recent_login_failures(ip, int(time.time()) - config.login_window_seconds)
        if failures == config.login_max_failures:
            lockout_failures = failures
        return {
            "ok": False,
            "token": None,
            "error": error,
            "status": 401,
            "totp_required": totp_required,
            "is_new_ip": False,
            "via_recovery": False,
        }

    def finish_login() -> Dict[str, Any]:
        allowed, retry_after = check_login_rate_limit(db, config, ip, account_id)
        if not allowed:
            return locked(retry_after)
        if not user or not password_ok:
            return failed("bad_password", "用户名或密码错误")

        matched_step = None
        used_recovery = False
        recovery_code_hash = None
        if user["totp_enabled"]:
            if recovery_code.strip():
                recovery_code_hash = hash_recovery_code(recovery_code)
                if not recovery_code_hash or not db.has_unused_recovery_code(user["id"], recovery_code_hash):
                    return failed("invalid_recovery_code", "恢复码无效或已使用", totp_required=True)
                used_recovery = True
            else:
                matched_step = match_totp_step(user["totp_secret"], totp_input)
                if matched_step is None:
                    return failed("invalid_2fa", "请输入有效的两步验证码", totp_required=True)

        any_prior, ip_seen = db.has_prior_successful_login(ip)
        token = secrets.token_urlsafe(32)
        ttl = RECOVERY_SESSION_TTL_SECONDS if used_recovery else config.session_ttl_seconds
        expires_at = int(time.time()) + ttl
        if not db.create_session(
            sha256_hex(token), user["id"], ip, user_agent, expires_at,
            auth_version=user["auth_version"], matched_step=matched_step,
            via_recovery=used_recovery, recovery_code_hash=recovery_code_hash,
        ):
            if matched_step is not None:
                return failed("invalid_2fa", "请输入有效的两步验证码", totp_required=True)
            return {
                "ok": False,
                "token": None,
                "error": "账号认证设置已变更，请重新登录",
                "status": 401,
                "totp_required": False,
                "is_new_ip": False,
                "via_recovery": False,
            }
        db.record_login_attempt(
            ip, success=True, username=username, user_agent=user_agent,
            reason="ok_recovery" if used_recovery else "ok",
        )

        return {
            "ok": True,
            "token": token,
            "error": "",
            "status": 200,
            "totp_required": False,
            "is_new_ip": bool(any_prior and not ip_seen),
            "via_recovery": used_recovery,
        }

    # Serialize account/IP budget checks and the outcome after the expensive password check.
    with db.tx(immediate=True):
        result = finish_login()
    if lockout_failures and on_lockout is not None:
        on_lockout(ip, lockout_failures)
    return result


def generate_agent_token() -> Tuple[str, str]:
    """Return (plaintext_token, sha256_hash)."""
    token = secrets.token_hex(32)
    return token, sha256_hex(token)
