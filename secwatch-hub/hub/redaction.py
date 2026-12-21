"""Defensive filtering for Agent telemetry and notification payloads."""

import re
from typing import Any


# Shared with the standalone Agent. Keep the two implementations byte-identical.
_REDACTED = "[已脱敏]"
_SECRET_NAME = (
    r"_{0,4}(?:[a-z0-9]{1,32}[-_]){0,8}"
    r"(?:token|accessToken|refreshToken|idToken|authToken|password|passwd|passphrase|pwd|pass|"
    r"pgpassword|mysql_pwd|rediscli_auth|secret|clientSecret|secret[-_]?key|api[-_]?key|access[-_]?key|private[-_]?key|authorization|cookie)"
)
_SECRET_KEY = re.compile(_SECRET_NAME, re.I)
_USERINFO = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]{0,30}://)[^/\s?#@]+(?:@[^/\s?#@]+)*@")
_MYSQL_DSN = re.compile(r"(?i)(?<![\w./-])[\w.-]{1,128}:[^\s@]+@(?=(?:tcp|unix)\()")
_SECRET_OPTION = re.compile(r"--" + _SECRET_NAME, re.I)
_SHORT_OPTIONS = (
    # Only sshpass's own -p is a password. A subsequent ssh -p selects a port.
    (re.compile(r"(?:^|[\s/=])sshpass\s+(?:-v+\s+)*(?=-p)"), re.compile(r"-p\s*")),
    (re.compile(r"(?:^|[\s/])(?:mysql|mariadb|mysqldump)\s"), re.compile(r"(?<!\S)-p(?=\S)")),
    (re.compile(r"(?:^|[\s/])curl\s"), re.compile(r"(?<!\S)(?:-u|--user[= ])\s*")),
    (re.compile(r"(?:^|[\s/])redis-cli\s"), re.compile(r"(?<!\S)-a\s+")),
    (re.compile(r"(?:^|[\s/])aws\s+configure\s+set\s+", re.I),
     re.compile(r"(?:--[a-z0-9_-]+(?:=\S+|\s+[^-\s]\S*)?\s+){0,16}" + _SECRET_NAME + r"\s+", re.I)),
    (re.compile(r"(?:^|[\s/])(?:docker|podman|nerdctl)\s+login\s+"),
     re.compile(r"(?<!\S)-p(?:\s*=\s*|\s+|(?=\S))")),
    (re.compile(r"(?:^|[\s/])htpasswd\s+"),
     re.compile(
         r"(?<!\S)-(?:(?=[a-zA-Z]*b)(?=[a-zA-Z]*n)[a-zA-Z]+\s+(?:-\S+\s+){0,8}\S+\s+|"
         r"(?=[a-zA-Z]*b)(?![a-zA-Z]*n)[a-zA-Z]+\s+(?:-\S+\s+){0,8}\S+\s+\S+\s+)"
     )),
    (re.compile(r"(?:^|[\s/])openssl\s+"), re.compile(r"(?<!\S)-k\s+")),
)
# Command and sudo logs may flatten quoted arguments. After an ambiguous secret
# argument never try to guess where a password containing spaces ends.
_CREDENTIAL = re.compile(
    r"""(?ix)(?<![\w./-])(?!(?-i:PWD)=/)(?P<label>
        (?:--""" + _SECRET_NAME + r"""(?:\s*=\s*|\s+)
        |""" + _SECRET_NAME + r"""["']?\s*[:=]\s*
        |(?:bearer|basic)\s+(?=[a-z0-9+/_.=-]{8,})))
    """
)


def redact_node_secret(text: str, node_secret: str = "") -> str:
    if node_secret:
        text = text.replace(node_secret, _REDACTED)
    text = _USERINFO.sub(r"\1" + _REDACTED + "@", text)
    text = _MYSQL_DSN.sub(_REDACTED + "@", text)
    match = _CREDENTIAL.search(text)
    end = match.end() if match else None
    for command, option in _SHORT_OPTIONS:
        found = command.search(text)
        if found:
            arg = option.search(text, found.end())
            if arg and (end is None or arg.end() < end):
                end = arg.end()
    return text if end is None else text[:end] + _REDACTED


def redact_fields(value: Any, node_secret: str = "") -> Any:
    """Scrub event text and structured metadata before storage or forwarding."""
    if isinstance(value, str):
        return redact_node_secret(value, node_secret)
    if isinstance(value, dict):
        return {redact_node_secret(k, node_secret) if isinstance(k, str) else k:
                _REDACTED if isinstance(k, str) and _SECRET_KEY.fullmatch(k) else redact_fields(v, node_secret)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        result = []
        secret_next = sshpass_options = False
        for item in value:
            if secret_next:
                result.append(_REDACTED)
                secret_next = sshpass_options = False
                continue
            if sshpass_options and isinstance(item, str) and item.startswith("-p"):
                secret_next = item == "-p"
                result.append("-p" if secret_next else "-p" + _REDACTED)
                sshpass_options = False
                continue
            result.append(redact_fields(item, node_secret))
            secret_next = isinstance(item, str) and _SECRET_OPTION.fullmatch(item)
            sshpass_options = isinstance(item, str) and (
                item.rsplit("/", 1)[-1] == "sshpass" or (sshpass_options and re.fullmatch("-v+", item))
            )
        return result
    return value
