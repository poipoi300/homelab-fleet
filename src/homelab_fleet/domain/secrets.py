"""Pure secret-hygiene detectors and redactors (zero I/O)."""

from __future__ import annotations

import re
from typing import Any

from pydantic import JsonValue

_SECRET_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("wireguard-private-key", re.compile(r"(?im)^\s*PrivateKey\s*=\s*\S+")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("xai-key", re.compile(r"\bxai-[A-Za-z0-9_-]{16,}")),
    ("github-pat", re.compile(r"\b(?:ghp|github_pat)_[A-Za-z0-9_]{16,}")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("op-service-token", re.compile(r"\bop_service_account_[A-Za-z0-9_-]{12,}")),
    (
        "inline-secret-assignment",
        re.compile(
            r"(?im)(?:^|[\s{,])[\"']?(?:[a-z0-9_]*?(?:password|passwd|private_key|api_key|client_secret|"
            r"jwt_secret|master_key|auth_token|access_token|secret_key))[\"']?\s*[:=]\s*[\"']?([^\s\"',}]+)",
        ),
    ),
)

_LOCKED_ACCOUNT_LITERALS: frozenset[str] = frozenset({"!", "*", "!!", "[REDACTED]"})


_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:password|passwd|secret|private_key|api_key|access_token|auth_token|client_secret|master_key|jwt_secret)(?:$|_)"
)

_SECRET_REF_PROVIDERS: frozenset[str] = frozenset({"bitwarden", "onepassword", "keyring", "env"})


def is_secret_ref_dict(value: object) -> bool:
    """Return True when `value` matches the serialized shape of a `SecretRef`."""
    return (
        isinstance(value, dict)
        and set(value) == {"provider", "ref"}
        and value.get("provider") in _SECRET_REF_PROVIDERS
        and isinstance(value.get("ref"), str)
    )


def find_secret_violation(text: str) -> str | None:
    """Return the first matching secret rule name if `text` looks like raw secret material."""
    for label, pattern in _SECRET_VALUE_PATTERNS:
        for match in pattern.finditer(text):
            if label == "inline-secret-assignment" and match.group(1) in _LOCKED_ACCOUNT_LITERALS:
                continue
            return label
    return None


def assert_no_inline_secrets(value: Any, path: str = "value") -> None:
    """Recursively reject raw secret values and sensitive plaintext keys in structured data."""
    if is_secret_ref_dict(value):
        hit = find_secret_violation(value["ref"])
        if hit is not None:
            raise ValueError(f"{path}.ref must hold a SecretRef lookup key, not raw secret material ({hit})")
        return
    if isinstance(value, str):
        hit = find_secret_violation(value)
        if hit is not None:
            raise ValueError(f"{path} contains raw secret material ({hit}); use a SecretRef instead")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            key_str = str(key)
            child_path = f"{path}.{key_str}" if path else key_str
            if _SENSITIVE_KEY_RE.search(key_str) and not is_secret_ref_dict(item):
                if item is not None:
                    raise ValueError(
                        f"{child_path} cannot store an inline secret; model credentials with SecretRef instead"
                    )
                continue
            assert_no_inline_secrets(item, child_path)
        return
    if isinstance(value, list):
        for idx, item in enumerate(value):
            assert_no_inline_secrets(item, f"{path}[{idx}]")


def redact_sensitive(value: JsonValue) -> JsonValue:
    """Replace sensitive key values and secret-shaped strings with `[REDACTED]`."""
    if is_secret_ref_dict(value):
        assert isinstance(value, dict)
        return {"provider": value["provider"], "ref": value["ref"]}
    if isinstance(value, str):
        return "[REDACTED]" if find_secret_violation(value) is not None else value
    if isinstance(value, dict):
        redacted: dict[str, JsonValue] = {}
        for key, item in value.items():
            if _SENSITIVE_KEY_RE.search(key) and not is_secret_ref_dict(item):
                redacted[key] = "[REDACTED]" if item is not None else None
            else:
                redacted[key] = redact_sensitive(item)
        return redacted
    if isinstance(value, list):
        return [redact_sensitive(item) for item in value]
    return value
