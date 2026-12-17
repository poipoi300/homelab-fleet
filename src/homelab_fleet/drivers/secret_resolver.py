"""Runtime-only SecretRef resolution (never stored in SQLite, logs, API responses, or broadcasts)."""

from __future__ import annotations

import asyncio
import os
import re
import time
from collections.abc import Mapping
from typing import Protocol

from homelab_fleet.domain.secrets import scrub_secrets_in_text
from homelab_fleet.domain.topology import SecretRef

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,255}$")


class SecretResolutionError(RuntimeError):
    """Raised when a SecretRef cannot be resolved at driver execution time."""

    def __init__(self, message: str) -> None:
        super().__init__(scrub_secrets_in_text(message))


class SecretValue:
    """Opaque in-memory wrapper around a resolved credential that always renders as `[REDACTED]`."""

    __slots__ = ("_raw",)

    def __init__(self, raw: str) -> None:
        if not raw:
            raise SecretResolutionError("resolved secret value must not be empty")
        self._raw = raw

    def reveal(self) -> str:
        """Return the plaintext credential strictly at the moment of transport injection."""
        return self._raw

    def __repr__(self) -> str:
        return "[REDACTED]"

    def __str__(self) -> str:
        return "[REDACTED]"


class SecretResolver(Protocol):
    """Protocol for resolving typed SecretRef pointers at driver runtime."""

    async def resolve(self, ref: SecretRef) -> SecretValue:
        """Resolve `ref` into an opaque `SecretValue`, raising `SecretResolutionError` on failure."""
        ...


class DictSecretResolver:
    """Deterministic in-memory resolver for unit tests and offline sandboxes."""

    def __init__(self, secrets: Mapping[tuple[str, str] | str, str]) -> None:
        self._by_pair: dict[tuple[str, str], str] = {}
        self._by_ref: dict[str, str] = {}
        for key, value in secrets.items():
            if isinstance(key, tuple):
                self._by_pair[(key[0], key[1])] = value
            else:
                self._by_ref[key] = value

    async def resolve(self, ref: SecretRef) -> SecretValue:
        raw = self._by_pair.get((ref.provider, ref.ref))
        if raw is None:
            raw = self._by_ref.get(ref.ref)
        if raw is None or not raw:
            raise SecretResolutionError(f"secret ref {ref.provider}:{ref.ref} not found")
        return SecretValue(raw)


class RuntimeSecretResolver:
    """Resolve `SecretRef` pointers at execution time using env vars or host secret CLIs (no shell=True)."""

    def __init__(self, *, timeout_s: float = 10.0, cache_ttl_s: float = 300.0) -> None:
        self._timeout_s = timeout_s
        self._cache_ttl_s = max(0.0, cache_ttl_s)
        self._cache: dict[tuple[str, str], tuple[SecretValue, float]] = {}

    def clear_cache(self) -> None:
        """Drop all cached CLI secret entries from memory."""
        self._cache.clear()

    async def _exec_secret_cli(self, argv: list[str], *, label: str) -> str:
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as error:
            raise SecretResolutionError(f"{label} provider binary unavailable: {type(error).__name__}") from error
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=self._timeout_s)
        except (TimeoutError, asyncio.CancelledError) as error:
            if proc.returncode is None:
                proc.kill()
            await proc.wait()
            if isinstance(error, asyncio.CancelledError):
                raise
            raise SecretResolutionError(f"{label} secret lookup timed out after {self._timeout_s:.1f}s") from error
        if proc.returncode != 0:
            err_hint = scrub_secrets_in_text(stderr.decode("utf-8", "replace").strip())[:160]
            raise SecretResolutionError(f"{label} secret lookup failed (exit {proc.returncode}): {err_hint}")
        secret = stdout.decode("utf-8", "replace").strip()
        if not secret:
            raise SecretResolutionError(f"{label} returned an empty secret value")
        return secret

    async def resolve(self, ref: SecretRef) -> SecretValue:
        if ref.provider == "env":
            if not _ENV_NAME_RE.fullmatch(ref.ref):
                raise SecretResolutionError(f"invalid env SecretRef name {ref.ref!r}")
            raw = os.environ.get(ref.ref, "")
            if not raw:
                raise SecretResolutionError(f"environment variable {ref.ref!r} is unset or empty")
            return SecretValue(raw)

        if not _SAFE_REF_RE.fullmatch(ref.ref):
            raise SecretResolutionError(f"invalid {ref.provider} SecretRef lookup key")

        cache_key = (ref.provider, ref.ref)
        if self._cache_ttl_s > 0.0:
            cached = self._cache.get(cache_key)
            if cached is not None and cached[1] > time.monotonic():
                return cached[0]

        if ref.provider == "keyring":
            raw = await self._exec_secret_cli(
                ["secret-tool", "lookup", "service", "homelab-fleet", "key", ref.ref],
                label="keyring",
            )
            value = SecretValue(raw)
        elif ref.provider == "bitwarden":
            raw = await self._exec_secret_cli(
                ["bw", "get", "password", ref.ref],
                label="bitwarden",
            )
            value = SecretValue(raw)
        elif ref.provider == "onepassword":
            argv = (
                ["op", "read", ref.ref]
                if ref.ref.startswith("op://")
                else ["op", "item", "get", ref.ref, "--fields", "password", "--reveal"]
            )
            raw = await self._exec_secret_cli(argv, label="onepassword")
            value = SecretValue(raw)
        else:
            raise SecretResolutionError(f"unsupported secret provider {ref.provider!r}")

        if self._cache_ttl_s > 0.0:
            self._cache[cache_key] = (value, time.monotonic() + self._cache_ttl_s)
        return value
