"""Read-only loader for `homelab-autoupdate.sh` deployed-revision metadata files."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from pydantic import ValidationError

from homelab_fleet.core.paths import scrub_path
from homelab_fleet.domain.revisions import DeployedRevisionsDocument
from homelab_fleet.domain.secrets import find_secret_violation

_MAX_REVISIONS_BYTES = 256 * 1024


def _warn(warnings: list[str] | None, message: str) -> None:
    if warnings is not None:
        warnings.append(message)


def _scan_payload_values_for_secrets(value: object) -> bool:
    """Scan string values recursively for inline secrets (avoids false positives on Compose service map keys)."""
    if isinstance(value, str):
        return find_secret_violation(value) is not None
    if isinstance(value, list):
        return any(_scan_payload_values_for_secrets(item) for item in value)
    if isinstance(value, dict):
        return any(_scan_payload_values_for_secrets(item) for item in value.values())
    return False


def load_deployed_revisions(
    path: Path,
    *,
    warnings: list[str] | None = None,
) -> DeployedRevisionsDocument | None:
    """Safely read and validate a read-only deployed-revisions JSON file without blocking or leaking paths/secrets."""
    label = scrub_path(Path(path.name or "deployed-revisions.json"))
    try:
        if path.is_symlink():
            _warn(warnings, f"skipped symlinked deployed-revisions metadata: {label}")
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
    except FileNotFoundError:
        _warn(warnings, f"deployed-revisions metadata not found: {label}")
        return None
    except OSError as error:
        _warn(warnings, f"skipped unreadable deployed-revisions metadata {label}: {type(error).__name__}")
        return None

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            _warn(warnings, f"skipped non-regular deployed-revisions metadata: {label}")
            return None
        if os.name == "posix" and (st.st_mode & stat.S_IWOTH):
            _warn(warnings, f"skipped world-writable deployed-revisions metadata: {label}")
            return None
        if st.st_size > _MAX_REVISIONS_BYTES:
            _warn(warnings, f"skipped oversized deployed-revisions metadata (>{_MAX_REVISIONS_BYTES}B): {label}")
            return None
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw_bytes = handle.read(_MAX_REVISIONS_BYTES + 1)
    except OSError as error:
        _warn(warnings, f"skipped unreadable deployed-revisions metadata {label}: {type(error).__name__}")
        return None
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw_bytes) > _MAX_REVISIONS_BYTES:
        _warn(warnings, f"skipped oversized deployed-revisions metadata (>{_MAX_REVISIONS_BYTES}B): {label}")
        return None

    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("deployed-revisions root must be a JSON object")
        if _scan_payload_values_for_secrets(payload):
            raise ValueError("inline secret rejected in deployed-revisions metadata")
        return DeployedRevisionsDocument.model_validate(payload)
    except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, ValueError) as error:
        _warn(warnings, f"skipped invalid deployed-revisions metadata {label}: {type(error).__name__}")
        return None
