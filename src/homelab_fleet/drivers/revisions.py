"""File I/O for `homelab-autoupdate.sh` deployed-revision metadata."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import time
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


def _decode_revisions(raw_bytes: bytes) -> DeployedRevisionsDocument:
    payload = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("deployed-revisions root must be a JSON object")
    if _scan_payload_values_for_secrets(payload):
        raise ValueError("inline secret rejected in deployed-revisions metadata")
    return DeployedRevisionsDocument.model_validate(payload)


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
        return _decode_revisions(raw_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, ValueError) as error:
        _warn(warnings, f"skipped invalid deployed-revisions metadata {label}: {type(error).__name__}")
        return None


def record_deployed_revision(
    path: Path,
    *,
    host_node_id: str,
    compose_service: str,
    deployed_sha: str,
    built_at: str,
    upstream_sha: str | None,
) -> None:
    """Publish a confirmed build in a trusted directory while the caller serializes updates."""
    document = DeployedRevisionsDocument.model_validate(
        {
            "host_node_id": host_node_id,
            "generated_at": time.time(),
            "services": {
                compose_service: {
                    "deployed_sha": deployed_sha,
                    "built_at": built_at,
                    "upstream_sha": upstream_sha,
                    "last_build_ok": True,
                }
            },
        }
    )
    if document.host_node_id is None:
        raise ValueError("host node ID is required")

    try:
        path.lstat()  # An existing dangling symlink is a rejection, not a missing file.
    except FileNotFoundError:
        pass
    else:
        previous = load_deployed_revisions(path)
        if previous is None:
            raise ValueError("existing deployed revision metadata was rejected by Fleet's reader")
        if previous.host_node_id != document.host_node_id:
            raise ValueError("existing deployed revision metadata must have the same host node ID")
        [(service, record)] = document.services.items()
        prior_record = previous.services.get(service)
        if prior_record is not None:
            record.node_id = prior_record.node_id
            record.branch = prior_record.branch
            record.repo = prior_record.repo
        document.services = {**previous.services, service: record}

    payload = (
        document.model_dump_json(exclude_none=True, exclude={"services": {"__all__": {"compose_service"}}}).encode(
            "utf-8"
        )
        + b"\n"
    )
    if len(payload) > _MAX_REVISIONS_BYTES:
        raise ValueError(f"deployed revision metadata exceeds {_MAX_REVISIONS_BYTES} bytes")
    _decode_revisions(payload)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".deployed-revisions-", suffix=".tmp")
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(0o644)
        temporary.replace(path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
