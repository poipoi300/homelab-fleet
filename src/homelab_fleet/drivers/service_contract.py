"""Secure offline loader for `fleet.service.json` contracts (B2 containment + hash pin) and systemd bus check (S7)."""

from __future__ import annotations

import hmac
import json
import os
import stat
from collections.abc import Iterable, Mapping
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from homelab_fleet.domain.secrets import assert_no_inline_secrets, find_secret_violation, scrub_secrets_in_text
from homelab_fleet.domain.service_contract import (
    ServiceDescriptorDocument,
    canonical_descriptor_hash,
)
from homelab_fleet.drivers.protocol import DriverError

SERVICE_CONTRACT_FILENAME = "fleet.service.json"
_MAX_DESCRIPTOR_BYTES = 64 * 1024
_SKIP_DIRS = frozenset({".git", ".venv", "venv", "node_modules", "dist", "build", "target", "__pycache__"})


class LoadedServiceContract(BaseModel):
    """One validated offline `fleet.service.json` discovered under a configured scan root."""

    model_config = ConfigDict(extra="forbid")

    descriptor: ServiceDescriptorDocument
    descriptor_sha256: str
    source_path: str

    def __repr__(self) -> str:
        return f"LoadedServiceContract(id={self.descriptor.id!r}, sha256={self.descriptor_sha256[:12]}...)"


def _sanitize_path(path: Path) -> str:
    parts = [part if find_secret_violation(part) is None else "[REDACTED]" for part in path.parts]
    joined = str(Path(*parts)) if parts else str(path)
    if find_secret_violation(joined) is None:
        return joined
    scrubbed = scrub_secrets_in_text(joined)
    return scrubbed if find_secret_violation(scrubbed) is None else "[REDACTED]"


def _relative_display_path(path: Path, resolved_root: Path) -> str:
    """Render a root-relative descriptor label (never leaking absolute host paths like `/home/...`)."""
    try:
        rel = path.resolve().relative_to(resolved_root)
        display = f"{resolved_root.name}/{rel.as_posix()}"
    except (OSError, ValueError):
        display = path.name or SERVICE_CONTRACT_FILENAME
    return _sanitize_path(Path(display))


def _check_safe_descriptor_file(
    candidate: Path,
    resolved_root: Path,
    *,
    warnings: list[str] | None = None,
) -> Path | None:
    """Enforce B2 safety: no symlinks, strict root containment, size cap, current-user owner, no group/world write."""
    label = _relative_display_path(candidate.parent, resolved_root) + f"/{candidate.name}"
    try:
        if candidate.is_symlink():
            if warnings is not None:
                warnings.append(f"skipped symlinked service descriptor: {label}")
            return None
        if not candidate.is_file():
            return None
        real = candidate.resolve()
        if not real.is_relative_to(resolved_root):
            if warnings is not None:
                warnings.append(f"skipped service descriptor escaping scan root: {label}")
            return None
        rel_label = _relative_display_path(real, resolved_root)
        st = os.lstat(real)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > _MAX_DESCRIPTOR_BYTES:
            if warnings is not None:
                warnings.append(f"skipped oversized service descriptor (>{_MAX_DESCRIPTOR_BYTES}B): {rel_label}")
            return None
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            if warnings is not None:
                warnings.append(f"skipped service descriptor not owned by current user: {rel_label}")
            return None
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            if warnings is not None:
                warnings.append(f"skipped group/world-writable service descriptor: {rel_label}")
            return None
        # Verify every directory from containing dir up to resolved_root isn't foreign-owned or group/world-writable
        # (prevents rename-swap tampering anywhere along the containment path).
        ancestor = real.parent
        while True:
            parent_st = os.lstat(ancestor)
            if hasattr(os, "getuid") and parent_st.st_uid != os.getuid():
                if warnings is not None:
                    warnings.append(f"skipped service descriptor in foreign-owned directory: {rel_label}")
                return None
            if parent_st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                if warnings is not None:
                    warnings.append(f"skipped service descriptor in group/world-writable directory: {rel_label}")
                return None
            if ancestor == resolved_root or ancestor == ancestor.parent:
                break
            ancestor = ancestor.parent
        return real
    except OSError as error:
        if warnings is not None:
            warnings.append(f"skipped unreadable service descriptor {label}: {type(error).__name__}")
        return None


def _walk_service_contracts(
    root: Path,
    *,
    max_depth: int = 3,
    warnings: list[str] | None = None,
) -> list[Path]:
    resolved_root = root.resolve()
    found: list[Path] = []
    seen_real: set[Path] = set()
    queue: list[tuple[Path, int]] = [(root, 0)]

    while queue:
        current, depth = queue.pop(0)
        candidate = current / SERVICE_CONTRACT_FILENAME
        real = _check_safe_descriptor_file(candidate, resolved_root, warnings=warnings)
        if real is not None and real not in seen_real:
            seen_real.add(real)
            found.append(real)
        if depth >= max_depth:
            continue
        try:
            with os.scandir(current) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as error:
            if warnings is not None:
                rel_dir = _relative_display_path(current, resolved_root)
                warnings.append(f"skipped unreadable directory {rel_dir}: {type(error).__name__}")
            continue
        for entry in entries:
            if entry.name in _SKIP_DIRS or entry.is_symlink():
                continue
            if entry.is_dir(follow_symlinks=False):
                queue.append((Path(entry.path), depth + 1))
    return found


def discover_service_contracts(
    roots: Iterable[Path],
    *,
    warnings: list[str] | None = None,
) -> list[LoadedServiceContract]:
    """Read-only scan of `roots` for verified offline `fleet.service.json` capability descriptors."""
    contracts: list[LoadedServiceContract] = []
    seen_paths: set[Path] = set()
    for root in roots:
        try:
            if not root.is_dir():
                continue
        except OSError as error:
            if warnings is not None:
                root_label = _sanitize_path(Path(root.name or "scan-root"))
                warnings.append(f"skipped unreadable contract root {root_label}: {type(error).__name__}")
            continue
        resolved_root = root.resolve()
        for real_path in _walk_service_contracts(root, warnings=warnings):
            if real_path in seen_paths:
                continue
            seen_paths.add(real_path)
            rel_path = _relative_display_path(real_path, resolved_root)
            try:
                raw_text = real_path.read_text(encoding="utf-8")
                payload = json.loads(raw_text)
                if not isinstance(payload, dict):
                    raise ValueError("service descriptor root must be a JSON object")
                doc = ServiceDescriptorDocument.model_validate(payload)
                assert_no_inline_secrets(doc.model_dump(mode="python"), "service_contract")
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValidationError, ValueError) as error:
                if warnings is not None:
                    warnings.append(f"skipped invalid service descriptor {rel_path}: {type(error).__name__}")
                continue
            contracts.append(
                LoadedServiceContract(
                    descriptor=doc,
                    descriptor_sha256=canonical_descriptor_hash(payload),
                    source_path=rel_path,
                )
            )
    contracts.sort(key=lambda item: (item.descriptor.id, item.source_path))
    return contracts


def resolve_verified_contract(
    roots: Iterable[Path],
    *,
    contract_id: str,
    expected_sha256: str,
) -> ServiceDescriptorDocument:
    """Resolve `contract_id` strictly inside `roots` and verify its canonical SHA-256 matches `expected_sha256`."""
    matches = [item for item in discover_service_contracts(roots) if item.descriptor.id == contract_id]
    if not matches:
        raise DriverError(f"service descriptor {contract_id!r} not found in configured scan roots")
    if len(matches) > 1:
        raise DriverError(f"ambiguous service descriptor {contract_id!r}: found {len(matches)} copies in scan roots")
    chosen = matches[0]
    if not hmac.compare_digest(chosen.descriptor_sha256, expected_sha256.lower()):
        raise DriverError(
            f"service descriptor {contract_id!r} changed since review "
            f"(pinned {expected_sha256[:12]}..., observed {chosen.descriptor_sha256[:12]}...); re-import and re-approve"
        )
    return chosen.descriptor


def systemd_user_bus_available(env: Mapping[str, str] | None = None) -> bool:
    """Return True when the local systemd user session D-Bus socket is reachable (S7)."""
    source = os.environ if env is None else env
    dbus_addr = source.get("DBUS_SESSION_BUS_ADDRESS", "").strip()
    if dbus_addr.startswith("unix:path="):
        sock_path = Path(dbus_addr.removeprefix("unix:path=").split(",", 1)[0])
        try:
            return sock_path.is_socket()
        except OSError:
            return False
    xdg_runtime = source.get("XDG_RUNTIME_DIR", "").strip()
    if not xdg_runtime:
        return False
    try:
        return (Path(xdg_runtime) / "bus").is_socket()
    except OSError:
        return False
