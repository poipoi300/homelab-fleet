"""Pure domain models and evaluation logic for deployed git-backed Compose revisions."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from homelab_fleet.domain.secrets import assert_no_inline_secrets, find_secret_violation
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    FleetNode,
    TopologyGraph,
    effective_compose_service,
    validate_compose_service,
    validate_no_control_chars,
    validate_slug,
)
from homelab_fleet.domain.ui import ui

RevisionStatus = Literal["current", "stale", "recorded"]

_GIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
_MAX_UTC_TIMESTAMP = 253402300799.0  # 9999-12-31T23:59:59Z (always valid for JS Date.toISOString)


def validate_git_sha(value: str, label: str = "sha") -> str:
    """Validate and normalize a 7..40-character hexadecimal Git commit SHA."""
    cleaned = validate_no_control_chars(value, label).strip().lower()
    if not _GIT_SHA_RE.fullmatch(cleaned):
        raise ValueError(f"{label} must be a 7-40 character hexadecimal Git commit SHA")
    return cleaned


def validate_utc_timestamp(value: object, label: str = "timestamp") -> float:
    """Normalize a UTC Unix epoch number or timezone-aware ISO-8601 string into float epoch seconds."""
    if isinstance(value, bool):
        raise ValueError(f"{label} must be a Unix timestamp or timezone-aware ISO-8601 string, not bool")
    if isinstance(value, (int, float)):
        try:
            ts = float(value)
        except OverflowError as error:
            raise ValueError(f"{label} is out of range for a finite UTC timestamp") from error
    elif isinstance(value, str):
        raw = validate_no_control_chars(value, label).strip()
        if not raw:
            raise ValueError(f"{label} must not be blank")
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError as error:
            raise ValueError(f"{label} must be a valid timezone-aware ISO-8601 timestamp") from error
        if dt.tzinfo is None or dt.utcoffset() is None:
            raise ValueError(f"{label} must include an explicit timezone offset (e.g. 'Z' or '+00:00')")
        try:
            ts = dt.astimezone(UTC).timestamp()
        except OverflowError as error:
            raise ValueError(f"{label} is out of range for a finite UTC timestamp") from error
    else:
        raise ValueError(f"{label} must be a Unix timestamp or timezone-aware ISO-8601 string")
    if not math.isfinite(ts) or ts < 0.0 or ts > _MAX_UTC_TIMESTAMP:
        raise ValueError(f"{label} must be a finite UTC timestamp between 0 and 9999-12-31T23:59:59Z")
    return ts


def shas_match(left: str, right: str) -> bool:
    """Return True when two valid 7..40-hex Git SHAs are equal or one is a prefix of the other."""
    try:
        a = validate_git_sha(left, "left")
        b = validate_git_sha(right, "right")
    except ValueError:
        return False
    return a.startswith(b) or b.startswith(a)


def _check_optional_text(value: object, label: str, *, max_len: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    cleaned = validate_no_control_chars(value, label).strip()
    if not cleaned:
        return None
    if len(cleaned) > max_len:
        raise ValueError(f"{label} exceeds maximum length of {max_len}")
    if find_secret_violation(cleaned) is not None:
        raise ValueError(f"{label} must not contain inline secrets or credentials")
    return cleaned


class DeployedRevisionRecord(BaseModel):
    """One deployed git-backed Compose workload record emitted by `homelab-autoupdate.sh`."""

    model_config = ConfigDict(extra="forbid")

    compose_service: str
    node_id: str | None = None
    deployed_sha: str
    built_at: float
    branch: str | None = None
    upstream_sha: str | None = None
    commits_behind: int | None = Field(default=None, ge=0)
    repo: str | None = None
    last_checked_at: float | None = None
    last_build_ok: bool | None = None

    @field_validator("compose_service")
    @classmethod
    def _check_compose_service(cls, value: str) -> str:
        return validate_compose_service(value, "deployed_revision.compose_service")

    @field_validator("node_id", mode="before")
    @classmethod
    def _check_node_id(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("node_id must be a string")
        cleaned = value.strip()
        return None if not cleaned else validate_slug(cleaned, "deployed_revision.node_id")

    @field_validator("deployed_sha")
    @classmethod
    def _check_deployed_sha(cls, value: str) -> str:
        return validate_git_sha(value, "deployed_sha")

    @field_validator("upstream_sha", mode="before")
    @classmethod
    def _check_upstream_sha(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("upstream_sha must be a string")
        cleaned = value.strip()
        return None if not cleaned else validate_git_sha(cleaned, "upstream_sha")

    @field_validator("built_at", mode="before")
    @classmethod
    def _check_built_at(cls, value: object) -> float:
        return validate_utc_timestamp(value, "built_at")

    @field_validator("last_checked_at", mode="before")
    @classmethod
    def _check_last_checked_at(cls, value: object) -> float | None:
        if value is None:
            return None
        if isinstance(value, str) and not value.strip():
            return None
        return validate_utc_timestamp(value, "last_checked_at")

    @field_validator("commits_behind", mode="before")
    @classmethod
    def _check_commits_behind(cls, value: object) -> int | None:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("commits_behind must be a non-negative integer")
        return value

    @field_validator("branch", mode="before")
    @classmethod
    def _check_branch(cls, value: object) -> str | None:
        return _check_optional_text(value, "branch", max_len=128)

    @field_validator("repo", mode="before")
    @classmethod
    def _check_repo(cls, value: object) -> str | None:
        cleaned = _check_optional_text(value, "repo", max_len=256)
        if cleaned is not None and "://" in cleaned:
            raise ValueError("repo must be a canonical 'owner/name' identifier, not a URL")
        return cleaned

    @model_validator(mode="after")
    def _check_no_secrets(self) -> DeployedRevisionRecord:
        assert_no_inline_secrets(self.model_dump(mode="python"), "deployed_revision")
        return self


class DeployedRevisionsDocument(BaseModel):
    """Read-only JSON metadata document written by `homelab-autoupdate.sh` for git-backed containers."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    host_node_id: str | None = None
    generated_at: float | None = None
    services: dict[str, DeployedRevisionRecord] = Field(default_factory=dict)

    @field_validator("schema_version", mode="before")
    @classmethod
    def _reject_bool_schema_version(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("schema_version must be integer 1, not bool")
        return value

    @field_validator("host_node_id", mode="before")
    @classmethod
    def _check_host_node_id(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("host_node_id must be a string")
        cleaned = value.strip()
        return None if not cleaned else validate_slug(cleaned, "host_node_id")

    @field_validator("generated_at", mode="before")
    @classmethod
    def _check_generated_at(cls, value: object) -> float | None:
        if value is None:
            return None
        if isinstance(value, str) and not value.strip():
            return None
        return validate_utc_timestamp(value, "generated_at")

    @model_validator(mode="before")
    @classmethod
    def _normalize_services(cls, value: object) -> object:
        if not isinstance(value, Mapping):
            return value
        raw_services = value.get("services")
        if not isinstance(raw_services, Mapping):
            return value
        normalized: dict[str, object] = {}
        for raw_key, raw_entry in raw_services.items():
            if not isinstance(raw_key, str):
                raise ValueError("services keys must be strings")
            key = validate_compose_service(raw_key, "services key")
            if key in normalized:
                raise ValueError(f"duplicate compose service entry {key!r}")
            if isinstance(raw_entry, Mapping):
                entry = dict(raw_entry)
                declared = entry.get("compose_service")
                if declared is None or (isinstance(declared, str) and not declared.strip()):
                    entry["compose_service"] = key
                elif isinstance(declared, str) and declared.strip() != key:
                    raise ValueError(f"services[{key!r}].compose_service does not match map key")
                normalized[key] = entry
            else:
                normalized[key] = raw_entry
        return {**value, "services": normalized}


class DeployedRevisionSummary(BaseModel):
    """Surfaced deployed-revision status for a Compose workload, reported independently of HTTP probe health."""

    model_config = ConfigDict(extra="forbid")

    node_id: str | None = Field(default=None, json_schema_extra=ui(format="code"))
    compose_service: str = Field(json_schema_extra=ui(format="code"))
    deployed_sha: str = Field(json_schema_extra=ui(format="code"))
    built_at: float = Field(json_schema_extra=ui(format="relative-time"))
    branch: str | None = Field(default=None, json_schema_extra=ui(format="code"))
    target_sha: str | None = Field(default=None, json_schema_extra=ui(format="code"))
    commits_behind: int | None = Field(default=None, ge=0)
    status: RevisionStatus = Field(
        json_schema_extra=ui(
            format="badge",
            tones={"current": "good", "stale": "warn", "recorded": "info"},
        )
    )
    last_checked_at: float | None = Field(default=None, json_schema_extra=ui(format="relative-time"))
    last_build_ok: bool | None = None
    repo: str | None = Field(default=None, json_schema_extra=ui(format="code"))


def evaluate_deployed_revision(
    record: DeployedRevisionRecord,
    *,
    node_id: str | None = None,
) -> DeployedRevisionSummary:
    """Compare one deployed revision against its recorded upstream SHA without touching HTTP health."""
    target_sha = record.upstream_sha
    commits_behind = record.commits_behind

    if target_sha is not None:
        if shas_match(record.deployed_sha, target_sha):
            status: RevisionStatus = "current"
            if commits_behind is not None:
                commits_behind = 0
        else:
            status = "stale"
    elif commits_behind is not None:
        status = "stale" if commits_behind > 0 else "current"
    else:
        status = "recorded"

    return DeployedRevisionSummary(
        node_id=node_id,
        compose_service=record.compose_service,
        deployed_sha=record.deployed_sha,
        built_at=record.built_at,
        branch=record.branch,
        target_sha=target_sha,
        commits_behind=commits_behind,
        status=status,
        last_checked_at=record.last_checked_at,
        last_build_ok=record.last_build_ok,
        repo=record.repo,
    )


def _is_eligible_revision_target(node: FleetNode, host_node_id: str | None) -> bool:
    if node.lifecycle != "live" or not isinstance(node.config, AppServiceConfig):
        return False
    if node.config.runtime != "docker":
        return False
    return host_node_id is None or node.config.host_node_id == host_node_id


def match_deployed_revisions(
    doc: DeployedRevisionsDocument,
    graph: TopologyGraph,
) -> list[DeployedRevisionSummary]:
    """Match deployed revision records onto modeled live Docker `app_service` nodes without misattribution."""
    nodes = graph.node_map()
    by_compose: dict[str, list[str]] = {}
    for node in graph.nodes:
        if not _is_eligible_revision_target(node, doc.host_node_id):
            continue
        compose_name = effective_compose_service(node)
        if compose_name is not None:
            by_compose.setdefault(compose_name, []).append(node.id)

    preliminary: list[tuple[DeployedRevisionRecord, str | None]] = []
    node_claims: dict[str, int] = {}
    for key in sorted(doc.services):
        record = doc.services[key]
        matched_id: str | None = None
        if record.node_id is not None:
            candidate = nodes.get(record.node_id)
            if candidate is not None and _is_eligible_revision_target(candidate, doc.host_node_id):
                matched_id = candidate.id
        else:
            candidates = by_compose.get(record.compose_service, [])
            if len(candidates) == 1:
                matched_id = candidates[0]
        if matched_id is not None:
            node_claims[matched_id] = node_claims.get(matched_id, 0) + 1
        preliminary.append((record, matched_id))

    summaries: list[DeployedRevisionSummary] = []
    for record, matched_id in preliminary:
        final_node_id = matched_id if (matched_id is not None and node_claims.get(matched_id, 0) == 1) else None
        summaries.append(evaluate_deployed_revision(record, node_id=final_node_id))

    summaries.sort(key=lambda item: (item.node_id is None, item.node_id or "", item.compose_service))
    return summaries
