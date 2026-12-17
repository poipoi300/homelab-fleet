"""Read-only client and data projection for Forge Dashboard's fleet snapshot endpoint."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable
from datetime import datetime
from typing import Annotated, Literal
from urllib.parse import urlsplit

import httpx
from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

from homelab_fleet.domain.secrets import assert_no_inline_secrets, find_secret_violation
from homelab_fleet.domain.topology import SecretRef, validate_no_control_chars
from homelab_fleet.drivers.protocol import DriverContext
from homelab_fleet.drivers.secret_resolver import SecretResolutionError

_SNAPSHOT_PATH = "/api/fleet/snapshot"
_MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
_HOST_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_ORIGIN_AUTHORITY = re.compile(rf"(?:{_HOST_LABEL}(?:\.{_HOST_LABEL})*|\[[0-9a-fA-F:.]+\])(?::[0-9]{{1,5}})?")
_ORIGIN_SEGMENT = re.compile(r"[A-Za-z0-9._~+-]+")
_INVALID_REF_CHARS = re.compile(r"[ ~^:?*\[\\]")
type _Identifier = Annotated[str, Field(min_length=1, max_length=256, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")]
type _StatusLabel = Annotated[str, Field(min_length=1, max_length=32, pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._-]*$")]
type ForgeSnapshotError = Literal["credentials", "timeout", "http", "invalid", "incomplete", "schema", "older"]


class ForgeWorkerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    base_url: AnyHttpUrl = Field(description="HTTPS origin of the isolated Forge snapshot listener or proxy.")
    bearer_token: SecretRef

    @field_validator("base_url")
    @classmethod
    def _check_base_url(cls, url: AnyHttpUrl) -> AnyHttpUrl:
        if (
            url.scheme != "https"
            or url.username is not None
            or url.password is not None
            or url.path not in (None, "/")
            or url.query is not None
            or url.fragment is not None
        ):
            raise ValueError("base_url must be an HTTPS origin without userinfo, path, query or fragment")
        return url


class ForgeGit(BaseModel):
    canonical_origin: str | None = None
    branch: str | None = Field(default=None, max_length=512)
    head_sha: str | None = Field(default=None, pattern=r"^(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")

    @field_validator("canonical_origin")
    @classmethod
    def _safe_origin(cls, value: str | None) -> str | None:
        # The producer has already normalized Git remotes. Never try to recover an origin from a URL or local path.
        if value is None or len(value) > 2048:
            return None
        authority, _, path = value.partition("/")
        segments = path.split("/")
        if (
            not _ORIGIN_AUTHORITY.fullmatch(authority)
            or any(part in {".", ".."} or not _ORIGIN_SEGMENT.fullmatch(part) for part in segments)
            or find_secret_violation(value) is not None
        ):
            return None
        try:
            parsed = urlsplit(f"//{authority}")
            if parsed.port == 0 or (parsed.hostname == "github.com" and len(segments) != 2):
                return None
        except ValueError:
            return None
        return value

    @field_validator("branch")
    @classmethod
    def _check_branch(cls, value: str | None) -> str | None:
        if value is not None:
            validate_no_control_chars(value, "branch")
            if (
                value in {"@", "HEAD"}
                or value.startswith("-")
                or value.endswith(".")
                or ".." in value
                or "@{" in value
                or _INVALID_REF_CHARS.search(value)
                or any(not part or part.startswith(".") or part.endswith(".lock") for part in value.split("/"))
            ):
                raise ValueError("branch must be a Git ref name")
        return value


class ForgeGates(BaseModel):
    checks_result: _StatusLabel | None = None
    checks_passed: int | None = Field(default=None, ge=0)
    checks_total: int | None = Field(default=None, ge=0)


class ForgeService(BaseModel):
    id: _Identifier
    state: _StatusLabel
    owner: _StatusLabel | None = None
    port: int | None = Field(default=None, ge=1, le=65535)

    @model_validator(mode="after")
    def _clear_inactive_port(self) -> ForgeService:
        if self.state not in {"running", "external"}:
            self.port = None
        return self


class ForgeDeployment(BaseModel):
    id: _Identifier
    health: _StatusLabel
    status_code: int | None = Field(default=None, ge=100, le=599)


class ForgeProject(BaseModel):
    id: _Identifier
    git: ForgeGit | None = None
    gates: ForgeGates
    services: list[ForgeService]
    deployments: list[ForgeDeployment]


class _ForgeTotals(BaseModel):
    projects: int = Field(ge=0)


class ForgeSnapshot(BaseModel):
    schema_version: int
    machine: str = Field(min_length=1, max_length=256)
    generated_at: float = Field(allow_inf_nan=False)
    loaded: bool
    truncated: bool
    totals: _ForgeTotals
    projects: list[ForgeProject]

    @field_validator("machine")
    @classmethod
    def _check_machine(cls, value: str) -> str:
        if "/" in value or "\\" in value:
            raise ValueError("machine must be a label without a filesystem path")
        return validate_no_control_chars(value, "machine")

    @field_validator("generated_at", mode="before")
    @classmethod
    def _parse_generated_at(cls, value: object) -> object:
        if isinstance(value, str):
            parsed = datetime.fromisoformat(value)
            if parsed.utcoffset() is None:
                raise ValueError("generated_at must include a time zone")
            return parsed.timestamp()
        return value


def _contains_token(value: JsonValue, token: str) -> bool:
    if isinstance(value, str):
        return token in value
    if isinstance(value, dict):
        return any(_contains_token(item, token) for item in value.values())
    if isinstance(value, list):
        return any(_contains_token(item, token) for item in value)
    return False


async def read_forge_snapshot(
    worker: ForgeWorkerConfig,
    ctx: DriverContext,
    *,
    is_current: Callable[[], bool],
) -> ForgeSnapshot | ForgeSnapshotError | None:
    """Fetch one worker snapshot; errors carry fixed labels and no remote data."""
    url = str(worker.base_url).rstrip("/") + _SNAPSHOT_PATH
    body = bytearray()
    try:
        async with asyncio.timeout(ctx.timeout_s):
            token = (await ctx.secrets.resolve(worker.bearer_token)).reveal()
            if not is_current():
                return None
            if not token or any(not "!" <= char <= "~" for char in token):
                return "credentials"

            headers = {"Authorization": f"Bearer {token}", "Accept-Encoding": "identity"}
            async with (
                ctx.http_client(verify_tls=True) as client,
                client.stream("GET", url, headers=headers, follow_redirects=False) as response,
            ):
                if response.status_code in {401, 403}:
                    return "credentials"
                if response.status_code != 200:
                    return "http"
                if response.headers.get("content-encoding", "identity").lower() != "identity":
                    return "invalid"
                async for chunk in response.aiter_bytes():
                    if len(body) + len(chunk) > _MAX_SNAPSHOT_BYTES:
                        return "invalid"
                    body.extend(chunk)
    except SecretResolutionError:
        return "credentials"
    except (TimeoutError, httpx.TimeoutException):
        return "timeout"
    except (httpx.HTTPError, OSError, ValueError):
        return "http"

    try:
        payload = json.loads(body)
        version = payload.get("schema_version") if isinstance(payload, dict) else None
        if type(version) is not int:
            return "invalid"
        if version != 1:
            return "schema"
        snapshot = ForgeSnapshot.model_validate(payload, strict=True)
        projection = snapshot.model_dump(mode="json")
        assert_no_inline_secrets(projection, "forge_snapshot")
        if _contains_token(projection, token):
            return "invalid"
    except (ValueError, OverflowError, OSError, RecursionError):
        return "invalid"

    if not snapshot.loaded or snapshot.truncated or snapshot.totals.projects != len(snapshot.projects):
        return "incomplete"
    if len({project.id for project in snapshot.projects}) != len(snapshot.projects):
        return "invalid"
    return snapshot
