"""ProfilesService: layered profiles, mixins, provenance, and USB provisioning bundles."""

from __future__ import annotations

import hashlib
import secrets
import time
from typing import TYPE_CHECKING, override

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from homelab_fleet.core.service import ActionError, Done, Service, action
from homelab_fleet.domain.profiles import (
    HardwareMixin,
    NodeProfile,
    ProfileError,
    ResolvedProfile,
    resolve_profile,
)
from homelab_fleet.domain.provisioning import (
    BundleRequest,
    BundleSecurityError,
    EnrollmentTicket,
    ProvisioningBundle,
    build_usb_bundle,
)
from homelab_fleet.domain.seed import default_mixins, default_profiles
from homelab_fleet.domain.topology import node_kind_defaults
from homelab_fleet.domain.ui import ui
from homelab_fleet.services.topology import TopologyService

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime

_PREVIEW_CERT_PIN = "0" * 64


class ProfilesConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hub_url: str = Field(
        default="https://fleet.home.arpa",
        json_schema_extra=ui(format="url", help="Hub URL embedded in USB enrollment tickets."),
    )
    hub_cert_sha256: str = Field(
        default=_PREVIEW_CERT_PIN,
        pattern=r"^[0-9a-f]{64}$",
        json_schema_extra=ui(format="code", help="SHA-256 fingerprint of the hub TLS certificate."),
    )
    enrollment_ttl_s: int = Field(
        default=86400,
        ge=300,
        le=604800,
        json_schema_extra=ui(widget="duration", help="Lifetime of one-time USB enrollment tokens."),
    )


class ProfilesState(BaseModel):
    profiles: list[NodeProfile] = Field(default_factory=list)
    mixins: list[HardwareMixin] = Field(default_factory=list)


class ResolveProfileInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile_id: str
    mixin_ids: list[str] = Field(default_factory=list)
    overrides: dict[str, JsonValue] = Field(default_factory=dict)
    params: dict[str, str | int | bool] = Field(default_factory=dict)
    node_id: str = "preview-node"


class UpsertProfileInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile: NodeProfile


class UpsertMixinInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mixin: HardwareMixin


class BuildUsbBundleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(json_schema_extra=ui(bind="node"))
    bundle: BundleRequest


class RedeemEnrollmentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(min_length=1)
    one_time_token: str = Field(min_length=16)
    wireguard_public_key: str | None = None


class EnrollmentRedeemResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token_id: str
    node_id: str
    consumed_at: float
    resolved: ResolvedProfile


class RevokeEnrollmentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token_id: str = Field(min_length=8)


class ProfilesService(Service[ProfilesConfig, ProfilesState]):
    id = "profiles"
    title = "Profiles & Provisioning"
    description = "Layered profile inheritance, hardware mixins, provenance, and zero-secret USB builders."
    Config = ProfilesConfig
    State = ProfilesState

    def __init__(self, runtime: Runtime, topology: TopologyService) -> None:
        super().__init__(runtime)
        self._topology = topology
        self._profiles: dict[str, NodeProfile] = {}
        self._mixins: dict[str, HardwareMixin] = {}

    def _publish(self) -> None:
        self.set_state(
            ProfilesState(
                profiles=sorted(self._profiles.values(), key=lambda p: p.id),
                mixins=sorted(self._mixins.values(), key=lambda m: m.id),
            )
        )

    @override
    async def start(self) -> None:
        stored_profiles = await self.runtime.db.kv_all("profiles")
        if stored_profiles:
            self._profiles = {key: NodeProfile.model_validate(val) for key, val in stored_profiles.items()}
        else:
            self._profiles = default_profiles()
            for key, profile in self._profiles.items():
                await self.runtime.db.kv_put("profiles", key, profile.model_dump(mode="json"))

        stored_mixins = await self.runtime.db.kv_all("mixins")
        if stored_mixins:
            self._mixins = {key: HardwareMixin.model_validate(val) for key, val in stored_mixins.items()}
        else:
            self._mixins = default_mixins()
            for key, mixin in self._mixins.items():
                await self.runtime.db.kv_put("mixins", key, mixin.model_dump(mode="json"))
        self._publish()

    @action(title="Resolve profile with provenance", query=True, min_tier="read_only")
    async def resolve(self, request: ResolveProfileInput) -> ResolvedProfile:
        """Compute concrete config and per-field provenance for a profile + mixins + overrides."""
        base_profile = self._profiles.get(request.profile_id)
        if base_profile is None:
            raise ActionError(f"unknown profile {request.profile_id!r}", status=400)
        try:
            return resolve_profile(
                request.profile_id,
                self._profiles,
                self._mixins,
                mixin_ids=request.mixin_ids,
                overrides=request.overrides,
                params=request.params,
                node_id=request.node_id,
                defaults=node_kind_defaults(base_profile.node_kind),
            )
        except (ProfileError, ValueError) as error:
            raise ActionError(str(error), status=400) from error

    @action(title="Save node profile", min_tier="plan_only")
    async def upsert_profile(self, request: UpsertProfileInput) -> NodeProfile:
        """Create or update a base or derived node profile, validating acyclic inheritance and children."""
        candidate = {**self._profiles, request.profile.id: request.profile}
        # Validate upward parent chain
        seen: set[str] = set()
        cursor: str | None = request.profile.id
        while cursor is not None:
            if cursor in seen:
                raise ActionError(f"profile inheritance cycle involving {cursor!r}", status=422)
            seen.add(cursor)
            current = candidate.get(cursor)
            if current is None:
                raise ActionError(f"unknown parent profile {cursor!r}", status=422)
            if current.node_kind != request.profile.node_kind:
                raise ActionError(
                    f"parent profile {cursor!r} has node_kind {current.node_kind!r}, "
                    f"cannot be extended by {request.profile.node_kind!r}",
                    status=422,
                )
            cursor = current.extends
        # Validate existing child profiles that extend this profile
        for child in candidate.values():
            if child.extends == request.profile.id and child.node_kind != request.profile.node_kind:
                raise ActionError(
                    f"child profile {child.id!r} ({child.node_kind!r}) extends {request.profile.id!r}; "
                    f"cannot change node_kind to {request.profile.node_kind!r}",
                    status=422,
                )
        self._profiles[request.profile.id] = request.profile
        await self.runtime.db.kv_put("profiles", request.profile.id, request.profile.model_dump(mode="json"))
        self._publish()
        return request.profile

    @action(title="Save hardware mixin", min_tier="plan_only")
    async def upsert_mixin(self, request: UpsertMixinInput) -> HardwareMixin:
        """Create or update a reusable hardware or role mixin."""
        self._mixins[request.mixin.id] = request.mixin
        await self.runtime.db.kv_put("mixins", request.mixin.id, request.mixin.model_dump(mode="json"))
        self._publish()
        return request.mixin

    def _resolve_for_node(self, node_id: str) -> tuple[ResolvedProfile, str]:
        node = self._topology.committed.node_map().get(node_id)
        if node is None:
            raise ActionError(f"unknown node {node_id!r}", status=404)
        profile_id = node.profile_id
        if profile_id is None:
            raise ActionError(f"node {node_id!r} has no profile_id assigned", status=400)
        try:
            resolved = resolve_profile(
                profile_id,
                self._profiles,
                self._mixins,
                mixin_ids=node.mixins,
                overrides=node.overrides,
                params=node.params,
                node_id=node.id,
                defaults=node_kind_defaults(node.kind),
            )
        except (ProfileError, ValueError) as error:
            raise ActionError(str(error), status=400) from error
        return resolved, node_id

    @action(title="Preview USB provisioning bundle", query=True, min_tier="plan_only")
    async def preview_usb_bundle(self, request: BuildUsbBundleInput) -> ProvisioningBundle:
        """Render a dry-run USB provisioning bundle with a synthetic preview ticket (mints no token)."""
        resolved, node_id = self._resolve_for_node(request.node_id)
        node = self._topology.committed.node_map()[node_id]
        ticket = EnrollmentTicket(
            token_id="preview-only-token",
            node_id=node.id,
            hub_url=self.config.hub_url,
            hub_cert_sha256=self.config.hub_cert_sha256,
            expires_at=time.time() + self.config.enrollment_ttl_s,
            one_time_token="preview-not-a-real-enrollment-token",
        )
        try:
            return build_usb_bundle(node, resolved, request.bundle, ticket)
        except (ValueError, BundleSecurityError) as error:
            raise ActionError(str(error), status=400) from error

    @action(title="Build USB provisioning bundle", confirm=True, min_tier="full_operator")
    async def build_usb_bundle(self, request: BuildUsbBundleInput) -> ProvisioningBundle:
        """Compile and verify a zero-secret USB bundle, then persist its hashed single-use token."""
        resolved, node_id = self._resolve_for_node(request.node_id)
        node = self._topology.committed.node_map()[node_id]
        now = time.time()
        token_id = f"enr-{secrets.token_hex(8)}"
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expires_at = now + self.config.enrollment_ttl_s
        ticket = EnrollmentTicket(
            token_id=token_id,
            node_id=node.id,
            hub_url=self.config.hub_url,
            hub_cert_sha256=self.config.hub_cert_sha256,
            expires_at=expires_at,
            one_time_token=raw_token,
        )
        try:
            bundle = build_usb_bundle(node, resolved, request.bundle, ticket)
        except (ValueError, BundleSecurityError) as error:
            raise ActionError(str(error), status=400) from error
        await self.runtime.db.execute(
            "INSERT INTO enrollment_tokens (token_id, node_id, token_hash, created_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (token_id, node.id, token_hash, now, expires_at),
        )
        return bundle

    @action(title="Redeem USB enrollment token", min_tier="full_operator")
    async def redeem_enrollment(self, request: RedeemEnrollmentInput) -> EnrollmentRedeemResult:
        """Verify and atomically burn a single-use enrollment token during first-boot registration."""
        token_hash = hashlib.sha256(request.one_time_token.encode("utf-8")).hexdigest()
        row = await self.runtime.db.fetch_one(
            "SELECT token_id, node_id, expires_at, consumed_at, revoked_at FROM enrollment_tokens WHERE token_hash = ?",
            (token_hash,),
        )
        if row is None:
            raise ActionError("invalid enrollment token", status=403)
        if str(row["node_id"]) != request.node_id:
            raise ActionError("enrollment token is bound to a different node", status=403)
        if row["revoked_at"] is not None:
            raise ActionError("enrollment token has been revoked", status=403)
        if row["consumed_at"] is not None:
            raise ActionError("enrollment token has already been used", status=403)
        now = time.time()
        if float(row["expires_at"]) < now:
            raise ActionError("enrollment token has expired", status=403)
        updated = await self.runtime.db.execute_rowcount(
            "UPDATE enrollment_tokens SET consumed_at = ? "
            "WHERE token_hash = ? AND consumed_at IS NULL AND revoked_at IS NULL",
            (now, token_hash),
        )
        if updated != 1:
            raise ActionError("enrollment token has already been consumed", status=403)
        resolved, _node_id = self._resolve_for_node(request.node_id)
        return EnrollmentRedeemResult(
            token_id=str(row["token_id"]),
            node_id=request.node_id,
            consumed_at=now,
            resolved=resolved,
        )

    @action(title="Revoke USB enrollment token", confirm=True, min_tier="full_operator", interactive_only=True)
    async def revoke_enrollment(self, request: RevokeEnrollmentInput) -> Done:
        """Revoke an unconsumed USB enrollment token before it can be redeemed."""
        updated = await self.runtime.db.execute_rowcount(
            "UPDATE enrollment_tokens SET revoked_at = ? "
            "WHERE token_id = ? AND consumed_at IS NULL AND revoked_at IS NULL",
            (time.time(), request.token_id),
        )
        if updated != 1:
            raise ActionError(f"active enrollment token {request.token_id!r} not found", status=404)
        return Done(ok=True, message=f"Revoked enrollment token {request.token_id}")
