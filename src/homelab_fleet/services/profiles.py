"""ProfilesService: layered profiles, mixins, provenance, and USB provisioning bundles."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import secrets
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, override

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator

from homelab_fleet.core.db import EnrollmentError, TopologyConflictError, canonical_drafts_hash
from homelab_fleet.core.runtime import current_invocation
from homelab_fleet.core.service import ActionError, Done, Service, action
from homelab_fleet.domain.planner import build_plan, find_cut_vertices
from homelab_fleet.domain.profiles import (
    HardwareMixin,
    NodeProfile,
    ProfileError,
    ResolvedProfile,
    plan_blade_clone_graph,
    resolve_profile,
)
from homelab_fleet.domain.provisioning import (
    BundleRequest,
    BundleSecurityError,
    EnrollmentTicket,
    ProvisioningBundle,
    allowlisted_resolved_profile,
    build_usb_bundle,
    validate_hub_url,
)
from homelab_fleet.domain.secrets import scrub_identifier
from homelab_fleet.domain.seed import default_mixins, default_profiles
from homelab_fleet.domain.topology import Draft, FleetNode, TopologyGraph, node_kind_defaults, validate_slug
from homelab_fleet.domain.ui import ui
from homelab_fleet.services.topology import TopologyService

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime

ProfilesListener = Callable[[], None]

_PREVIEW_CERT_PIN = "0" * 64
_WG_PUBKEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
_SPINE_NODE_KINDS: frozenset[str] = frozenset(
    {"gateway", "unifi_switch", "pihole_dns", "caddy_proxy", "authelia_auth", "wireguard_vpn"}
)


class ProfilesConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hub_url: str = Field(
        default="https://fleet.home.arpa",
        json_schema_extra=ui(format="url", help="Hub URL embedded in USB enrollment tickets."),
    )
    hub_cert_sha256: str = Field(
        default=_PREVIEW_CERT_PIN,
        pattern=r"^[0-9a-f]{64}$",
        json_schema_extra=ui(
            format="code",
            help="SHA-256 fingerprint of a presented hub TLS certificate (leaf, intermediate, or root CA) or its SPKI.",
        ),
    )
    enrollment_ttl_s: int = Field(
        default=86400,
        ge=300,
        le=604800,
        json_schema_extra=ui(widget="duration", help="Lifetime of one-time USB enrollment tokens."),
    )

    @field_validator("hub_url")
    @classmethod
    def _check_hub_url(cls, value: str) -> str:
        return validate_hub_url(value)


class ProfilesState(BaseModel):
    profiles: list[NodeProfile] = Field(default_factory=list)
    mixins: list[HardwareMixin] = Field(default_factory=list)


class ResolveProfileInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile_id: str = Field(max_length=63)
    mixin_ids: list[str] = Field(default_factory=list)
    overrides: dict[str, JsonValue] = Field(default_factory=dict)
    params: dict[str, str | int | bool] = Field(default_factory=dict)
    node_id: str = Field(default="preview-node", max_length=63)

    @field_validator("profile_id")
    @classmethod
    def _check_profile_id(cls, value: str) -> str:
        return validate_slug(value, "profile_id")

    @field_validator("node_id")
    @classmethod
    def _check_node_id(cls, value: str) -> str:
        return validate_slug(value, "node_id")

    @field_validator("mixin_ids")
    @classmethod
    def _check_mixin_ids(cls, values: list[str]) -> list[str]:
        return [validate_slug(item, "mixin_id") for item in values]


class UpsertProfileInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile: NodeProfile


class UpsertMixinInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mixin: HardwareMixin


class BuildUsbBundleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(max_length=63, json_schema_extra=ui(bind="node"))
    bundle: BundleRequest

    @field_validator("node_id")
    @classmethod
    def _check_node_id(cls, value: str) -> str:
        return validate_slug(value, "node_id")


class RedeemEnrollmentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(min_length=1, max_length=63)
    one_time_token: str = Field(min_length=16, max_length=256)
    wireguard_public_key: str | None = None

    @field_validator("node_id")
    @classmethod
    def _validate_node_id(cls, value: str) -> str:
        return validate_slug(value, "node_id")

    @field_validator("wireguard_public_key")
    @classmethod
    def _validate_wg_pubkey(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not _WG_PUBKEY_RE.fullmatch(cleaned):
            raise ValueError("wireguard_public_key must be a 44-character standard base64 WireGuard public key")
        try:
            decoded = base64.b64decode(cleaned, validate=True)
        except (binascii.Error, ValueError) as error:
            raise ValueError("wireguard_public_key must be valid base64") from error
        if len(decoded) != 32 or base64.b64encode(decoded).decode("ascii") != cleaned:
            raise ValueError("wireguard_public_key must be canonical 32-byte base64")
        return cleaned


class EnrollmentRedeemResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token_id: str
    node_id: str
    consumed_at: float
    wireguard_public_key_stored: bool = False
    resolved: ResolvedProfile


class RevokeEnrollmentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token_id: str = Field(min_length=8, max_length=64, pattern=r"^[a-z0-9][a-z0-9_-]{7,63}$")


class ResetEnrollmentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(json_schema_extra=ui(bind="node"))

    @field_validator("node_id")
    @classmethod
    def _check_node_id(cls, value: str) -> str:
        return validate_slug(value, "node_id")


class BladeBayTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    row: int = Field(ge=1, le=8)
    col: int = Field(ge=1, le=8)


class CloneBladeInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(max_length=63, json_schema_extra=ui(placeholder="clone-truenas-blades"))
    source_node_id: str = Field(default="truenas-r1-c1", max_length=63, json_schema_extra=ui(bind="node"))
    target_bays: list[BladeBayTarget] = Field(
        default_factory=list,
        json_schema_extra=ui(help="Target (row, col) bays; empty clones into all other bays in the chassis."),
    )

    @field_validator("draft_id")
    @classmethod
    def _check_draft_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")

    @field_validator("source_node_id")
    @classmethod
    def _check_source_node_id(cls, value: str) -> str:
        return validate_slug(value, "source_node_id")


class CloneBladeResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str
    source_node_id: str
    cloned_node_ids: list[str]
    topology_hash: str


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
        self._listeners: list[ProfilesListener] = []

    def listen(self, callback: ProfilesListener) -> None:
        self._listeners.append(callback)

    def profiles_map(self) -> dict[str, NodeProfile]:
        return dict(self._profiles)

    def mixins_map(self) -> dict[str, HardwareMixin]:
        return dict(self._mixins)

    def _publish(self) -> None:
        self.set_state(
            ProfilesState(
                profiles=sorted(self._profiles.values(), key=lambda p: p.id),
                mixins=sorted(self._mixins.values(), key=lambda m: m.id),
            )
        )
        for callback in self._listeners:
            callback()

    def apply_snapshot(
        self,
        stored_profiles: dict[str, JsonValue],
        stored_mixins: dict[str, JsonValue],
    ) -> tuple[dict[str, NodeProfile], dict[str, HardwareMixin]]:
        """Update in-memory profile/mixin maps from one consistent SQLite WAL snapshot."""
        next_profiles = (
            {key: NodeProfile.model_validate(val) for key, val in stored_profiles.items()}
            if stored_profiles
            else self._profiles
        )
        next_mixins = (
            {key: HardwareMixin.model_validate(val) for key, val in stored_mixins.items()}
            if stored_mixins
            else self._mixins
        )
        changed = next_profiles != self._profiles or next_mixins != self._mixins
        self._profiles = next_profiles
        self._mixins = next_mixins
        if changed:
            self._publish()
        return dict(self._profiles), dict(self._mixins)

    async def reload_from_db(self) -> None:
        """Reload profiles and mixins from SQLite at one consistent WAL snapshot."""
        _committed, _drafts, stored_profiles, stored_mixins, _ver = await self.runtime.db.read_planning_snapshot()
        self.apply_snapshot(stored_profiles, stored_mixins)

    @override
    async def start(self) -> None:
        defaults = default_profiles()
        stored_profiles = await self.runtime.db.kv_all("profiles")
        if not stored_profiles:
            for key, profile in defaults.items():
                await self.runtime.db.kv_insert_only("profiles", key, profile.model_dump(mode="json"))
            stored_profiles = await self.runtime.db.kv_all("profiles")
        else:
            # Backfill default `vault_sync` onto existing built-in Linux profiles only when absent,
            # preserving any operator overrides or edits.
            backfilled = False
            for key, default_prof in defaults.items():
                if "vault_sync" not in default_prof.values or key not in stored_profiles:
                    continue
                existing = NodeProfile.model_validate(stored_profiles[key])
                if existing.node_kind == default_prof.node_kind and "vault_sync" not in existing.values:
                    updated = existing.model_copy(
                        update={"values": {**existing.values, "vault_sync": default_prof.values["vault_sync"]}}
                    )
                    await self.runtime.db.kv_put("profiles", key, updated.model_dump(mode="json"))
                    backfilled = True
            if backfilled:
                stored_profiles = await self.runtime.db.kv_all("profiles")
        self._profiles = {key: NodeProfile.model_validate(val) for key, val in stored_profiles.items()}

        stored_mixins = await self.runtime.db.kv_all("mixins")
        if not stored_mixins:
            for key, mixin in default_mixins().items():
                await self.runtime.db.kv_insert_only("mixins", key, mixin.model_dump(mode="json"))
            stored_mixins = await self.runtime.db.kv_all("mixins")
        self._mixins = {key: HardwareMixin.model_validate(val) for key, val in stored_mixins.items()}
        self._publish()

    @action(title="Resolve profile with provenance", query=True, min_tier="read_only")
    async def resolve(self, request: ResolveProfileInput) -> ResolvedProfile:
        """Compute concrete config and per-field provenance for a profile + mixins + overrides."""
        await self.reload_from_db()
        base_profile = self._profiles.get(request.profile_id)
        if base_profile is None:
            raise ActionError(f"unknown profile {scrub_identifier(request.profile_id)}", status=400)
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

    async def profile_version(self) -> int:
        return await self.runtime.db.profile_version()

    def _preflight_committed_nodes(
        self,
        committed: TopologyGraph,
        open_drafts: dict[str, Draft],
        base_profiles: dict[str, NodeProfile],
        base_mixins: dict[str, HardwareMixin],
        candidate_profiles: dict[str, NodeProfile],
        candidate_mixins: dict[str, HardwareMixin],
    ) -> None:
        """Ensure shared profile/mixin edits cannot bypass critical-node controls or violate fleet invariants."""
        cut_set = set(find_cut_vertices(committed))
        ctx = current_invocation()

        # Prevent non-interactive (MCP) shared profile/mixin edits from altering live control-plane/cut-vertex nodes
        # in committed topology OR in any open staged draft, and reject shared profile edits introducing typed-field
        # mismatches against committed node.config values.
        typed_sync_fields = (
            "management_ip",
            "hostname",
            "host_node_id",
            "ssh_user",
            "ssh_port",
            "os_family",
            "arcus_profile",
            "keep_lightweight",
            "api_url",
            "zfs_pools",
            "device_class",
            "device_name",
            "access_routes",
            "t3_client",
        )
        affected_critical: list[str] = []
        config_mismatches: list[str] = []
        for node in committed.nodes:
            if node.lifecycle == "decommissioned" or not node.profile_id:
                continue
            try:
                before_res = resolve_profile(
                    node.profile_id,
                    base_profiles,
                    base_mixins,
                    mixin_ids=node.mixins,
                    overrides=node.overrides,
                    params=node.params,
                    node_id=node.id,
                    defaults=node_kind_defaults(node.kind),
                    expected_kind=node.kind,
                )
                before_vals = before_res.values
            except (ProfileError, ValueError):
                before_vals = {}
            try:
                after_res = resolve_profile(
                    node.profile_id,
                    candidate_profiles,
                    candidate_mixins,
                    mixin_ids=node.mixins,
                    overrides=node.overrides,
                    params=node.params,
                    node_id=node.id,
                    defaults=node_kind_defaults(node.kind),
                    expected_kind=node.kind,
                )
                after_vals = after_res.values
                after_explicit = {
                    entry.path.split(".", 1)[0].split("[", 1)[0]
                    for entry in after_res.provenance
                    if entry.layer_kind != "default"
                }
            except (ProfileError, ValueError):
                after_vals = None
                after_explicit = set()
            if after_vals != before_vals:
                if node.lifecycle == "live" and (
                    node.kind in _SPINE_NODE_KINDS
                    or node.kind == "truenas_blade"
                    or node.control_plane_role in {"hub", "operator", "critical_path"}
                    or node.id in cut_set
                ):
                    affected_critical.append(node.id)
                if after_vals is not None:
                    config_mismatches.extend(
                        f"PROFILE_CONFIG_MISMATCH: node {node.id!r} resolved {field!r} "
                        f"({after_vals.get(field)!r}) disagrees with node.config.{field} "
                        f"({getattr(node.config, field)!r})"
                        for field in typed_sync_fields
                        if (
                            field in after_explicit
                            and hasattr(node.config, field)
                            and after_vals.get(field) != before_vals.get(field)
                            and after_vals.get(field) != getattr(node.config, field)
                        )
                    )

        for draft in open_drafts.values():
            draft_cut_set = set(find_cut_vertices(draft.graph))
            for node in draft.graph.nodes:
                if node.lifecycle != "live" or not node.profile_id:
                    continue
                if (
                    node.kind not in _SPINE_NODE_KINDS
                    and node.kind != "truenas_blade"
                    and node.control_plane_role not in {"hub", "operator", "critical_path"}
                    and node.id not in draft_cut_set
                ):
                    continue
                try:
                    d_before = resolve_profile(
                        node.profile_id,
                        base_profiles,
                        base_mixins,
                        mixin_ids=node.mixins,
                        overrides=node.overrides,
                        params=node.params,
                        node_id=node.id,
                        defaults=node_kind_defaults(node.kind),
                        expected_kind=node.kind,
                    ).values
                except (ProfileError, ValueError):
                    d_before = {}
                try:
                    d_after = resolve_profile(
                        node.profile_id,
                        candidate_profiles,
                        candidate_mixins,
                        mixin_ids=node.mixins,
                        overrides=node.overrides,
                        params=node.params,
                        node_id=node.id,
                        defaults=node_kind_defaults(node.kind),
                        expected_kind=node.kind,
                    ).values
                except (ProfileError, ValueError):
                    d_after = None
                if d_after != d_before:
                    label = f"{node.id} (draft {draft.draft_id})"
                    if label not in affected_critical:
                        affected_critical.append(label)

        if affected_critical and ctx is not None and ctx.channel == "mcp":
            raise ActionError(
                f"profile/mixin update alters live control-plane/cut-vertex node(s) {', '.join(affected_critical)} "
                "and cannot be applied over MCP; edit interactively or stage a new profile",
                status=403,
            )
        if config_mismatches:
            raise ActionError(
                f"profile/mixin update violates committed fleet invariants: {'; '.join(config_mismatches)}",
                status=422,
            )

        synthetic = Draft(
            draft_id="profile-preflight-check",
            title="Profile preflight validation",
            base_revision=committed.revision,
            source="ui",
            created_at=time.time(),
            graph=committed,
        )
        plan = build_plan(
            committed,
            synthetic,
            profiles=candidate_profiles,
            mixins=candidate_mixins,
        )
        errors = [diag for diag in plan.diagnostics if diag.severity == "error"]
        if errors:
            summary = "; ".join(f"{diag.code}: {diag.message}" for diag in errors)
            raise ActionError(f"profile/mixin update violates committed fleet invariants: {summary}", status=422)

    @action(title="Save node profile", min_tier="full_operator")
    async def upsert_profile(self, request: UpsertProfileInput) -> NodeProfile:
        """Create or update a base or derived node profile, validating inheritance and committed fleet preflight."""
        (
            committed_raw,
            drafts_raw,
            stored_profiles,
            stored_mixins,
            snap_ver,
        ) = await self.runtime.db.read_planning_snapshot()
        committed = (
            TopologyGraph.model_validate(committed_raw) if committed_raw is not None else self._topology.committed
        )
        open_drafts = {key: Draft.model_validate(val) for key, val in drafts_raw.items()}
        snap_drafts_hash = canonical_drafts_hash(drafts_raw)
        base_profiles, base_mixins = self.apply_snapshot(stored_profiles, stored_mixins)
        candidate = {**base_profiles, request.profile.id: request.profile}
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
        for child in candidate.values():
            if child.extends == request.profile.id and child.node_kind != request.profile.node_kind:
                raise ActionError(
                    f"child profile {child.id!r} ({child.node_kind!r}) extends {request.profile.id!r}; "
                    f"cannot change node_kind to {request.profile.node_kind!r}",
                    status=422,
                )
        self._preflight_committed_nodes(committed, open_drafts, base_profiles, base_mixins, candidate, base_mixins)
        try:
            await self.runtime.db.put_profile_or_mixin_atomic(
                "profiles",
                request.profile.id,
                request.profile.model_dump(mode="json"),
                expected_topology_revision=committed.revision,
                expected_profile_version=snap_ver,
                expected_drafts_hash=snap_drafts_hash,
                now=time.time(),
            )
        except TopologyConflictError as error:
            await self.reload_from_db()
            raise ActionError(str(error), status=409) from error
        self._profiles[request.profile.id] = request.profile
        self._publish()
        return request.profile

    @action(title="Save hardware mixin", min_tier="full_operator")
    async def upsert_mixin(self, request: UpsertMixinInput) -> HardwareMixin:
        """Create or update a reusable hardware or role mixin after verifying committed fleet preflight."""
        (
            committed_raw,
            drafts_raw,
            stored_profiles,
            stored_mixins,
            snap_ver,
        ) = await self.runtime.db.read_planning_snapshot()
        committed = (
            TopologyGraph.model_validate(committed_raw) if committed_raw is not None else self._topology.committed
        )
        open_drafts = {key: Draft.model_validate(val) for key, val in drafts_raw.items()}
        snap_drafts_hash = canonical_drafts_hash(drafts_raw)
        base_profiles, base_mixins = self.apply_snapshot(stored_profiles, stored_mixins)
        candidate_mixins = {**base_mixins, request.mixin.id: request.mixin}
        self._preflight_committed_nodes(
            committed, open_drafts, base_profiles, base_mixins, base_profiles, candidate_mixins
        )
        try:
            await self.runtime.db.put_profile_or_mixin_atomic(
                "mixins",
                request.mixin.id,
                request.mixin.model_dump(mode="json"),
                expected_topology_revision=committed.revision,
                expected_profile_version=snap_ver,
                expected_drafts_hash=snap_drafts_hash,
                now=time.time(),
            )
        except TopologyConflictError as error:
            await self.reload_from_db()
            raise ActionError(str(error), status=409) from error
        self._mixins[request.mixin.id] = request.mixin
        self._publish()
        return request.mixin

    async def _resolve_for_node(self, node_id: str) -> tuple[ResolvedProfile, FleetNode, int, int]:
        stored, raw_drafts, raw_profiles, raw_mixins, snap_ver = await self.runtime.db.read_planning_snapshot()
        committed = TopologyGraph.model_validate(stored) if stored is not None else self._topology.committed
        drafts = {key: Draft.model_validate(value) for key, value in raw_drafts.items()}
        self._topology.apply_snapshot(committed, drafts)
        profiles_map, mixins_map = self.apply_snapshot(raw_profiles, raw_mixins)
        node = committed.node_map().get(node_id)
        if node is None:
            raise ActionError(f"unknown node {scrub_identifier(node_id)}", status=404)
        profile_id = node.profile_id
        if profile_id is None:
            raise ActionError(f"node {node_id!r} has no profile_id assigned", status=400)
        try:
            resolved = resolve_profile(
                profile_id,
                profiles_map,
                mixins_map,
                mixin_ids=node.mixins,
                overrides=node.overrides,
                params=node.params,
                node_id=node.id,
                defaults=node_kind_defaults(node.kind),
                expected_kind=node.kind,
            )
        except (ProfileError, ValueError) as error:
            raise ActionError(str(error), status=400) from error
        return resolved, node, committed.revision, snap_ver

    @action(title="Preview USB provisioning bundle", query=True, min_tier="plan_only")
    async def preview_usb_bundle(self, request: BuildUsbBundleInput) -> ProvisioningBundle:
        """Render a dry-run USB provisioning bundle with a synthetic preview ticket (mints no token)."""
        resolved, node, _snap_rev, _snap_ver = await self._resolve_for_node(request.node_id)
        try:
            ticket = EnrollmentTicket(
                token_id="preview-only-token",
                node_id=node.id,
                hub_url=self.config.hub_url,
                hub_cert_sha256=self.config.hub_cert_sha256,
                expires_at=time.time() + self.config.enrollment_ttl_s,
                one_time_token="preview-not-a-real-enrollment-token",
            )
            return build_usb_bundle(node, resolved, request.bundle, ticket)
        except (ValueError, BundleSecurityError) as error:
            raise ActionError(str(error), status=400) from error

    @action(title="Build USB provisioning bundle", confirm=True, min_tier="full_operator")
    async def build_usb_bundle(self, request: BuildUsbBundleInput) -> ProvisioningBundle:
        """Compile and verify a zero-secret USB bundle, then persist its hashed single-use token."""
        if (
            self.config.hub_url.strip().lower().startswith("https://")
            and self.config.hub_cert_sha256 == _PREVIEW_CERT_PIN
        ):
            raise ActionError(
                "profiles.hub_cert_sha256 is set to the all-zero preview placeholder; configure the real hub TLS "
                "certificate, SPKI, or CA SHA-256 fingerprint before minting a USB enrollment bundle",
                status=422,
            )
        resolved, node, snap_rev, snap_ver = await self._resolve_for_node(request.node_id)
        if node.lifecycle == "decommissioned":
            raise ActionError(
                f"cannot mint USB enrollment bundle for decommissioned node {node.id!r}",
                status=409,
            )
        ctx = current_invocation()
        if ctx is not None and ctx.channel == "mcp":
            if node.lifecycle == "live":
                raise ActionError(
                    f"cannot mint USB enrollment bundle for live node {node.id!r} over MCP; "
                    "use interactive UI/CLI or target a planned node",
                    status=403,
                )
            if await self.runtime.db.kv_get("enrolled_nodes", node.id) is not None:
                raise ActionError(
                    f"cannot mint USB enrollment bundle for already-enrolled node {node.id!r} over MCP; "
                    "use interactive UI/CLI for re-provisioning",
                    status=403,
                )
        now = time.time()
        token_id = f"enr-{secrets.token_hex(8)}"
        raw_token = f"enr_tok_{secrets.token_hex(32)}"
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expires_at = now + self.config.enrollment_ttl_s
        try:
            ticket = EnrollmentTicket(
                token_id=token_id,
                node_id=node.id,
                hub_url=self.config.hub_url,
                hub_cert_sha256=self.config.hub_cert_sha256,
                expires_at=expires_at,
                one_time_token=raw_token,
            )
            bundle = build_usb_bundle(node, resolved, request.bundle, ticket)
        except (ValueError, BundleSecurityError) as error:
            raise ActionError(str(error), status=400) from error
        try:
            await self.runtime.db.insert_enrollment_token_atomic(
                token_id=token_id,
                node_id=node.id,
                token_hash=token_hash,
                created_at=now,
                expires_at=expires_at,
                forbid_live_or_enrolled=ctx is not None and ctx.channel == "mcp",
                expected_node_kind=node.kind,
                expected_topology_revision=snap_rev,
                expected_profile_version=snap_ver,
            )
        except EnrollmentError as error:
            raise ActionError(error.message, status=error.status) from error
        return bundle

    async def redeem_enrollment_token(self, request: RedeemEnrollmentInput) -> EnrollmentRedeemResult:
        """Verify token, resolve profile, then atomically burn the single-use enrollment token."""
        token_hash = hashlib.sha256(request.one_time_token.encode("utf-8")).hexdigest()
        now = time.time()
        try:
            await self.runtime.db.verify_enrollment_token(token_hash=token_hash, node_id=request.node_id, now=now)
        except EnrollmentError as error:
            raise ActionError(error.message, status=error.status) from error
        resolved, node, _snap_rev, _snap_ver = await self._resolve_for_node(request.node_id)
        if node.lifecycle == "decommissioned":
            raise ActionError(
                f"cannot redeem enrollment token for decommissioned node {node.id!r}",
                status=409,
            )
        try:
            token_id, stored_wg = await self.runtime.db.consume_enrollment_atomic(
                token_hash=token_hash,
                node_id=request.node_id,
                now=now,
                wireguard_public_key=request.wireguard_public_key,
            )
        except EnrollmentError as error:
            raise ActionError(error.message, status=error.status) from error
        return EnrollmentRedeemResult(
            token_id=token_id,
            node_id=request.node_id,
            consumed_at=now,
            wireguard_public_key_stored=stored_wg,
            resolved=allowlisted_resolved_profile(resolved),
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

    @action(
        title="Reset node enrollment binding",
        danger=True,
        confirm=True,
        min_tier="full_operator",
        interactive_only=True,
    )
    async def reset_enrollment(self, request: ResetEnrollmentInput) -> Done:
        """Revoke active tokens and clear a node's bound enrollment/WireGuard identity for OS reinstall."""
        try:
            revoked, cleared = await self.runtime.db.reset_node_enrollment_atomic(
                node_id=request.node_id, now=time.time()
            )
        except EnrollmentError as error:
            raise ActionError(error.message, status=error.status) from error
        status_note = "cleared bound identity" if cleared else "no prior binding"
        return Done(
            ok=True,
            message=f"Reset enrollment for {request.node_id}: {status_note}, revoked {revoked} active token(s)",
        )

    @action(title="Clone TrueNAS blade to planned bays", min_tier="plan_only")
    async def clone_blade(self, request: CloneBladeInput) -> CloneBladeResult:
        """Clone a source TrueNAS blade's profile, mixins, and ZFS layout into target rack bays as a staged draft."""
        await self._topology.reload_from_db()
        committed = self._topology.committed
        bays = [(bay.row, bay.col) for bay in request.target_bays] or None
        try:
            cloned_graph, cloned_ids = plan_blade_clone_graph(
                committed,
                source_node_id=request.source_node_id,
                target_bays=bays,
            )
        except (ProfileError, ValueError) as error:
            raise ActionError(str(error), status=422) from error
        ctx = current_invocation()
        source_channel = "ui"
        if ctx is not None:
            if ctx.channel == "mcp":
                source_channel = "mcp"
            elif ctx.channel == "cli":
                source_channel = "cli"
        draft = Draft(
            draft_id=request.draft_id,
            title=f"Clone {request.source_node_id} to {', '.join(cloned_ids)}",
            base_revision=committed.revision,
            source="mcp" if source_channel == "mcp" else "cli" if source_channel == "cli" else "ui",
            created_at=time.time(),
            graph=cloned_graph,
        )
        saved = await self._topology.save_draft(draft, create_only=True)
        return CloneBladeResult(
            draft_id=saved.draft_id,
            source_node_id=request.source_node_id,
            cloned_node_ids=cloned_ids,
            topology_hash=saved.topology_hash,
        )
