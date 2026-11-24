"""CapabilitiesService: single standardized endpoint exposing offline service contracts and opt-in controls."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import TYPE_CHECKING, Literal, override

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator

from homelab_fleet.core.service import ActionError, NoInput, Service, action
from homelab_fleet.domain.secrets import scrub_identifier
from homelab_fleet.domain.service_contract import (
    ExposureMode,
    ServiceDescriptorDocument,
    build_exposure_draft_graph,
    build_exposure_form_schema,
    infer_exposure_mode,
    service_contract_json_schema,
)
from homelab_fleet.domain.topology import AppServiceConfig, Draft, TopologyGraph, validate_hostname, validate_slug
from homelab_fleet.domain.ui import ui
from homelab_fleet.drivers.protocol import StepOutcome
from homelab_fleet.drivers.service_contract import (
    LoadedServiceContract,
    discover_service_contracts,
)
from homelab_fleet.services.inventory import InventoryService
from homelab_fleet.services.planner import PlannerService
from homelab_fleet.services.topology import TopologyService

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime

ContractVerificationStatus = Literal["verified", "unpinned", "hash_mismatch", "missing", "unimported"]


class ManagedServiceCapabilities(BaseModel):
    """Standardized offline capability record for one managed or discovered service."""

    model_config = ConfigDict(extra="forbid")

    node_id: str | None = Field(default=None, json_schema_extra=ui(format="code"))
    contract_id: str = Field(json_schema_extra=ui(format="code"))
    name: str
    verification: ContractVerificationStatus = Field(
        json_schema_extra=ui(
            format="badge",
            tones={
                "verified": "good",
                "unpinned": "warn",
                "hash_mismatch": "bad",
                "missing": "bad",
                "unimported": "info",
            },
        )
    )
    pinned_sha256: str | None = Field(default=None, json_schema_extra=ui(format="code"))
    observed_sha256: str | None = Field(default=None, json_schema_extra=ui(format="code"))
    source_path: str | None = Field(default=None, json_schema_extra=ui(format="path"))
    current_exposure_mode: ExposureMode | None = None
    exposure_form_schema: dict[str, JsonValue] | None = None
    descriptor: ServiceDescriptorDocument | None = None


class CapabilitiesConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CapabilitiesState(BaseModel):
    contract_schema_version: Literal[1] = 1
    contract_json_schema: dict[str, JsonValue] = Field(default_factory=dict)
    user_bus_available: bool = False
    services: list[ManagedServiceCapabilities] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class StagePinInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(max_length=63, json_schema_extra=ui(bind="node"))
    contract_id: str = Field(max_length=63, json_schema_extra=ui(format="code"))
    draft_id: str = Field(default="pin-service-contract", max_length=63)

    @field_validator("node_id", "contract_id", "draft_id")
    @classmethod
    def _check_slugs(cls, value: str) -> str:
        return validate_slug(value, "slug")


class StageExposureInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(max_length=63, json_schema_extra=ui(bind="node"))
    mode: ExposureMode = Field(json_schema_extra=ui(widget="select"))
    hostname: str | None = Field(default=None, max_length=253)
    auth_required: bool | None = None
    draft_id: str = Field(default="update-service-exposure", max_length=63)

    @field_validator("node_id", "draft_id")
    @classmethod
    def _check_slugs(cls, value: str) -> str:
        return validate_slug(value, "slug")

    @field_validator("hostname")
    @classmethod
    def _check_hostname(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return validate_hostname(value.strip().rstrip("."), "hostname")


class InvokeServiceActionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(max_length=63, json_schema_extra=ui(bind="node"))
    action_id: str = Field(max_length=63, json_schema_extra=ui(format="code"))

    @field_validator("node_id", "action_id")
    @classmethod
    def _check_slugs(cls, value: str) -> str:
        return validate_slug(value, "slug")


class CapabilitiesService(Service[CapabilitiesConfig, CapabilitiesState]):
    id = "capabilities"
    title = "Service Capabilities"
    description = (
        "Single standardized offline capability endpoint listing fleet.service.json contracts, "
        "verification hashes, and opt-in exposure/action schemas."
    )
    Config = CapabilitiesConfig
    State = CapabilitiesState

    def __init__(
        self,
        runtime: Runtime,
        topology: TopologyService,
        inventory: InventoryService,
        planner: PlannerService,
        *,
        user_bus_override: bool | None = None,
    ) -> None:
        super().__init__(runtime)
        self._topology = topology
        self._inventory = inventory
        self._planner = planner
        self._user_bus_override = user_bus_override
        self._discovered: dict[str, LoadedServiceContract] = {}
        self._warnings: list[str] = []
        topology.listen(self._rebuild)

    def _roots(self) -> list[Path]:
        return [Path(raw).expanduser() for raw in self._inventory.config.forge_scan_roots]

    def _bus_ok(self) -> bool:
        if self._user_bus_override is not None:
            return self._user_bus_override
        return self._planner.user_bus_available()

    def _scan_sync(self) -> tuple[dict[str, LoadedServiceContract], list[str]]:
        warnings: list[str] = []
        loaded = discover_service_contracts(self._roots(), warnings=warnings)
        by_id: dict[str, LoadedServiceContract] = {}
        counts: dict[str, int] = {}
        for item in loaded:
            counts[item.descriptor.id] = counts.get(item.descriptor.id, 0) + 1
            by_id[item.descriptor.id] = item
        for cid, count in sorted(counts.items()):
            if count > 1:
                warnings.append(f"duplicate service contract id {cid!r} found {count} times; refused until unique")
                by_id.pop(cid, None)
        return by_id, warnings

    def _rebuild(self, graph: TopologyGraph) -> None:
        entries: list[ManagedServiceCapabilities] = []
        referenced_ids: set[str] = set()
        for node in graph.nodes:
            if node.lifecycle == "decommissioned" or not isinstance(node.config, AppServiceConfig):
                continue
            cid = node.config.service_contract_id
            if cid is None:
                continue
            referenced_ids.add(cid)
            loaded = self._discovered.get(cid)
            pinned = node.config.descriptor_sha256
            if loaded is None:
                status: ContractVerificationStatus = "missing"
                desc = None
                observed_sha = None
                src_path = None
            else:
                desc = loaded.descriptor
                observed_sha = loaded.descriptor_sha256
                src_path = loaded.source_path
                if pinned is None:
                    status = "unpinned"
                elif pinned.lower() == observed_sha.lower():
                    status = "verified"
                else:
                    status = "hash_mismatch"
            exp_schema = (
                build_exposure_form_schema(desc.capabilities.exposure)
                if desc is not None and desc.capabilities.exposure is not None and desc.capabilities.exposure.enabled
                else None
            )
            entries.append(
                ManagedServiceCapabilities(
                    node_id=node.id,
                    contract_id=cid,
                    name=node.label,
                    verification=status,
                    pinned_sha256=pinned,
                    observed_sha256=observed_sha,
                    source_path=src_path,
                    current_exposure_mode=infer_exposure_mode(node, graph),
                    exposure_form_schema=exp_schema,
                    descriptor=desc,
                )
            )

        for cid, loaded in sorted(self._discovered.items()):
            if cid in referenced_ids:
                continue
            exp_cap = loaded.descriptor.capabilities.exposure
            entries.append(
                ManagedServiceCapabilities(
                    node_id=None,
                    contract_id=cid,
                    name=loaded.descriptor.name,
                    verification="unimported",
                    pinned_sha256=None,
                    observed_sha256=loaded.descriptor_sha256,
                    source_path=loaded.source_path,
                    current_exposure_mode=None,
                    exposure_form_schema=(
                        build_exposure_form_schema(exp_cap) if exp_cap is not None and exp_cap.enabled else None
                    ),
                    descriptor=loaded.descriptor,
                )
            )

        entries.sort(key=lambda item: (item.node_id is None, item.name.lower(), item.contract_id))
        self.set_state(
            CapabilitiesState(
                contract_schema_version=1,
                contract_json_schema=service_contract_json_schema(),
                user_bus_available=self._bus_ok(),
                services=entries,
                warnings=list(self._warnings),
            )
        )

    @override
    async def start(self) -> None:
        self._discovered, self._warnings = await asyncio.to_thread(self._scan_sync)
        self._rebuild(self._topology.committed)

    @action(title="List service capabilities", query=True, min_tier="read_only")
    async def refresh(self, _request: NoInput) -> CapabilitiesState:
        """Scan configured roots offline for `fleet.service.json` descriptors and return standardized capabilities."""
        await self._topology.reload_from_db()
        self._discovered, self._warnings = await asyncio.to_thread(self._scan_sync)
        self._rebuild(self._topology.committed)
        return self.state

    @action(title="Stage service contract pin", min_tier="plan_only")
    async def stage_pin(self, request: StagePinInput) -> Draft:
        """Stage a reviewable high-risk draft pinning a validated offline `fleet.service.json` SHA-256 onto a node."""
        await self._topology.reload_from_db()
        self._discovered, self._warnings = await asyncio.to_thread(self._scan_sync)
        committed = self._topology.committed
        node = committed.node_map().get(request.node_id)
        if node is None:
            raise ActionError(f"unknown node {scrub_identifier(request.node_id)}", status=404)
        if not isinstance(node.config, AppServiceConfig):
            raise ActionError(f"node {request.node_id!r} is not an app_service", status=400)
        loaded = self._discovered.get(request.contract_id)
        if loaded is None:
            raise ActionError(
                f"service contract {request.contract_id!r} not found in configured forge_scan_roots",
                status=404,
            )
        doc = loaded.descriptor
        lc = doc.capabilities.lifecycle
        updates: dict[str, object] = {
            "service_contract_id": doc.id,
            "descriptor_sha256": loaded.descriptor_sha256,
            "port": doc.port,
            "protocol": doc.protocol,
            "health_path": doc.health_path,
        }
        if lc is not None and lc.enabled:
            updates["runtime"] = "systemd"
            updates["lifecycle_policy"] = lc.policy
            updates["controllable"] = True
        updated_node = node.model_copy(update={"config": node.config.model_copy(update=updates)})
        next_nodes = [updated_node if n.id == node.id else n.model_copy(deep=True) for n in committed.nodes]
        summary_parts: list[str] = []
        if lc is not None and lc.enabled:
            summary_parts.append(f"unit={lc.supervisor.unit}")
        if doc.capabilities.actions:
            summary_parts.append("actions=" + ",".join(act.id for act in doc.capabilities.actions))
        if node.config.port != doc.port:
            summary_parts.append(f"port {node.config.port}->{doc.port}")
        detail_suffix = f" ({'; '.join(summary_parts)})" if summary_parts else ""
        draft = Draft(
            draft_id=request.draft_id,
            title=f"Pin {doc.id} [{loaded.descriptor_sha256[:12]}]{detail_suffix}"[:120],
            base_revision=committed.revision,
            source="ui",
            created_at=time.time(),
            graph=TopologyGraph(
                schema_version=committed.schema_version,
                revision=committed.revision,
                racks=[r.model_copy(deep=True) for r in committed.racks],
                nodes=next_nodes,
                edges=[e.model_copy(deep=True) for e in committed.edges],
            ),
        )
        self._rebuild(committed)
        return await self._topology.save_draft(draft, create_only=True)

    @action(title="Stage opt-in exposure change", min_tier="plan_only")
    async def stage_exposure(self, request: StageExposureInput) -> Draft:
        """Stage a preflight-validated topology draft switching an opted-in service's exposure mode."""
        await self._topology.reload_from_db()
        self._discovered, self._warnings = await asyncio.to_thread(self._scan_sync)
        committed = self._topology.committed
        self._rebuild(committed)
        node = committed.node_map().get(request.node_id)
        if node is None:
            raise ActionError(f"unknown node {scrub_identifier(request.node_id)}", status=404)
        if not isinstance(node.config, AppServiceConfig):
            raise ActionError(f"node {request.node_id!r} is not an app_service", status=400)
        cid = node.config.service_contract_id
        pinned = node.config.descriptor_sha256
        if cid is None or pinned is None:
            raise ActionError(
                f"service {request.node_id!r} does not have a pinned fleet.service.json contract",
                status=409,
            )
        loaded = self._discovered.get(cid)
        if loaded is None or loaded.descriptor_sha256.lower() != pinned.lower():
            raise ActionError(
                f"service contract {cid!r} is missing or changed since review; re-pin and approve first",
                status=409,
            )
        try:
            next_graph = build_exposure_draft_graph(
                committed,
                node_id=request.node_id,
                descriptor=loaded.descriptor,
                mode=request.mode,
                hostname=request.hostname,
                auth_required=request.auth_required,
            )
        except ValueError as error:
            raise ActionError(str(error), status=422) from error
        draft = Draft(
            draft_id=request.draft_id,
            title=f"Set {node.label} exposure -> {request.mode}",
            base_revision=committed.revision,
            source="ui",
            created_at=time.time(),
            graph=next_graph,
        )
        return await self._topology.save_draft(draft, create_only=True)

    @action(title="Invoke service capability action", confirm=True, min_tier="apply_safe")
    async def invoke_action(self, request: InvokeServiceActionInput) -> StepOutcome:
        """Execute an allowlisted action declared by a verified `fleet.service.json` through PlannerService's lock."""
        return await self._planner.execute_contract_action(node_id=request.node_id, action_id=request.action_id)
