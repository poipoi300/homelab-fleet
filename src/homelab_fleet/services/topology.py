"""TopologyService: owns committed desired graph, staged drafts, and node/edge mutations."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import TYPE_CHECKING, ClassVar, Literal, override

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError, field_validator

from homelab_fleet.core.db import ApprovalConsumedError, TopologyConflictError
from homelab_fleet.core.events import Event, Severity
from homelab_fleet.core.runtime import current_invocation
from homelab_fleet.core.service import ActionError, NoInput, Service, action
from homelab_fleet.domain.secrets import assert_no_inline_secrets, format_validation_error, scrub_identifier
from homelab_fleet.domain.seed import build_seed_corrections_graph, default_topology
from homelab_fleet.domain.topology import (
    Draft,
    FleetNode,
    IpmiBmcConfig,
    TopologyEdge,
    TopologyGraph,
    TrueNasBladeConfig,
    canonical_topology_hash,
    validate_no_control_chars,
    validate_slug,
)
from homelab_fleet.domain.ui import ui

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime

TopologyListener = Callable[[TopologyGraph], None]


class TopologyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    auto_seed_default_network: bool = Field(
        default=True,
        json_schema_extra=ui(
            widget="toggle",
            help="Seed the initial home-network topology when starting from an empty database.",
        ),
    )


class TopologyState(BaseModel):
    committed: TopologyGraph = Field(default_factory=default_topology)
    drafts: list[Draft] = Field(default_factory=list)


class TopologyChanged(Event):
    type: ClassVar[str] = "topology.committed"
    revision: int
    draft_id: str

    def title(self) -> str:
        return f"Committed revision {self.revision} from draft {self.draft_id}"

    def severity(self) -> Severity:
        return "success"


class CreateDraftInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(json_schema_extra=ui(placeholder="add-caddy-route"))
    title: str = Field(min_length=1, max_length=140)
    source: Literal["ui", "cli", "mcp", "inventory_import"] = Field(default="ui", json_schema_extra=ui(widget="select"))

    @field_validator("draft_id")
    @classmethod
    def _check_draft_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")

    @field_validator("title")
    @classmethod
    def _check_title(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "draft.title")
        assert_no_inline_secrets(cleaned, "draft.title")
        return cleaned


class DraftRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(max_length=63, json_schema_extra=ui(bind="draft"))

    @field_validator("draft_id")
    @classmethod
    def _check_draft_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")


class StageSeedCorrectionsInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(
        default="seed-corrections", max_length=63, json_schema_extra=ui(placeholder="seed-corrections")
    )

    @field_validator("draft_id")
    @classmethod
    def _check_draft_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")


class UpsertNodeInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(max_length=63, json_schema_extra=ui(bind="draft"))
    node: FleetNode

    @field_validator("draft_id")
    @classmethod
    def _check_draft_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")


class DeleteNodeInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(max_length=63, json_schema_extra=ui(bind="draft"))
    node_id: str = Field(max_length=63, json_schema_extra=ui(bind="node"))
    cascade_paired_bmc: bool = Field(
        default=False,
        json_schema_extra=ui(
            widget="toggle",
            help="Also remove a paired IPMI/Redfish BMC node when deleting its target host or blade.",
        ),
    )

    @field_validator("draft_id")
    @classmethod
    def _check_draft_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")

    @field_validator("node_id")
    @classmethod
    def _check_node_id(cls, value: str) -> str:
        return validate_slug(value, "node_id")


class UpsertEdgeInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(max_length=63, json_schema_extra=ui(bind="draft"))
    edge: TopologyEdge

    @field_validator("draft_id")
    @classmethod
    def _check_draft_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")


class DeleteEdgeInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(max_length=63, json_schema_extra=ui(bind="draft"))
    edge_id: str = Field(max_length=63)

    @field_validator("draft_id")
    @classmethod
    def _check_draft_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")

    @field_validator("edge_id")
    @classmethod
    def _check_edge_id(cls, value: str) -> str:
        return validate_slug(value, "edge_id")


class TopologyService(Service[TopologyConfig, TopologyState]):
    id = "topology"
    title = "Topology"
    description = "Committed desired-state graph, staged drafts, and validated node/edge edits."
    Config = TopologyConfig
    State = TopologyState
    events = (TopologyChanged,)

    def __init__(self, runtime: Runtime) -> None:
        super().__init__(runtime)
        self._committed: TopologyGraph = default_topology()
        self._drafts: dict[str, Draft] = {}
        self._listeners: list[TopologyListener] = []

    def listen(self, callback: TopologyListener) -> None:
        self._listeners.append(callback)

    @property
    def committed(self) -> TopologyGraph:
        return self._committed

    def drafts_map(self) -> dict[str, Draft]:
        return dict(self._drafts)

    def get_draft(self, draft_id: str) -> Draft:
        draft = self._drafts.get(draft_id)
        if draft is None:
            raise ActionError(f"unknown draft {scrub_identifier(draft_id)}", status=404)
        return draft

    def _publish(self) -> None:
        self.set_state(
            TopologyState(
                committed=self._committed,
                drafts=sorted(self._drafts.values(), key=lambda item: item.created_at, reverse=True),
            )
        )
        for callback in self._listeners:
            callback(self._committed)

    def apply_snapshot(self, next_committed: TopologyGraph, next_drafts: dict[str, Draft]) -> TopologyGraph:
        """Update in-memory committed topology and drafts from one consistent SQLite WAL snapshot."""
        # Guard against background watcher snapshots rolling back a strictly monotonic local commit.
        effective_committed = self._committed if next_committed.revision < self._committed.revision else next_committed
        changed = effective_committed != self._committed or next_drafts != self._drafts
        self._committed = effective_committed
        self._drafts = next_drafts
        if changed:
            self._publish()
        return self._committed

    @staticmethod
    def _validate_stored_graph(raw: JsonValue) -> TopologyGraph:
        if isinstance(raw, dict):
            sv = raw.get("schema_version", 1)
            if isinstance(sv, bool) or sv != 1:
                raise RuntimeError(f"unsupported topology schema_version {sv!r}; supported version is 1")
        try:
            return TopologyGraph.model_validate(raw)
        except ValidationError as error:
            raise RuntimeError(f"stored topology failed validation: {format_validation_error(error)}") from error

    @staticmethod
    def _validate_stored_draft(raw: JsonValue) -> Draft:
        if isinstance(raw, dict):
            graph_dict = raw.get("graph")
            if isinstance(graph_dict, dict):
                sv = graph_dict.get("schema_version", 1)
                if isinstance(sv, bool) or sv != 1:
                    raise RuntimeError(f"unsupported draft topology schema_version {sv!r}; supported version is 1")
        try:
            return Draft.model_validate(raw)
        except ValidationError as error:
            raise RuntimeError(f"stored draft failed validation: {format_validation_error(error)}") from error

    async def reload_from_db(self) -> TopologyGraph:
        """Reload committed topology and drafts from SQLite at one consistent WAL snapshot."""
        stored, raw_drafts, _profiles, _mixins, _ver = await self.runtime.db.read_planning_snapshot()
        next_committed = self._validate_stored_graph(stored) if stored is not None else self._committed
        next_drafts = {key: self._validate_stored_draft(value) for key, value in raw_drafts.items()}
        return self.apply_snapshot(next_committed, next_drafts)

    @override
    async def start(self) -> None:
        stored = await self.runtime.db.kv_get("topology", "committed")
        if stored is not None:
            self._committed = self._validate_stored_graph(stored)
        elif self.config.auto_seed_default_network:
            seed = default_topology()
            inserted = await self.runtime.db.kv_insert_only("topology", "committed", seed.model_dump(mode="json"))
            if inserted:
                self._committed = seed
            else:
                raced = await self.runtime.db.kv_get("topology", "committed")
                self._committed = self._validate_stored_graph(raced) if raced is not None else seed
        else:
            self._committed = TopologyGraph()

        raw_drafts = await self.runtime.db.kv_all("drafts")
        self._drafts = {key: self._validate_stored_draft(value) for key, value in raw_drafts.items()}
        self._publish()

    async def save_draft(self, draft: Draft, *, update_only: bool = False, create_only: bool = False) -> Draft:
        if create_only:
            inserted = await self.runtime.db.kv_insert_only("drafts", draft.draft_id, draft.model_dump(mode="json"))
            if not inserted:
                await self.reload_from_db()
                raise ActionError(f"draft {draft.draft_id!r} already exists", status=409)
        elif update_only:
            existed = await self.runtime.db.update_draft_if_exists(draft.draft_id, draft.model_dump(mode="json"))
            if not existed:
                await self.reload_from_db()
                raise ActionError(f"draft {draft.draft_id!r} was committed or deleted concurrently", status=409)
        else:
            await self.runtime.db.kv_put("drafts", draft.draft_id, draft.model_dump(mode="json"))
        self._drafts[draft.draft_id] = draft
        self._publish()
        return draft

    async def _mutate_draft(
        self,
        draft_id: str,
        mutator: Callable[[Draft], TopologyGraph],
    ) -> Draft:
        """Atomically read-validate-write a draft inside SQLite BEGIN IMMEDIATE to eliminate lost updates."""
        now = time.time()

        def _apply(raw_draft: JsonValue) -> JsonValue:
            draft = Draft.model_validate(raw_draft)
            updated_graph = mutator(draft)
            updated_draft = draft.model_copy(
                update={"graph": updated_graph, "topology_hash": canonical_topology_hash(updated_graph)}
            )
            return updated_draft.model_dump(mode="json")

        try:
            updated_raw = await self.runtime.db.mutate_draft_atomic(draft_id, _apply, now=now)
        except TopologyConflictError as error:
            await self.reload_from_db()
            status = 404 if draft_id not in self._drafts else 409
            raise ActionError(str(error), status=status) from error
        updated_draft = Draft.model_validate(updated_raw)
        await self.reload_from_db()
        return self._drafts.get(draft_id, updated_draft)

    async def commit_draft(
        self,
        draft_id: str,
        *,
        expected_revision: int | None = None,
        expected_graph: TopologyGraph | None = None,
        expected_topology_hash: str | None = None,
        expected_profile_version: int | None = None,
        approval_token_hash: str | None = None,
        approval_plan_id: str | None = None,
        forbid_actor_norm: str | None = None,
        on_committed: TopologyListener | None = None,
    ) -> TopologyGraph:
        """Commit the draft, optionally marking the durable commit before notifying listeners."""
        await self.reload_from_db()
        draft = self.get_draft(draft_id)
        target_rev = expected_revision if expected_revision is not None else draft.base_revision
        if draft.base_revision != self._committed.revision or target_rev != self._committed.revision:
            raise ActionError(
                f"draft {scrub_identifier(draft_id)} targets revision {draft.base_revision}, "
                f"but committed revision is {self._committed.revision}",
                status=409,
            )
        graph_to_commit = expected_graph if expected_graph is not None else draft.graph
        next_graph = graph_to_commit.model_copy(update={"revision": target_rev + 1})
        try:
            await self.runtime.db.commit_topology_atomic(
                expected_revision=target_rev,
                next_graph_json=next_graph.model_dump_json(),
                draft_id=draft_id,
                expected_draft_hash=expected_topology_hash,
                expected_profile_version=expected_profile_version,
                approval_token_hash=approval_token_hash,
                approval_plan_id=approval_plan_id,
                approval_topology_hash=expected_topology_hash,
                forbid_actor_norm=forbid_actor_norm,
                now=time.time(),
            )
        except TopologyConflictError as error:
            await self.reload_from_db()
            raise ActionError(str(error), status=409) from error
        except ApprovalConsumedError as error:
            raise ActionError(str(error), status=403) from error
        self._committed = next_graph
        self._drafts.pop(draft_id, None)
        if on_committed is not None:
            on_committed(next_graph)
        self.publish(TopologyChanged(revision=next_graph.revision, draft_id=draft_id))
        self._publish()
        return next_graph

    async def commit_direct(
        self,
        *,
        expected_revision: int,
        expected_profile_version: int | None = None,
        next_graph: TopologyGraph,
        label: str,
    ) -> TopologyGraph:
        """Atomically commit a preflight-verified direct topology update without creating a temporary draft row."""
        committed_graph = next_graph.model_copy(update={"revision": expected_revision + 1})
        try:
            await self.runtime.db.commit_topology_atomic(
                expected_revision=expected_revision,
                expected_profile_version=expected_profile_version,
                next_graph_json=committed_graph.model_dump_json(),
                draft_id=None,
                now=time.time(),
            )
        except TopologyConflictError as error:
            await self.reload_from_db()
            raise ActionError(str(error), status=409) from error
        self._committed = committed_graph
        self.publish(TopologyChanged(revision=committed_graph.revision, draft_id=label))
        self._publish()
        return committed_graph

    @action(title="Create draft", min_tier="plan_only")
    async def create_draft(self, request: CreateDraftInput) -> Draft:
        """Create a staged draft cloned from the current committed topology."""
        await self.reload_from_db()
        try:
            draft_id = validate_slug(request.draft_id, "draft_id")
        except ValueError as error:
            raise ActionError(str(error), status=422) from error
        if draft_id in self._drafts:
            raise ActionError(f"draft {draft_id!r} already exists", status=409)
        ctx = current_invocation()
        effective_source: Literal["ui", "cli", "mcp", "inventory_import"] = request.source
        if ctx is not None:
            if ctx.channel == "mcp":
                effective_source = "mcp"
            elif ctx.channel == "cli":
                effective_source = "cli"
            elif ctx.channel == "api":
                effective_source = "ui"
        try:
            draft = Draft(
                draft_id=draft_id,
                title=request.title,
                base_revision=self._committed.revision,
                source=effective_source,
                created_at=time.time(),
                graph=self._committed.model_copy(deep=True),
            )
        except ValidationError as error:
            raise ActionError(f"invalid draft: {format_validation_error(error)}", status=422) from error
        return await self.save_draft(draft, create_only=True)

    @action(title="Upsert node in draft", min_tier="plan_only")
    async def upsert_node(self, request: UpsertNodeInput) -> Draft:
        """Add or update one typed node in a staged draft."""

        def _mutate(draft: Draft) -> TopologyGraph:
            replaced = False
            nodes: list[FleetNode] = []
            for node in draft.graph.nodes:
                if node.id == request.node.id:
                    nodes.append(request.node)
                    replaced = True
                else:
                    nodes.append(node)
            if not replaced:
                nodes.append(request.node)
            try:
                return TopologyGraph(
                    schema_version=draft.graph.schema_version,
                    revision=draft.graph.revision,
                    racks=draft.graph.racks,
                    nodes=nodes,
                    edges=draft.graph.edges,
                )
            except ValidationError as error:
                raise ActionError(
                    f"invalid topology after node upsert: {format_validation_error(error)}",
                    status=422,
                ) from error

        return await self._mutate_draft(request.draft_id, _mutate)

    @action(title="Delete node from draft", min_tier="plan_only")
    async def delete_node(self, request: DeleteNodeInput) -> Draft:
        """Remove a node (and optionally its paired BMC) plus incident edges from a staged draft."""

        def _mutate(draft: Draft) -> TopologyGraph:
            target_node = draft.graph.node_map().get(request.node_id)
            if target_node is None:
                raise ActionError(f"node {request.node_id!r} not in draft {request.draft_id!r}", status=404)
            remove_ids: set[str] = {request.node_id}
            if request.cascade_paired_bmc:
                for candidate in draft.graph.nodes:
                    if (
                        isinstance(candidate.config, IpmiBmcConfig)
                        and candidate.config.target_node_id == request.node_id
                    ):
                        remove_ids.add(candidate.id)
            nodes: list[FleetNode] = []
            for node in draft.graph.nodes:
                if node.id in remove_ids:
                    continue
                if (
                    isinstance(target_node.config, IpmiBmcConfig)
                    and isinstance(node.config, TrueNasBladeConfig)
                    and node.config.bmc_node_id == request.node_id
                ):
                    nodes.append(
                        node.model_copy(update={"config": node.config.model_copy(update={"bmc_node_id": None})})
                    )
                else:
                    nodes.append(node)
            edges = [
                edge
                for edge in draft.graph.edges
                if edge.source_node not in remove_ids and edge.target_node not in remove_ids
            ]
            try:
                return TopologyGraph(
                    schema_version=draft.graph.schema_version,
                    revision=draft.graph.revision,
                    racks=draft.graph.racks,
                    nodes=nodes,
                    edges=edges,
                )
            except ValidationError as error:
                raise ActionError(
                    f"cannot delete node {request.node_id!r}: {format_validation_error(error)}", status=422
                ) from error

        return await self._mutate_draft(request.draft_id, _mutate)

    @action(title="Upsert edge in draft", min_tier="plan_only")
    async def upsert_edge(self, request: UpsertEdgeInput) -> Draft:
        """Add or update one typed edge in a staged draft."""

        def _mutate(draft: Draft) -> TopologyGraph:
            replaced = False
            edges: list[TopologyEdge] = []
            for edge in draft.graph.edges:
                if edge.id == request.edge.id:
                    edges.append(request.edge)
                    replaced = True
                else:
                    edges.append(edge)
            if not replaced:
                edges.append(request.edge)
            try:
                return TopologyGraph(
                    schema_version=draft.graph.schema_version,
                    revision=draft.graph.revision,
                    racks=draft.graph.racks,
                    nodes=draft.graph.nodes,
                    edges=edges,
                )
            except ValidationError as error:
                raise ActionError(
                    f"invalid topology after edge upsert: {format_validation_error(error)}", status=422
                ) from error

        return await self._mutate_draft(request.draft_id, _mutate)

    @action(title="Delete edge from draft", min_tier="plan_only")
    async def delete_edge(self, request: DeleteEdgeInput) -> Draft:
        """Remove an edge from a staged draft."""

        def _mutate(draft: Draft) -> TopologyGraph:
            edges = [edge for edge in draft.graph.edges if edge.id != request.edge_id]
            if len(edges) == len(draft.graph.edges):
                raise ActionError(f"edge {request.edge_id!r} not in draft {request.draft_id!r}", status=404)
            try:
                return TopologyGraph(
                    schema_version=draft.graph.schema_version,
                    revision=draft.graph.revision,
                    racks=draft.graph.racks,
                    nodes=draft.graph.nodes,
                    edges=edges,
                )
            except ValidationError as error:
                raise ActionError(
                    f"cannot delete edge {request.edge_id!r}: {format_validation_error(error)}", status=422
                ) from error

        return await self._mutate_draft(request.draft_id, _mutate)

    @action(title="Delete draft", min_tier="plan_only")
    async def delete_draft(self, request: DraftRef) -> TopologyState:
        """Discard a staged draft without affecting committed state."""
        await self.reload_from_db()
        if request.draft_id not in self._drafts:
            raise ActionError(f"unknown draft {scrub_identifier(request.draft_id)}", status=404)
        self._drafts.pop(request.draft_id)
        await self.runtime.db.kv_delete("drafts", request.draft_id)
        self._publish()
        return self.state

    @action(title="Stage seed corrections draft", min_tier="plan_only")
    async def stage_seed_corrections(self, request: StageSeedCorrectionsInput) -> Draft:
        """Diff legacy seed defaults against committed state and stage a non-destructive review draft."""
        await self.reload_from_db()
        draft_id = request.draft_id
        if draft_id in self._drafts:
            raise ActionError(f"draft {draft_id!r} already exists", status=409)
        next_graph, changes = build_seed_corrections_graph(self._committed)
        if not changes:
            raise ActionError("committed topology already matches current seed defaults", status=409)
        ctx = current_invocation()
        source: Literal["ui", "cli", "mcp", "inventory_import"] = (
            "mcp"
            if ctx is not None and ctx.channel == "mcp"
            else "cli"
            if ctx is not None and ctx.channel == "cli"
            else "ui"
        )
        draft = Draft(
            draft_id=draft_id,
            title=f"Apply {len(changes)} seed correction(s)",
            base_revision=self._committed.revision,
            source=source,
            created_at=time.time(),
            graph=next_graph,
        )
        return await self.save_draft(draft, create_only=True)

    @action(
        title="Reset to default topology",
        danger=True,
        confirm=True,
        min_tier="full_operator",
        interactive_only=True,
    )
    async def reset_seed(self, _request: NoInput) -> TopologyGraph:
        """Replace committed topology with the default seed network at the next monotonic revision."""
        next_revision = await self.runtime.db.reset_topology_atomic(
            build_graph_json=lambda rev: default_topology().model_copy(update={"revision": rev}).model_dump_json(),
            now=time.time(),
        )
        self._committed = default_topology().model_copy(update={"revision": next_revision})
        self._drafts.clear()
        self.publish(TopologyChanged(revision=next_revision, draft_id="reset-seed"))
        self._publish()
        return self._committed
