"""PlannerService: `fleet plan` simulator, human approval tokens, and safe draft apply."""

from __future__ import annotations

import asyncio
import hashlib
import secrets
import time
from typing import TYPE_CHECKING, ClassVar, override

from pydantic import BaseModel, ConfigDict, Field, field_validator

from homelab_fleet.core.events import Event, Severity
from homelab_fleet.core.runtime import current_invocation
from homelab_fleet.core.service import ActionError, Service, action
from homelab_fleet.domain.planner import ExecutionPlan, build_plan
from homelab_fleet.domain.secrets import redact_sensitive, scrub_identifier
from homelab_fleet.domain.topology import Draft, TopologyGraph, validate_slug
from homelab_fleet.domain.ui import ui
from homelab_fleet.services.profiles import ProfilesService
from homelab_fleet.services.topology import TopologyService

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime


class PlannerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approval_ttl_s: int = Field(
        default=900,
        ge=60,
        le=3600,
        json_schema_extra=ui(widget="duration", help="Lifetime of human approval tokens for critical plans."),
    )


class PlannerState(BaseModel):
    last_plan: ExecutionPlan | None = None
    applied_count: int = 0


class PlanApplied(Event):
    type: ClassVar[str] = "planner.applied"
    plan_id: str
    revision: int
    steps: int

    def title(self) -> str:
        return f"Applied {self.plan_id} ({self.steps} steps -> rev {self.revision})"

    def severity(self) -> Severity:
        return "success"


class SimulateInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(max_length=63, json_schema_extra=ui(bind="draft"))

    @field_validator("draft_id")
    @classmethod
    def _check_draft_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")


class MintApprovalInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(max_length=63, json_schema_extra=ui(bind="draft"))
    expected_topology_hash: str = Field(
        pattern=r"^[0-9a-f]{64}$",
        json_schema_extra=ui(format="code", help="Reviewed topology_hash from `planner.simulate`."),
    )
    expected_plan_id: str | None = Field(
        default=None,
        max_length=128,
        json_schema_extra=ui(format="code", help="Optional reviewed plan_id from `planner.simulate`."),
    )

    @field_validator("draft_id")
    @classmethod
    def _check_draft_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")


class ApprovalReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approval_token: str
    plan_id: str
    topology_hash: str
    issued_by: str
    expires_at: float


class ApplyPlanInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(max_length=63, json_schema_extra=ui(bind="draft"))
    expected_topology_hash: str = Field(
        pattern=r"^[0-9a-f]{64}$",
        json_schema_extra=ui(format="code", help="Reviewed topology_hash from `planner.simulate`."),
    )
    expected_plan_id: str | None = Field(
        default=None,
        max_length=128,
        json_schema_extra=ui(format="code", help="Optional reviewed plan_id from `planner.simulate`."),
    )
    approval_token: str | None = Field(
        default=None,
        max_length=256,
        json_schema_extra=ui(
            widget="secret",
            help="Required for high or control_plane_critical plans.",
        ),
    )

    @field_validator("draft_id")
    @classmethod
    def _check_draft_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")


class ApplyResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plan_id: str
    new_revision: int
    executed_steps: int
    highest_risk: str
    execution_mode: str = "desired_state_commit_only"


class PlannerService(Service[PlannerConfig, PlannerState]):
    id = "planner"
    title = "Plan & Apply"
    description = "Preflight simulator, cut-vertex reachability checks, topological DAG, and gated apply."
    Config = PlannerConfig
    State = PlannerState
    events = (PlanApplied,)

    def __init__(
        self,
        runtime: Runtime,
        topology: TopologyService,
        profiles: ProfilesService | None = None,
    ) -> None:
        super().__init__(runtime)
        self._topology = topology
        self._profiles = profiles
        self._applied_count = 0
        self._apply_lock = asyncio.Lock()

    def _on_topology_changed(self, committed: object) -> None:
        del committed
        last = self.state.last_plan
        if last is None:
            return
        current_draft = self._topology.drafts_map().get(last.draft_id)
        if (
            current_draft is None
            or current_draft.topology_hash != last.topology_hash
            or current_draft.base_revision != last.base_revision
            or self._topology.committed.revision != last.committed_revision
        ):
            self.set_state(PlannerState(last_plan=None, applied_count=self._applied_count))

    def _on_profiles_changed(self) -> None:
        if self.state.last_plan is not None:
            self.set_state(PlannerState(last_plan=None, applied_count=self._applied_count))

    @override
    async def start(self) -> None:
        self._topology.listen(self._on_topology_changed)
        if self._profiles is not None:
            self._profiles.listen(self._on_profiles_changed)
        self.set_state(PlannerState(last_plan=None, applied_count=self._applied_count))

    async def _build_plan_fresh(self, draft_id: str) -> tuple[Draft, ExecutionPlan, int | None]:
        committed_raw, drafts_raw, profiles_raw, mixins_raw, snap_ver = await self.runtime.db.read_planning_snapshot()
        committed = (
            TopologyGraph.model_validate(committed_raw) if committed_raw is not None else self._topology.committed
        )
        drafts = {key: Draft.model_validate(value) for key, value in drafts_raw.items()}
        self._topology.apply_snapshot(committed, drafts)
        profile_version: int | None = None
        profiles_map = None
        mixins_map = None
        if self._profiles is not None:
            profiles_map, mixins_map = self._profiles.apply_snapshot(profiles_raw, mixins_raw)
            profile_version = snap_ver
        draft = drafts.get(draft_id)
        if draft is None:
            raise ActionError(f"unknown draft {scrub_identifier(draft_id)}", status=404)
        plan = build_plan(
            committed,
            draft,
            profiles=profiles_map,
            mixins=mixins_map,
        )
        return draft, plan, profile_version

    @action(title="Run preflight plan", query=True, min_tier="read_only")
    async def simulate(self, request: SimulateInput) -> ExecutionPlan:
        """Simulate `fleet plan` against a staged draft without mutating live infrastructure."""
        _draft, plan, _profile_version = await self._build_plan_fresh(request.draft_id)
        self.set_state(PlannerState(last_plan=plan, applied_count=self._applied_count))
        return plan

    @staticmethod
    def _assert_reviewed_plan(
        plan: ExecutionPlan,
        *,
        expected_topology_hash: str,
        expected_plan_id: str | None,
    ) -> None:
        if plan.topology_hash != expected_topology_hash:
            raise ActionError(
                f"draft {plan.draft_id!r} changed after review "
                f"(expected topology_hash {expected_topology_hash[:12]}..., current {plan.topology_hash[:12]}...); "
                "re-run fleet plan before approving or applying",
                status=409,
            )
        if expected_plan_id is not None and plan.plan_id != expected_plan_id:
            raise ActionError(
                f"plan_id mismatch for draft {plan.draft_id!r} "
                f"(expected {expected_plan_id!r}, current {plan.plan_id!r}); re-run fleet plan",
                status=409,
            )

    @action(title="Approve critical plan", confirm=True, min_tier="full_operator", interactive_only=True)
    async def mint_approval(self, request: MintApprovalInput) -> ApprovalReceipt:
        """Mint a single-use human approval token bound to the draft's exact reviewed plan_id and topology_hash."""
        ctx = current_invocation()
        if ctx is not None and ctx.channel == "mcp":
            raise ActionError(
                "human approval tokens must be minted interactively from UI or CLI, never MCP", status=403
            )
        _draft, plan, _profile_version = await self._build_plan_fresh(request.draft_id)
        self._assert_reviewed_plan(
            plan,
            expected_topology_hash=request.expected_topology_hash,
            expected_plan_id=request.expected_plan_id,
        )
        if plan.blocked:
            raise ActionError("cannot approve a blocked plan with preflight errors", status=409)
        raw_actor = ctx.actor.strip() if ctx is not None and ctx.actor.strip() else "operator"
        safe_actor = redact_sensitive(raw_actor)
        issued_by = safe_actor if isinstance(safe_actor, str) and safe_actor else "operator"
        now = time.time()
        raw_token = f"apr_{secrets.token_urlsafe(24)}"
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expires_at = now + self.config.approval_ttl_s
        await self.runtime.db.execute(
            "INSERT INTO approval_tokens (token_hash, plan_id, topology_hash, issued_by, created_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (token_hash, plan.plan_id, plan.topology_hash, issued_by, now, expires_at),
        )
        return ApprovalReceipt(
            approval_token=raw_token,
            plan_id=plan.plan_id,
            topology_hash=plan.topology_hash,
            issued_by=issued_by,
            expires_at=expires_at,
        )

    async def _verify_approval(self, raw_token: str, plan: ExecutionPlan) -> str:
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        row = await self.runtime.db.fetch_one(
            "SELECT plan_id, topology_hash, issued_by, expires_at, consumed_at "
            "FROM approval_tokens WHERE token_hash = ?",
            (token_hash,),
        )
        if row is None:
            raise ActionError("invalid approval token", status=403)
        if row["consumed_at"] is not None:
            raise ActionError("approval token has already been used", status=403)
        if float(row["expires_at"]) < time.time():
            raise ActionError("approval token has expired", status=403)
        if str(row["plan_id"]) != plan.plan_id or str(row["topology_hash"]) != plan.topology_hash:
            raise ActionError("approval token does not match this plan revision or topology hash", status=409)
        ctx = current_invocation()
        if (
            ctx is not None
            and ctx.channel == "mcp"
            and str(row["issued_by"]).strip().lower() == ctx.actor.strip().lower()
        ):
            raise ActionError("MCP caller cannot approve its own plan", status=403)
        return token_hash

    @action(title="Apply staged draft", confirm=True, min_tier="apply_safe")
    async def apply(self, request: ApplyPlanInput) -> ApplyResult:
        """Validate preflight invariants, verify reviewed hash and approval gates, and atomically commit."""
        async with self._apply_lock:
            draft, plan, profile_version = await self._build_plan_fresh(request.draft_id)
            self._assert_reviewed_plan(
                plan,
                expected_topology_hash=request.expected_topology_hash,
                expected_plan_id=request.expected_plan_id,
            )
            all_steps = plan.all_steps()
            ctx = current_invocation()
            if ctx is not None and ctx.tier == "apply_safe":
                is_safe_toggle = (
                    len(all_steps) == 1
                    and all_steps[0].risk == "low"
                    and all_steps[0].operation in {"start", "stop"}
                    and all_steps[0].node_kind == "app_service"
                )
                if not is_safe_toggle:
                    raise ActionError(
                        "apply_safe tier permits only single-step low-risk app_service start/stop plans",
                        status=403,
                    )
            if plan.blocked:
                errors = [diag.code for diag in plan.diagnostics if diag.severity == "error"]
                raise ActionError(f"plan is blocked by preflight error(s): {', '.join(errors)}", status=409)
            if any(step.requires_break_glass for step in all_steps):
                raise ActionError(
                    "plan requires break-glass override because a critical step lacks rollback", status=403
                )

            token_hash: str | None = None
            forbid_actor_norm: str | None = None
            if plan.highest_risk in {"high", "control_plane_critical"}:
                if not request.approval_token:
                    raise ActionError(
                        f"plan {plan.plan_id!r} has risk {plan.highest_risk!r} and requires a human approval token",
                        status=403,
                    )
                token_hash = await self._verify_approval(request.approval_token, plan)
                if ctx is not None and ctx.channel == "mcp":
                    forbid_actor_norm = ctx.actor.strip().lower()

            committed = await self._topology.commit_draft(
                draft.draft_id,
                expected_revision=plan.committed_revision,
                expected_graph=draft.graph,
                expected_topology_hash=plan.topology_hash,
                expected_profile_version=profile_version,
                approval_token_hash=token_hash,
                approval_plan_id=plan.plan_id,
                forbid_actor_norm=forbid_actor_norm,
            )

            steps = len(all_steps)
            self._applied_count += 1
            # Clear last_plan after apply so reusing the same draft_id never resurrects an applied plan.
            self.set_state(PlannerState(last_plan=None, applied_count=self._applied_count))
            self.publish(PlanApplied(plan_id=plan.plan_id, revision=committed.revision, steps=steps))
            return ApplyResult(
                plan_id=plan.plan_id,
                new_revision=committed.revision,
                executed_steps=steps,
                highest_risk=plan.highest_risk,
            )
