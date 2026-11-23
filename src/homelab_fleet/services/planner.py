"""PlannerService: `fleet plan` simulator, human approval tokens, and safe draft apply."""

from __future__ import annotations

import hashlib
import secrets
import time
from typing import TYPE_CHECKING, ClassVar, override

from pydantic import BaseModel, ConfigDict, Field

from homelab_fleet.core.events import Event, Severity
from homelab_fleet.core.service import ActionError, Service, action
from homelab_fleet.domain.planner import ExecutionPlan, build_plan
from homelab_fleet.domain.ui import ui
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

    draft_id: str = Field(json_schema_extra=ui(bind="draft"))


class MintApprovalInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(json_schema_extra=ui(bind="draft"))
    issued_by: str = Field(default="operator", min_length=1)


class ApprovalReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approval_token: str
    plan_id: str
    topology_hash: str
    expires_at: float


class ApplyPlanInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(json_schema_extra=ui(bind="draft"))
    approval_token: str | None = Field(
        default=None,
        json_schema_extra=ui(
            widget="secret",
            help="Required for high or control_plane_critical plans.",
        ),
    )


class ApplyResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plan_id: str
    new_revision: int
    executed_steps: int
    highest_risk: str


class PlannerService(Service[PlannerConfig, PlannerState]):
    id = "planner"
    title = "Plan & Apply"
    description = "Preflight simulator, cut-vertex reachability checks, topological DAG, and gated apply."
    Config = PlannerConfig
    State = PlannerState
    events = (PlanApplied,)

    def __init__(self, runtime: Runtime, topology: TopologyService) -> None:
        super().__init__(runtime)
        self._topology = topology
        self._applied_count = 0

    @override
    async def start(self) -> None:
        self.set_state(PlannerState(last_plan=None, applied_count=self._applied_count))

    @action(title="Run preflight plan", query=True, min_tier="read_only")
    async def simulate(self, request: SimulateInput) -> ExecutionPlan:
        """Simulate `fleet plan` against a staged draft without mutating live infrastructure."""
        draft = self._topology.get_draft(request.draft_id)
        plan = build_plan(self._topology.committed, draft)
        self.set_state(PlannerState(last_plan=plan, applied_count=self._applied_count))
        return plan

    @action(title="Approve critical plan", confirm=True, min_tier="full_operator")
    async def mint_approval(self, request: MintApprovalInput) -> ApprovalReceipt:
        """Mint a single-use human approval token bound to the draft's exact plan_id and topology_hash."""
        draft = self._topology.get_draft(request.draft_id)
        plan = build_plan(self._topology.committed, draft)
        if plan.blocked:
            raise ActionError("cannot approve a blocked plan with preflight errors", status=409)
        now = time.time()
        raw_token = f"apr_{secrets.token_urlsafe(24)}"
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expires_at = now + self.config.approval_ttl_s
        await self.runtime.db.execute(
            "INSERT INTO approval_tokens (token_hash, plan_id, topology_hash, issued_by, created_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (token_hash, plan.plan_id, plan.topology_hash, request.issued_by, now, expires_at),
        )
        return ApprovalReceipt(
            approval_token=raw_token,
            plan_id=plan.plan_id,
            topology_hash=plan.topology_hash,
            expires_at=expires_at,
        )

    async def _consume_approval(self, raw_token: str, plan: ExecutionPlan) -> None:
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        row = await self.runtime.db.fetch_one(
            "SELECT plan_id, topology_hash, expires_at, consumed_at FROM approval_tokens WHERE token_hash = ?",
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
        await self.runtime.db.execute(
            "UPDATE approval_tokens SET consumed_at = ? WHERE token_hash = ?",
            (time.time(), token_hash),
        )

    @action(title="Apply staged draft", confirm=True, min_tier="apply_safe")
    async def apply(self, request: ApplyPlanInput) -> ApplyResult:
        """Validate preflight invariants, verify risk/approval gates, and commit the staged draft."""
        draft = self._topology.get_draft(request.draft_id)
        plan = build_plan(self._topology.committed, draft)
        if plan.blocked:
            errors = [diag.code for diag in plan.diagnostics if diag.severity == "error"]
            raise ActionError(f"plan is blocked by preflight error(s): {', '.join(errors)}", status=409)
        if plan.highest_risk in {"high", "control_plane_critical"}:
            if not request.approval_token:
                raise ActionError(
                    f"plan {plan.plan_id!r} has risk {plan.highest_risk!r} and requires a human approval token",
                    status=403,
                )
            await self._consume_approval(request.approval_token, plan)
        committed = await self._topology.commit_draft(draft.draft_id)
        steps = len(plan.all_steps())
        self._applied_count += 1
        self.set_state(PlannerState(last_plan=plan, applied_count=self._applied_count))
        self.publish(PlanApplied(plan_id=plan.plan_id, revision=committed.revision, steps=steps))
        return ApplyResult(
            plan_id=plan.plan_id,
            new_revision=committed.revision,
            executed_steps=steps,
            highest_risk=plan.highest_risk,
        )
