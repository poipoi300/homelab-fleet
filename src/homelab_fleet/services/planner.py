"""PlannerService: `fleet plan` simulator, human approval tokens, and safe draft apply."""

from __future__ import annotations

import asyncio
import hashlib
import secrets
import time
from typing import TYPE_CHECKING, ClassVar, override

from pydantic import BaseModel, ConfigDict, Field

from homelab_fleet.core.events import Event, Severity
from homelab_fleet.core.runtime import current_invocation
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
    issued_by: str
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
    execution_mode: str = "desired_state_commit_only"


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
        self._apply_lock = asyncio.Lock()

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

    @action(title="Approve critical plan", confirm=True, min_tier="full_operator", interactive_only=True)
    async def mint_approval(self, request: MintApprovalInput) -> ApprovalReceipt:
        """Mint a single-use human approval token bound to the draft's exact plan_id and topology_hash."""
        ctx = current_invocation()
        if ctx is not None and ctx.channel == "mcp":
            raise ActionError(
                "human approval tokens must be minted interactively from UI or CLI, never MCP", status=403
            )
        draft = self._topology.get_draft(request.draft_id)
        plan = build_plan(self._topology.committed, draft)
        if plan.blocked:
            raise ActionError("cannot approve a blocked plan with preflight errors", status=409)
        issued_by = ctx.actor if ctx is not None and ctx.actor not in {"", "local"} else request.issued_by.strip()
        if not issued_by:
            raise ActionError("issued_by must not be blank", status=422)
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
        if ctx is not None and ctx.channel == "mcp" and str(row["issued_by"]) == ctx.actor:
            raise ActionError("MCP caller cannot approve its own plan", status=403)
        return token_hash

    async def _consume_approval_atomic(self, token_hash: str) -> None:
        updated = await self.runtime.db.execute_rowcount(
            "UPDATE approval_tokens SET consumed_at = ? WHERE token_hash = ? AND consumed_at IS NULL",
            (time.time(), token_hash),
        )
        if updated != 1:
            raise ActionError("approval token has already been consumed", status=403)

    @action(title="Apply staged draft", confirm=True, min_tier="apply_safe")
    async def apply(self, request: ApplyPlanInput) -> ApplyResult:
        """Validate preflight invariants, verify risk/approval gates, and commit the staged draft."""
        async with self._apply_lock:
            draft = self._topology.get_draft(request.draft_id)
            plan = build_plan(self._topology.committed, draft)
            if plan.blocked:
                errors = [diag.code for diag in plan.diagnostics if diag.severity == "error"]
                raise ActionError(f"plan is blocked by preflight error(s): {', '.join(errors)}", status=409)
            if any(step.requires_break_glass for step in plan.all_steps()):
                raise ActionError(
                    "plan requires break-glass override because a critical step lacks rollback", status=403
                )

            token_hash: str | None = None
            if plan.highest_risk in {"high", "control_plane_critical"}:
                if not request.approval_token:
                    raise ActionError(
                        f"plan {plan.plan_id!r} has risk {plan.highest_risk!r} and requires a human approval token",
                        status=403,
                    )
                token_hash = await self._verify_approval(request.approval_token, plan)

            committed = await self._topology.commit_draft(draft.draft_id)
            if token_hash is not None:
                await self._consume_approval_atomic(token_hash)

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
