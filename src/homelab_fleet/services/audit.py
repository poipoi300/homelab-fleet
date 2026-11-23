"""AuditService: surfaces the append-only audit log of UI, API, CLI, and MCP operations."""

from __future__ import annotations

from typing import TYPE_CHECKING, override

from pydantic import BaseModel, ConfigDict, Field

from homelab_fleet.core.db import AuditEntry
from homelab_fleet.core.service import Service, action
from homelab_fleet.domain.ui import ui

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime


class AuditConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    default_limit: int = Field(default=100, ge=10, le=1000, json_schema_extra=ui(help="Rows returned by default."))


class AuditState(BaseModel):
    recent: list[AuditEntry] = Field(
        default_factory=list,
        json_schema_extra=ui(columns=["ts", "actor", "channel", "tier", "action", "outcome"]),
    )


class ListAuditInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    limit: int = Field(default=100, ge=1, le=500)


class AuditService(Service[AuditConfig, AuditState]):
    id = "audit"
    title = "Audit Log"
    description = "Append-only ledger of mutations and MCP operations invoked via WebUI, API, CLI, and MCP."
    Config = AuditConfig
    State = AuditState

    def __init__(self, runtime: Runtime) -> None:
        super().__init__(runtime)
        self._recent: list[AuditEntry] = []

    def _on_entry(self, entry: AuditEntry) -> None:
        self._recent = [entry, *self._recent][: self.config.default_limit]
        self.set_state(AuditState(recent=list(self._recent)))

    async def reload_from_db(self) -> None:
        """Reload recent audit entries from SQLite so cross-process CLI/MCP rows stream live."""
        entries = await self.runtime.db.list_audit(self.config.default_limit)
        if entries != self._recent:
            self._recent = entries
            self.set_state(AuditState(recent=list(self._recent)))

    @override
    async def on_config_changed(self, previous: AuditConfig) -> None:
        del previous
        await self.reload_from_db()

    @override
    async def start(self) -> None:
        self._recent = await self.runtime.db.list_audit(self.config.default_limit)
        self.runtime.db.on_audit(self._on_entry)
        self.set_state(AuditState(recent=list(self._recent)))

    @action(title="List recent audit entries", query=True, min_tier="read_only")
    async def list_recent(self, request: ListAuditInput) -> AuditState:
        """Read the latest recorded audit log entries."""
        entries = await self.runtime.db.list_audit(request.limit)
        self._recent = entries[: self.config.default_limit]
        state = AuditState(recent=entries)
        self.set_state(state)
        return state
