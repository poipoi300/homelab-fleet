"""Driver descriptor contracts and observation snapshots."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

from homelab_fleet.domain.secrets import assert_no_inline_secrets
from homelab_fleet.domain.topology import NodeKind, SocketSpec, validate_slug
from homelab_fleet.domain.ui import ui

HealthStatus = Literal["online", "degraded", "offline", "planned", "unknown"]


class DriverDescriptor(BaseModel):
    """Self-description of one node driver used by the canvas palette and inspector."""

    model_config = ConfigDict(extra="forbid")

    node_kind: NodeKind
    title: str
    description: str
    category: Literal["network", "compute", "storage", "ingress", "apps"]
    supports_observe: bool = True
    supports_apply: bool = False
    transport: str
    config_schema: dict[str, JsonValue]
    sockets: list[SocketSpec]


class NodeObservation(BaseModel):
    """Latest observed live state for one fleet node."""

    model_config = ConfigDict(extra="forbid")

    node_id: str
    status: HealthStatus = Field(
        json_schema_extra=ui(
            format="badge",
            tones={"online": "good", "degraded": "warn", "offline": "bad", "planned": "info", "unknown": "neutral"},
        )
    )
    observed_at: float = Field(json_schema_extra=ui(format="relative-time"))
    detail: str = ""
    listening_ports: list[int] = Field(default_factory=list)
    metrics: dict[str, JsonValue] = Field(default_factory=dict)

    @field_validator("node_id")
    @classmethod
    def _check_node_id(cls, value: str) -> str:
        return validate_slug(value, "node_observation.node_id")

    @model_validator(mode="after")
    def _check_no_secrets(self) -> NodeObservation:
        assert_no_inline_secrets(self.model_dump(mode="python"), "node_observation")
        return self


class DiscoveredService(BaseModel):
    """One app or service found during read-only inventory discovery."""

    model_config = ConfigDict(extra="forbid")

    suggested_id: str
    label: str
    host_node_id: str
    category: str
    runtime: Literal["forge_project", "external"]
    port: int
    launch_url: str
    health_path: str | None = None
    forge_project_id: str | None = None
    source_path: str = Field(json_schema_extra=ui(format="path"))

    @model_validator(mode="after")
    def _check_no_secrets(self) -> DiscoveredService:
        assert_no_inline_secrets(self.model_dump(mode="python"), "discovered_service")
        return self
