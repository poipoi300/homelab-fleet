"""DriversService: publishes self-describing node driver descriptors to UI and MCP."""

from __future__ import annotations

from typing import TYPE_CHECKING, override

from pydantic import BaseModel, ConfigDict, Field

from homelab_fleet.core.service import NoInput, Service, action
from homelab_fleet.drivers.base import DriverDescriptor
from homelab_fleet.drivers.catalog import driver_catalog

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime


class DriversConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DriversState(BaseModel):
    drivers: list[DriverDescriptor] = Field(default_factory=list)


class DriversService(Service[DriversConfig, DriversState]):
    id = "drivers"
    title = "Node Drivers"
    description = "Self-describing driver schemas and socket definitions for every modeled node kind."
    Config = DriversConfig
    State = DriversState

    def __init__(self, runtime: Runtime) -> None:
        super().__init__(runtime)

    @override
    async def start(self) -> None:
        self.set_state(DriversState(drivers=driver_catalog()))

    @action(title="List driver catalog", query=True, min_tier="read_only")
    async def catalog(self, _request: NoInput) -> DriversState:
        """Return every registered driver descriptor with its config JSON Schema and sockets."""
        state = DriversState(drivers=driver_catalog())
        self.set_state(state)
        return state
