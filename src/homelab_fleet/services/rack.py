"""RackService: physical rack layout projection (U-units, blade bays, switch ports)."""

from __future__ import annotations

from typing import TYPE_CHECKING, override

from pydantic import BaseModel, ConfigDict

from homelab_fleet.core.service import NoInput, Service, action
from homelab_fleet.domain.rack import FleetRackSnapshot, project_racks
from homelab_fleet.domain.topology import TopologyGraph
from homelab_fleet.services.topology import TopologyService

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime


class RackConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RackService(Service[RackConfig, FleetRackSnapshot]):
    id = "rack"
    title = "Rack Map"
    description = "Physical rack geometry, truenas-r{row}-c{col} blade bays, and UniFi switch port map."
    Config = RackConfig
    State = FleetRackSnapshot

    def __init__(self, runtime: Runtime, topology: TopologyService) -> None:
        super().__init__(runtime)
        self._topology = topology
        topology.listen(self._on_topology)

    def _on_topology(self, graph: TopologyGraph) -> None:
        self.set_state(project_racks(graph))

    @override
    async def start(self) -> None:
        self._on_topology(self._topology.committed)

    @action(title="Refresh rack layout", query=True, min_tier="read_only")
    async def refresh(self, _request: NoInput) -> FleetRackSnapshot:
        """Re-project physical rack slots from the committed topology."""
        await self._topology.reload_from_db()
        snapshot = project_racks(self._topology.committed)
        self.set_state(snapshot)
        return snapshot
