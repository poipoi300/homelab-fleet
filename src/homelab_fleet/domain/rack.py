"""Physical rack geometry projection: U-units, blade grids, and switch port maps."""

from __future__ import annotations

import ipaddress
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from homelab_fleet.domain.topology import (
    BladeBayPlacement,
    EthernetEdgeData,
    FleetNode,
    GatewayConfig,
    IpmiBmcConfig,
    NodeKind,
    NodeLifecycle,
    RackDefinition,
    TopologyGraph,
    UniFiSwitchConfig,
    UUnitPlacement,
)
from homelab_fleet.domain.ui import ui


class RackUnitSlot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str
    label: str
    kind: NodeKind
    lifecycle: NodeLifecycle
    u_start: int
    u_height: int
    management_ip: str | None = None


class BladeBayCell(BaseModel):
    model_config = ConfigDict(extra="forbid")

    row: int
    col: int
    expected_hostname: str
    node_id: str | None = None
    label: str | None = None
    lifecycle: NodeLifecycle | Literal["empty"] = Field(
        default="empty",
        json_schema_extra=ui(
            format="badge",
            tones={"live": "good", "planned": "info", "decommissioned": "neutral", "empty": "neutral"},
        ),
    )
    management_ip: str | None = None
    bmc_ip: str | None = None


class SwitchPortBinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    switch_id: str
    port: int
    vlan_id: int | None = None
    trunk_vlans: list[int] = Field(default_factory=list)
    poe: bool = False
    speed_mbps: int | None = None
    target_node_id: str | None = None
    target_label: str | None = None
    shared_bmc_id: str | None = None
    shared_bmc_label: str | None = None
    shared_bmc_ip: str | None = None
    shared_bmc_mode: Literal["shared_ncsi", "failover"] | None = None


class RackLayoutView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rack: RackDefinition
    u_units: list[RackUnitSlot]
    blade_cells: list[BladeBayCell]
    switch_ports: list[SwitchPortBinding]


class FleetRackSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    racks: list[RackLayoutView] = Field(default_factory=list)
    off_rack_nodes: list[str] = Field(default_factory=list)


def management_ip_of(node: FleetNode) -> str | None:
    """Extract the management IP of a node when its config carries one."""
    return getattr(node.config, "management_ip", None)


def gateway_dhcp_ranges(
    graph: TopologyGraph,
) -> list[tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address, ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    """Return `(gateway_node_id, start_addr, end_addr)` for every active gateway with a declared DHCP range."""
    ranges: list[
        tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address, ipaddress.IPv4Address | ipaddress.IPv6Address]
    ] = []
    for node in graph.nodes:
        if node.lifecycle == "decommissioned" or not isinstance(node.config, GatewayConfig):
            continue
        if node.config.dhcp_range_start and node.config.dhcp_range_end:
            start = ipaddress.ip_address(node.config.dhcp_range_start)
            end = ipaddress.ip_address(node.config.dhcp_range_end)
            if type(start) is type(end):
                lo, hi = (start, end) if int(start) <= int(end) else (end, start)
                ranges.append((node.id, lo, hi))
    return ranges


def ip_in_dhcp_pool(
    ip_text: str,
    ranges: list[
        tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address, ipaddress.IPv4Address | ipaddress.IPv6Address]
    ],
) -> str | None:
    """Return the gateway node ID whose DHCP range contains `ip_text`, or None if outside all DHCP pools."""
    addr = ipaddress.ip_address(ip_text)
    for gw_id, start, end in ranges:
        if type(addr) is type(start) and int(start) <= int(addr) <= int(end):
            return gw_id
    return None


def project_racks(graph: TopologyGraph) -> FleetRackSnapshot:
    """Project a validated TopologyGraph into physical rack layouts and off-rack nodes."""
    nodes = graph.node_map()
    bmc_ips = {node.id: management_ip_of(node) for node in graph.nodes if node.kind == "ipmi_bmc"}
    shared_bmc_by_host: dict[str, FleetNode] = {
        node.config.target_node_id: node
        for node in graph.nodes
        if (
            node.lifecycle != "decommissioned"
            and isinstance(node.config, IpmiBmcConfig)
            and node.config.lan_mode in {"shared_ncsi", "failover"}
        )
    }
    views: list[RackLayoutView] = []
    placed_ids: set[str] = set()

    for rack in graph.racks:
        u_units: list[RackUnitSlot] = []
        bay_nodes: dict[tuple[int, int], FleetNode] = {}
        switch_ids: list[str] = []

        for node in graph.nodes:
            placement = node.rack_placement
            if placement is None or placement.rack_id != rack.id:
                continue
            placed_ids.add(node.id)
            if isinstance(placement, UUnitPlacement):
                u_units.append(
                    RackUnitSlot(
                        node_id=node.id,
                        label=node.label,
                        kind=node.kind,
                        lifecycle=node.lifecycle,
                        u_start=placement.u_start,
                        u_height=placement.u_height,
                        management_ip=management_ip_of(node),
                    )
                )
                if isinstance(node.config, UniFiSwitchConfig):
                    switch_ids.append(node.id)
            elif isinstance(placement, BladeBayPlacement):
                bay_nodes[(placement.row, placement.col)] = node

        u_units.sort(key=lambda slot: (-slot.u_start, slot.node_id))

        blade_cells: list[BladeBayCell] = []
        for row in range(1, rack.blade_rows + 1):
            for col in range(1, rack.blade_cols + 1):
                blade = bay_nodes.get((row, col))
                expected = f"truenas-r{row}-c{col}"
                if blade is None:
                    blade_cells.append(BladeBayCell(row=row, col=col, expected_hostname=expected))
                else:
                    bmc_id = getattr(blade.config, "bmc_node_id", None)
                    blade_cells.append(
                        BladeBayCell(
                            row=row,
                            col=col,
                            expected_hostname=expected,
                            node_id=blade.id,
                            label=blade.label,
                            lifecycle=blade.lifecycle,
                            management_ip=management_ip_of(blade),
                            bmc_ip=bmc_ips.get(bmc_id) if isinstance(bmc_id, str) else None,
                        )
                    )

        switch_ports: list[SwitchPortBinding] = []
        for switch_id in switch_ids:
            switch = nodes[switch_id]
            assert isinstance(switch.config, UniFiSwitchConfig)
            by_port: dict[int, SwitchPortBinding] = {}
            for edge in graph.edges:
                if edge.source_node == switch_id and isinstance(edge.data, EthernetEdgeData):
                    target = nodes[edge.target_node]
                    shared_bmc = shared_bmc_by_host.get(target.id)
                    shared_mode: Literal["shared_ncsi", "failover"] | None = None
                    if (
                        shared_bmc is not None
                        and isinstance(shared_bmc.config, IpmiBmcConfig)
                        and shared_bmc.config.lan_mode in {"shared_ncsi", "failover"}
                    ):
                        shared_mode = shared_bmc.config.lan_mode
                    by_port[edge.data.switch_port] = SwitchPortBinding(
                        switch_id=switch_id,
                        port=edge.data.switch_port,
                        vlan_id=edge.data.vlan_id,
                        trunk_vlans=list(edge.data.trunk_vlans),
                        poe=edge.data.poe,
                        speed_mbps=edge.data.speed_mbps,
                        target_node_id=target.id,
                        target_label=target.label,
                        shared_bmc_id=shared_bmc.id if shared_bmc else None,
                        shared_bmc_label=shared_bmc.label if shared_bmc else None,
                        shared_bmc_ip=management_ip_of(shared_bmc) if shared_bmc else None,
                        shared_bmc_mode=shared_mode,
                    )
            switch_ports.extend(
                by_port.get(port, SwitchPortBinding(switch_id=switch_id, port=port))
                for port in range(1, switch.config.port_count + 1)
            )

        views.append(RackLayoutView(rack=rack, u_units=u_units, blade_cells=blade_cells, switch_ports=switch_ports))

    off_rack = sorted(
        node.id
        for node in graph.nodes
        if node.id not in placed_ids and node.kind in {"linux_host", "truenas_blade", "gateway", "unifi_switch"}
    )
    return FleetRackSnapshot(racks=views, off_rack_nodes=off_rack)
