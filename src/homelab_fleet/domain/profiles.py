"""Deterministic layered profile composition (defaults -> extends -> mixins -> overrides) with provenance."""

from __future__ import annotations

import copy
import ipaddress
import re
from collections.abc import Mapping, Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

from homelab_fleet.domain.rack import gateway_dhcp_ranges, ip_in_dhcp_pool, management_ip_of
from homelab_fleet.domain.secrets import assert_no_inline_secrets
from homelab_fleet.domain.topology import (
    BladeBayPlacement,
    CanvasPosition,
    EthernetEdgeData,
    FleetNode,
    GatewayConfig,
    IpmiBmcConfig,
    ManagesBmcEdgeData,
    NodeKind,
    TopologyEdge,
    TopologyGraph,
    TrueNasBladeConfig,
    UniFiSwitchConfig,
    find_disallowed_truenas_keys,
    validate_ip,
    validate_no_control_chars,
    validate_slug,
)

_PLACEHOLDER_RE = re.compile(r"\{([a-zA-Z0-9_]+)\}")


class ProfileError(ValueError):
    """Raised when profile inheritance, mixins, or template parameters are invalid."""


class NodeProfile(BaseModel):
    """Reusable base or derived profile for a specific node kind."""

    model_config = ConfigDict(extra="forbid")

    id: str
    title: str = Field(min_length=1, max_length=120)
    node_kind: NodeKind
    extends: str | None = None
    description: str = ""
    values: dict[str, JsonValue] = Field(default_factory=dict)

    @field_validator("id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        return validate_slug(value, "profile.id")

    @field_validator("title", "description")
    @classmethod
    def _check_text(cls, value: str) -> str:
        assert_no_inline_secrets(value, "profile")
        return validate_no_control_chars(value, "profile")

    @field_validator("values")
    @classmethod
    def _check_values(cls, value: dict[str, JsonValue]) -> dict[str, JsonValue]:
        assert_no_inline_secrets(value, "profile.values")
        return value

    @model_validator(mode="after")
    def _check_truenas_appliance_keys(self) -> NodeProfile:
        if self.node_kind == "truenas_blade":
            disallowed = find_disallowed_truenas_keys(self.values)
            if disallowed:
                raise ValueError("TrueNAS SCALE profiles forbid non-appliance keys: " + ", ".join(disallowed))
        return self


class HardwareMixin(BaseModel):
    """Ordered hardware or role overlay applied on top of a base profile."""

    model_config = ConfigDict(extra="forbid")

    id: str
    title: str = Field(min_length=1, max_length=120)
    applies_to: list[NodeKind] = Field(min_length=1)
    description: str = ""
    values: dict[str, JsonValue] = Field(default_factory=dict)

    @field_validator("id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        return validate_slug(value, "mixin.id")

    @field_validator("title", "description")
    @classmethod
    def _check_text(cls, value: str) -> str:
        assert_no_inline_secrets(value, "mixin")
        return validate_no_control_chars(value, "mixin")

    @field_validator("values")
    @classmethod
    def _check_values(cls, value: dict[str, JsonValue]) -> dict[str, JsonValue]:
        assert_no_inline_secrets(value, "mixin.values")
        return value

    @model_validator(mode="after")
    def _check_truenas_appliance_keys(self) -> HardwareMixin:
        if "truenas_blade" in self.applies_to:
            disallowed = find_disallowed_truenas_keys(self.values)
            if disallowed:
                raise ValueError("mixins targeting TrueNAS SCALE forbid non-appliance keys: " + ", ".join(disallowed))
        return self


class ProvenanceEntry(BaseModel):
    """Origin of one resolved field value."""

    model_config = ConfigDict(extra="forbid")

    path: str
    layer_kind: Literal["default", "profile", "mixin", "override"]
    source_id: str


class ResolvedProfile(BaseModel):
    """Concrete merged configuration plus per-field provenance chain."""

    model_config = ConfigDict(extra="forbid")

    profile_id: str
    node_kind: NodeKind
    chain: list[str]
    applied_mixins: list[str]
    values: dict[str, JsonValue]
    provenance: list[ProvenanceEntry]


def _is_keyed_list(items: list[JsonValue]) -> bool:
    return bool(items) and all(isinstance(item, dict) and isinstance(item.get("id"), str) for item in items)


def _prune_provenance(provenance: dict[str, ProvenanceEntry], prefix: str) -> None:
    """Drop stale child provenance entries when a subtree is replaced or removed."""
    dot_prefix = f"{prefix}."
    bracket_prefix = f"{prefix}["
    stale = [key for key in provenance if key == prefix or key.startswith((dot_prefix, bracket_prefix))]
    for key in stale:
        provenance.pop(key, None)


def _merge_keyed_lists(
    base: list[JsonValue],
    overlay: list[JsonValue],
    prefix: str,
    layer_kind: Literal["default", "profile", "mixin", "override"],
    source_id: str,
    provenance: dict[str, ProvenanceEntry],
) -> list[JsonValue]:
    order: list[str] = []
    merged: dict[str, dict[str, JsonValue]] = {}
    for entry in base:
        assert isinstance(entry, dict)
        item_id = str(entry["id"])
        order.append(item_id)
        merged[item_id] = copy.deepcopy(entry)

    for entry in overlay:
        assert isinstance(entry, dict)
        item_id = str(entry["id"])
        item_path = f"{prefix}[{item_id}]"
        if entry.get("$remove") is True:
            merged.pop(item_id, None)
            if item_id in order:
                order.remove(item_id)
            _prune_provenance(provenance, item_path)
            provenance[prefix] = ProvenanceEntry(path=prefix, layer_kind=layer_kind, source_id=source_id)
            continue
        cleaned = {k: v for k, v in entry.items() if k != "$remove"}
        if item_id in merged:
            merged[item_id] = _merge_dicts(merged[item_id], cleaned, item_path, layer_kind, source_id, provenance)
        else:
            order.append(item_id)
            merged[item_id] = copy.deepcopy(cleaned)
            _record_tree(cleaned, item_path, layer_kind, source_id, provenance)
    return [merged[item_id] for item_id in order if item_id in merged]


def _record_tree(
    value: JsonValue,
    prefix: str,
    layer_kind: Literal["default", "profile", "mixin", "override"],
    source_id: str,
    provenance: dict[str, ProvenanceEntry],
) -> None:
    if isinstance(value, dict):
        if not value:
            provenance[prefix] = ProvenanceEntry(path=prefix, layer_kind=layer_kind, source_id=source_id)
            return
        for key, child in value.items():
            child_path = f"{prefix}.{key}" if prefix else key
            _record_tree(child, child_path, layer_kind, source_id, provenance)
        return
    if isinstance(value, list) and _is_keyed_list(value):
        for entry in value:
            assert isinstance(entry, dict)
            item_id = str(entry["id"])
            _record_tree(entry, f"{prefix}[{item_id}]", layer_kind, source_id, provenance)
        return
    provenance[prefix] = ProvenanceEntry(path=prefix, layer_kind=layer_kind, source_id=source_id)


def _merge_dicts(
    base: dict[str, JsonValue],
    overlay: dict[str, JsonValue],
    prefix: str,
    layer_kind: Literal["default", "profile", "mixin", "override"],
    source_id: str,
    provenance: dict[str, ProvenanceEntry],
) -> dict[str, JsonValue]:
    result = copy.deepcopy(base)
    for key, value in overlay.items():
        field_path = f"{prefix}.{key}" if prefix else key
        existing = result.get(key)
        if isinstance(value, dict) and set(value) == {"$append"} and isinstance(value["$append"], list):
            prior = list(existing) if isinstance(existing, list) else []
            result[key] = prior + copy.deepcopy(value["$append"])
            _prune_provenance(provenance, field_path)
            provenance[field_path] = ProvenanceEntry(path=field_path, layer_kind=layer_kind, source_id=source_id)
        elif isinstance(existing, dict) and isinstance(value, dict):
            result[key] = _merge_dicts(existing, value, field_path, layer_kind, source_id, provenance)
        elif (
            isinstance(existing, list)
            and isinstance(value, list)
            and (not existing or _is_keyed_list(existing))
            and _is_keyed_list(value)
        ):
            result[key] = _merge_keyed_lists(existing, value, field_path, layer_kind, source_id, provenance)
        elif existing is None and isinstance(value, list) and _is_keyed_list(value):
            result[key] = _merge_keyed_lists([], value, field_path, layer_kind, source_id, provenance)
        else:
            _prune_provenance(provenance, field_path)
            result[key] = copy.deepcopy(value)
            _record_tree(value, field_path, layer_kind, source_id, provenance)
    return result


def _substitute_params(value: JsonValue, params: Mapping[str, str | int | bool]) -> JsonValue:
    if isinstance(value, str):

        def _replace(match: re.Match[str]) -> str:
            key = match.group(1)
            if key not in params:
                raise ProfileError(f"missing template parameter {{{key}}}")
            return str(params[key])

        return _PLACEHOLDER_RE.sub(_replace, value)
    if isinstance(value, list):
        return [_substitute_params(item, params) for item in value]
    if isinstance(value, dict):
        return {k: _substitute_params(v, params) for k, v in value.items()}
    return value


def resolve_profile(
    profile_id: str,
    profiles: Mapping[str, NodeProfile],
    mixins: Mapping[str, HardwareMixin],
    *,
    mixin_ids: Sequence[str] = (),
    overrides: Mapping[str, JsonValue] | None = None,
    params: Mapping[str, str | int | bool] | None = None,
    node_id: str = "node",
    defaults: Mapping[str, JsonValue] | None = None,
    expected_kind: NodeKind | None = None,
) -> ResolvedProfile:
    """Resolve layered profile inheritance, mixins, overrides, and template params."""
    chain_profiles: list[NodeProfile] = []
    seen: set[str] = set()
    cursor: str | None = profile_id
    while cursor is not None:
        if cursor in seen:
            raise ProfileError(f"profile inheritance cycle involving {cursor!r}")
        profile = profiles.get(cursor)
        if profile is None:
            raise ProfileError(f"unknown profile {cursor!r}")
        seen.add(cursor)
        chain_profiles.append(profile)
        cursor = profile.extends
    chain_profiles.reverse()

    root_kind = chain_profiles[-1].node_kind
    if expected_kind is not None and root_kind != expected_kind:
        raise ProfileError(
            f"profile {profile_id!r} targets node kind {root_kind!r}, incompatible with node kind {expected_kind!r}"
        )
    for profile in chain_profiles:
        if profile.node_kind != root_kind:
            raise ProfileError(f"profile {profile.id!r} has node_kind {profile.node_kind!r}, expected {root_kind!r}")

    provenance: dict[str, ProvenanceEntry] = {}
    merged: dict[str, JsonValue] = {}
    if defaults:
        merged = _merge_dicts(merged, dict(defaults), "", "default", "schema", provenance)

    for profile in chain_profiles:
        merged = _merge_dicts(merged, profile.values, "", "profile", profile.id, provenance)

    applied_mixins: list[str] = []
    for mixin_id in mixin_ids:
        mixin = mixins.get(mixin_id)
        if mixin is None:
            raise ProfileError(f"unknown mixin {mixin_id!r}")
        if root_kind not in mixin.applies_to:
            raise ProfileError(f"mixin {mixin_id!r} does not apply to node kind {root_kind!r}")
        merged = _merge_dicts(merged, mixin.values, "", "mixin", mixin.id, provenance)
        applied_mixins.append(mixin.id)

    if overrides:
        assert_no_inline_secrets(dict(overrides), "overrides")
        merged = _merge_dicts(merged, dict(overrides), "", "override", node_id, provenance)

    if root_kind == "truenas_blade":
        disallowed = find_disallowed_truenas_keys(merged)
        if disallowed:
            raise ProfileError(
                "TrueNAS SCALE is an immutable appliance and forbids non-appliance keys: " + ", ".join(disallowed)
            )

    if params:
        assert_no_inline_secrets(dict(params), "params")
    resolved_values = _substitute_params(merged, params or {})
    assert isinstance(resolved_values, dict)
    assert_no_inline_secrets(resolved_values, "resolved")
    return ResolvedProfile(
        profile_id=profile_id,
        node_kind=root_kind,
        chain=[profile.id for profile in chain_profiles],
        applied_mixins=applied_mixins,
        values=resolved_values,
        provenance=sorted(provenance.values(), key=lambda entry: entry.path),
    )


_BLADE_IDENTITY_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {"hostname", "custom_hostname", "management_ip", "api_url", "bmc_node_id"}
)


def plan_blade_clone_graph(
    committed: TopologyGraph,
    *,
    source_node_id: str = "truenas-r1-c1",
    target_bays: Sequence[tuple[int, int]] | None = None,
) -> tuple[TopologyGraph, list[str]]:
    """Clone a TrueNAS SCALE source blade's profile, mixins, ZFS pools, and hardware overrides into target rack bays."""
    node_map = committed.node_map()
    source = node_map.get(source_node_id)
    if source is None or not isinstance(source.config, TrueNasBladeConfig):
        raise ProfileError(f"clone source {source_node_id!r} must be an existing truenas_blade node")
    if not isinstance(source.rack_placement, BladeBayPlacement):
        raise ProfileError(f"clone source {source_node_id!r} must have a rack blade_bay placement")
    rack = next((r for r in committed.racks if r.id == source.rack_placement.rack_id), None)
    if rack is None:
        raise ProfileError(f"source rack {source.rack_placement.rack_id!r} not found")

    bays: list[tuple[int, int]] = (
        list(dict.fromkeys(target_bays))
        if target_bays
        else [
            (row, col)
            for row in range(1, rack.blade_rows + 1)
            for col in range(1, rack.blade_cols + 1)
            if (row, col) != (source.rack_placement.row, source.rack_placement.col)
        ]
    )
    if not bays:
        raise ProfileError("no target blade bays specified for cloning")

    nodes = [node.model_copy(deep=True) for node in committed.nodes]
    edges = [edge.model_copy(deep=True) for edge in committed.edges]
    by_id = {node.id: idx for idx, node in enumerate(nodes)}
    by_bay: dict[tuple[str, int, int], int] = {
        (node.rack_placement.chassis_id, node.rack_placement.row, node.rack_placement.col): idx
        for idx, node in enumerate(nodes)
        if isinstance(node.rack_placement, BladeBayPlacement)
    }

    used_ips: set[str] = {ip for node in nodes if (ip := management_ip_of(node)) is not None}
    source_bmc = node_map.get(source.config.bmc_node_id) if source.config.bmc_node_id else None
    source_bmc_cfg = source_bmc.config if source_bmc and isinstance(source_bmc.config, IpmiBmcConfig) else None
    non_identity_overrides = {
        k: copy.deepcopy(v) for k, v in source.overrides.items() if k not in _BLADE_IDENTITY_OVERRIDE_KEYS
    }

    switch_node = next((n for n in nodes if isinstance(n.config, UniFiSwitchConfig)), None)
    used_ports: set[int] = {
        edge.data.switch_port
        for edge in edges
        if switch_node is not None and edge.source_node == switch_node.id and isinstance(edge.data, EthernetEdgeData)
    }

    dhcp_ranges = gateway_dhcp_ranges(committed)
    lan_nets = [
        ipaddress.ip_network(n.config.lan_cidr, strict=False)
        for n in committed.nodes
        if n.lifecycle != "decommissioned" and isinstance(n.config, GatewayConfig)
    ]

    def _next_lan_ip(start_octet: int = 6) -> str:
        if lan_nets:
            net = lan_nets[0]
            for host_addr in net.hosts():
                if int(host_addr) - int(net.network_address) < start_octet:
                    continue
                candidate = validate_ip(str(host_addr))
                if candidate not in used_ips and ip_in_dhcp_pool(candidate, dhcp_ranges) is None:
                    used_ips.add(candidate)
                    return candidate
            raise ProfileError(f"no free static IP addresses remaining in {net} outside DHCP pool for blade clone")
        for octet in range(start_octet, 250):
            candidate = validate_ip(f"192.168.2.{octet}")
            if candidate not in used_ips and ip_in_dhcp_pool(candidate, dhcp_ranges) is None:
                used_ips.add(candidate)
                return candidate
        raise ProfileError("no free static IP addresses remaining for blade clone")

    def _next_switch_port() -> int | None:
        if switch_node is None or not isinstance(switch_node.config, UniFiSwitchConfig):
            return None
        for port in range(1, switch_node.config.port_count + 1):
            if port not in used_ports:
                used_ports.add(port)
                return port
        return None

    cloned_ids: list[str] = []
    for row, col in bays:
        if not (1 <= row <= rack.blade_rows and 1 <= col <= rack.blade_cols):
            raise ProfileError(
                f"target bay (r{row}-c{col}) out of bounds for rack {rack.id!r} ({rack.blade_rows}x{rack.blade_cols})"
            )
        if (row, col) == (source.rack_placement.row, source.rack_placement.col):
            raise ProfileError(f"cannot clone blade {source.id!r} onto its own bay (r{row}-c{col})")

        expected_blade_id = f"truenas-r{row}-c{col}"
        expected_bmc_id = f"{expected_blade_id}-ipmi"
        existing_idx = by_bay.get((source.rack_placement.chassis_id, row, col))
        if existing_idx is not None:
            existing_blade = nodes[existing_idx]
            if not isinstance(existing_blade.config, TrueNasBladeConfig):
                raise ProfileError(
                    f"bay r{row}-c{col} is occupied by non-blade node {existing_blade.id!r} ({existing_blade.kind})"
                )
            if existing_blade.lifecycle != "planned":
                raise ProfileError(
                    f"refusing to overwrite {existing_blade.lifecycle} blade {existing_blade.id!r} in bay r{row}-c{col}"
                )
            blade_ip = existing_blade.config.management_ip
            bmc_id = existing_blade.config.bmc_node_id or expected_bmc_id
            if bmc_id not in by_id:
                bmc_ip = _next_lan_ip()
                blade_y = existing_blade.canvas_pos.y
                new_bmc = FleetNode(
                    id=bmc_id,
                    label=f"TrueNAS R{row}-C{col} IPMI",
                    lifecycle="planned",
                    control_plane_role="workload",
                    canvas_pos=CanvasPosition(x=1020.0, y=blade_y),
                    config=IpmiBmcConfig(
                        management_ip=bmc_ip,
                        protocol=source_bmc_cfg.protocol if source_bmc_cfg else "ipmi",
                        target_node_id=existing_blade.id,
                        fan_policy=source_bmc_cfg.fan_policy if source_bmc_cfg else "quiet",
                        max_temp_c=source_bmc_cfg.max_temp_c if source_bmc_cfg else 78,
                    ),
                )
                by_id[new_bmc.id] = len(nodes)
                nodes.append(new_bmc)
                edges.append(
                    TopologyEdge(
                        id=f"bmc-r{row}c{col}",
                        source_node=bmc_id,
                        source_socket="manages",
                        target_node=existing_blade.id,
                        target_socket="bmc",
                        data=ManagesBmcEdgeData(channel="lanplus"),
                    )
                )
            merged_overrides = {**existing_blade.overrides, **copy.deepcopy(non_identity_overrides)}
            merged_params = {**existing_blade.params, "row": row, "col": col, "mgmt_ip": blade_ip}
            updated_cfg = existing_blade.config.model_copy(
                update={
                    "zfs_pools": list(source.config.zfs_pools),
                    "api_url": f"https://{blade_ip}",
                    "bmc_node_id": bmc_id,
                }
            )
            nodes[existing_idx] = existing_blade.model_copy(
                update={
                    "profile_id": source.profile_id,
                    "mixins": list(source.mixins),
                    "overrides": merged_overrides,
                    "params": merged_params,
                    "tags": list(source.tags),
                    "config": updated_cfg,
                }
            )
            cloned_ids.append(existing_blade.id)
            continue

        # Allocate a fresh planned blade + paired IPMI BMC + switch bindings for an unoccupied bay
        blade_ip = _next_lan_ip()
        bmc_ip = _next_lan_ip()
        blade_y = 260.0 + ((row - 1) * rack.blade_cols + (col - 1)) * 220.0
        new_blade = FleetNode(
            id=expected_blade_id,
            label=f"TrueNAS R{row}-C{col} (Planned Clone)",
            lifecycle="planned",
            control_plane_role="workload",
            profile_id=source.profile_id,
            mixins=list(source.mixins),
            overrides=copy.deepcopy(non_identity_overrides),
            params={"row": row, "col": col, "mgmt_ip": blade_ip},
            rack_placement=BladeBayPlacement(
                rack_id=source.rack_placement.rack_id,
                chassis_id=source.rack_placement.chassis_id,
                row=row,
                col=col,
            ),
            canvas_pos=CanvasPosition(x=740.0, y=blade_y),
            tags=list(source.tags),
            config=TrueNasBladeConfig(
                hostname=expected_blade_id,
                custom_hostname=False,
                management_ip=blade_ip,
                api_url=f"https://{blade_ip}",
                bmc_node_id=expected_bmc_id,
                zfs_pools=list(source.config.zfs_pools),
            ),
        )
        new_bmc = FleetNode(
            id=expected_bmc_id,
            label=f"TrueNAS R{row}-C{col} IPMI",
            lifecycle="planned",
            control_plane_role="workload",
            canvas_pos=CanvasPosition(x=1020.0, y=blade_y),
            config=IpmiBmcConfig(
                management_ip=bmc_ip,
                protocol=source_bmc_cfg.protocol if source_bmc_cfg else "ipmi",
                target_node_id=expected_blade_id,
                fan_policy=source_bmc_cfg.fan_policy if source_bmc_cfg else "quiet",
                max_temp_c=source_bmc_cfg.max_temp_c if source_bmc_cfg else 78,
            ),
        )
        by_id[new_blade.id] = len(nodes)
        nodes.append(new_blade)
        by_id[new_bmc.id] = len(nodes)
        nodes.append(new_bmc)
        edges.append(
            TopologyEdge(
                id=f"bmc-r{row}c{col}",
                source_node=expected_bmc_id,
                source_socket="manages",
                target_node=expected_blade_id,
                target_socket="bmc",
                data=ManagesBmcEdgeData(channel="lanplus"),
            )
        )
        if switch_node is not None:
            blade_port = _next_switch_port()
            if blade_port is not None:
                edges.append(
                    TopologyEdge(
                        id=f"eth-sw-r{row}c{col}",
                        source_node=switch_node.id,
                        source_socket="ports",
                        target_node=expected_blade_id,
                        target_socket="nic",
                        data=EthernetEdgeData(switch_port=blade_port, vlan_id=1, speed_mbps=10000),
                    )
                )
            bmc_port = _next_switch_port()
            if bmc_port is not None:
                edges.append(
                    TopologyEdge(
                        id=f"eth-sw-r{row}c{col}-ipmi",
                        source_node=switch_node.id,
                        source_socket="ports",
                        target_node=expected_bmc_id,
                        target_socket="nic",
                        data=EthernetEdgeData(switch_port=bmc_port, vlan_id=1, speed_mbps=1000),
                    )
                )
        cloned_ids.append(new_blade.id)

    cloned_graph = TopologyGraph(
        schema_version=committed.schema_version,
        revision=committed.revision,
        racks=committed.racks,
        nodes=nodes,
        edges=edges,
    )
    return cloned_graph, cloned_ids
