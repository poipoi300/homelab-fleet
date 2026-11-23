"""Deterministic layered profile composition (defaults -> extends -> mixins -> overrides) with provenance."""

from __future__ import annotations

import copy
import re
from collections.abc import Mapping, Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

from homelab_fleet.domain.secrets import assert_no_inline_secrets
from homelab_fleet.domain.topology import (
    TRUENAS_FORBIDDEN_PROFILE_KEYS,
    NodeKind,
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
            forbidden = sorted(set(self.values) & TRUENAS_FORBIDDEN_PROFILE_KEYS)
            if forbidden:
                raise ValueError("TrueNAS SCALE profiles forbid mutable-OS keys: " + ", ".join(forbidden))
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
            forbidden = sorted(set(self.values) & TRUENAS_FORBIDDEN_PROFILE_KEYS)
            if forbidden:
                raise ValueError("mixins targeting TrueNAS SCALE forbid mutable-OS keys: " + ", ".join(forbidden))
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
        forbidden = sorted(set(merged) & TRUENAS_FORBIDDEN_PROFILE_KEYS)
        if forbidden:
            raise ProfileError(
                "TrueNAS SCALE is an immutable appliance and forbids mutable-OS keys: " + ", ".join(forbidden)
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
