"""`x-ui` display hints carried in JSON Schema for schema-driven forms and views."""

from __future__ import annotations

from typing import Any, Literal, TypedDict, Unpack

Widget = Literal[
    "text",
    "textarea",
    "number",
    "slider",
    "toggle",
    "select",
    "radio-cards",
    "multiselect",
    "tags",
    "path-dir",
    "path-file",
    "color",
    "duration",
    "secret",
    "code",
    "json",
]

DisplayFormat = Literal[
    "relative-time",
    "duration",
    "bytes",
    "percent",
    "progress",
    "badge",
    "code",
    "url",
    "path",
    "markdown",
    "chip",
]

Tone = Literal["good", "warn", "bad", "info", "neutral"]


class VisibleIf(TypedDict):
    field: str
    equals: Any


class UiHints(TypedDict, total=False):
    widget: Widget
    group: str
    order: int
    advanced: bool
    hidden: bool
    unit: str
    placeholder: str
    help: str
    format: DisplayFormat
    visible_if: VisibleIf
    enum_labels: dict[str, str]
    enum_descriptions: dict[str, str]
    columns: list[str]
    bind: Literal["node", "draft", "rack"]
    tones: dict[str, Tone]
    min: float
    max: float
    step: float
    short_label: str
    hide_zero: bool
    slot: str


def ui(**hints: Unpack[UiHints]) -> dict[str, Any]:
    """Return a Pydantic `json_schema_extra` dictionary carrying one `x-ui` object."""
    return {"x-ui": dict(hints)}


def with_hints(base: dict[str, Any], **hints: Unpack[UiHints]) -> dict[str, Any]:
    """Extend an existing `ui(...)` dictionary with field-specific overrides."""
    return {"x-ui": {**base["x-ui"], **hints}}
