"""Self-describing service base class and `@action` metadata for API, UI, and MCP projection."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar, Literal, get_type_hints

from pydantic import BaseModel, ValidationError

from homelab_fleet.core.events import Event
from homelab_fleet.domain.secrets import assert_no_inline_secrets, format_validation_error, scrub_secrets_in_text

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime

CapabilityTier = Literal["read_only", "plan_only", "apply_safe", "full_operator"]
TIER_ORDER: dict[CapabilityTier, int] = {
    "read_only": 0,
    "plan_only": 1,
    "apply_safe": 2,
    "full_operator": 3,
}


class ActionError(Exception):
    """User-facing action failure rendered as an HTTP/MCP error."""

    def __init__(self, message: str, status: int = 400) -> None:
        safe = scrub_secrets_in_text(message)
        super().__init__(safe)
        self.message = safe
        self.status = status


class NoInput(BaseModel):
    """Empty action input model."""


class Done(BaseModel):
    """Simple success action response."""

    ok: bool = True
    message: str | None = None


@dataclass(frozen=True)
class ActionMeta:
    title: str
    description: str | None
    danger: bool
    confirm: bool
    query: bool
    min_tier: CapabilityTier
    interactive_only: bool = False


ACTION_ATTRIBUTE = "__fleet_action__"
ActionFn = Callable[..., Awaitable[BaseModel]]


def action[F: ActionFn](
    *,
    title: str,
    description: str | None = None,
    danger: bool = False,
    confirm: bool = False,
    query: bool = False,
    min_tier: CapabilityTier | None = None,
    interactive_only: bool = False,
) -> Callable[[F], F]:
    """Declare a typed service action mounted on REST and projected to MCP unless interactive_only."""

    def mark(fn: F) -> F:
        doc = inspect.getdoc(fn)
        summary = description if description is not None else (doc.split("\n\n", 1)[0] if doc else None)
        tier: CapabilityTier = min_tier if min_tier is not None else ("read_only" if query else "plan_only")
        setattr(fn, ACTION_ATTRIBUTE, ActionMeta(title, summary, danger, confirm, query, tier, interactive_only))
        return fn

    return mark


@dataclass(frozen=True)
class BoundAction:
    id: str
    meta: ActionMeta
    input_model: type[BaseModel]
    output_model: type[BaseModel]
    call: Callable[[BaseModel], Awaitable[BaseModel]]


class Service[ConfigT: BaseModel, StateT: BaseModel]:
    """Base class for self-describing fleet services."""

    id: ClassVar[str]
    title: ClassVar[str]
    description: ClassVar[str]
    events: ClassVar[tuple[type[Event], ...]] = ()

    Config: type[ConfigT]
    State: type[StateT]

    def __init__(self, runtime: Runtime) -> None:
        self.runtime = runtime
        self.config: ConfigT = self.Config()
        self.state: StateT = self.State()

    async def load_config(self, *, notify: bool = False) -> bool:
        stored = await self.runtime.db.kv_get("config", self.id)
        if stored is None:
            return False
        try:
            loaded = self.Config.model_validate(stored)
            assert_no_inline_secrets(loaded.model_dump(mode="json"), f"{self.id}.config")
        except ValidationError as error:
            self.runtime.log.warning(
                "config for %s invalid, falling back to defaults: %s", self.id, format_validation_error(error)
            )
            return False
        except ValueError as error:
            self.runtime.log.warning(
                "config for %s rejected, falling back to defaults: %s",
                self.id,
                scrub_secrets_in_text(str(error)),
            )
            return False
        if loaded == self.config:
            return False
        previous = self.config
        self.config = loaded
        if notify:
            await self.on_config_changed(previous)
        return True

    async def start(self) -> None:
        """Start service background work after all configs are loaded."""

    async def stop(self) -> None:
        """Release resources on shutdown."""

    async def on_config_changed(self, previous: ConfigT) -> None:
        """React to a validated config update."""

    async def update_config(self, config: ConfigT) -> ConfigT:
        dumped = config.model_dump(mode="json")
        try:
            assert_no_inline_secrets(dumped, f"{self.id}.config")
        except ValueError as error:
            raise ActionError(scrub_secrets_in_text(str(error)), status=422) from error
        previous = self.config
        self.config = config
        await self.runtime.db.kv_put("config", self.id, dumped)
        await self.on_config_changed(previous)
        if config != previous:
            self.runtime.notify_config_updated(self.id)
        return self.config

    def set_state(self, state: StateT) -> None:
        self.state = state
        self.runtime.state_changed(self)

    def publish(self, event: Event) -> None:
        self.runtime.publish(self.id, event)

    @classmethod
    def action_specs(cls) -> list[tuple[str, ActionMeta, type[BaseModel], type[BaseModel]]]:
        specs: list[tuple[str, ActionMeta, type[BaseModel], type[BaseModel]]] = []
        for name, member in inspect.getmembers(cls, predicate=inspect.isfunction):
            meta = getattr(member, ACTION_ATTRIBUTE, None)
            if not isinstance(meta, ActionMeta):
                continue
            hints = get_type_hints(member)
            parameters = [p for p in inspect.signature(member).parameters.values() if p.name != "self"]
            if len(parameters) != 1:
                raise TypeError(f"{cls.__name__}.{name}: action must accept exactly one Pydantic input model")
            input_model = hints.get(parameters[0].name)
            output_model = hints.get("return")
            for label, model in (("input", input_model), ("output", output_model)):
                if not (isinstance(model, type) and issubclass(model, BaseModel)):
                    raise TypeError(f"{cls.__name__}.{name}: {label} must be a Pydantic BaseModel, got {model!r}")
            assert isinstance(input_model, type) and isinstance(output_model, type)
            specs.append((name.replace("_", "-"), meta, input_model, output_model))
        return specs

    def bound_actions(self) -> list[BoundAction]:
        return [
            BoundAction(action_id, meta, input_model, output_model, getattr(self, action_id.replace("-", "_")))
            for action_id, meta, input_model, output_model in self.action_specs()
        ]
