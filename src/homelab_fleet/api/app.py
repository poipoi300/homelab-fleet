"""FastAPI app factory mounting every self-describing service, `/api/enroll`, `/api/events`, and SPA assets."""

from __future__ import annotations

import asyncio
import inspect
import json
import time
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

import anyio
from fastapi import APIRouter, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.utils import get_openapi
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, create_model
from pydantic.json_schema import models_json_schema

from homelab_fleet.api.access import (
    LOOPBACK_HOSTS,
    parse_host_name,
    resolve_enroll_client_key,
    resolve_http_identity,
    restrict_access,
)
from homelab_fleet.api.worker_access import WorkerAccessManager, mount_worker_access
from homelab_fleet.core.descriptors import ServiceDescriptor, describe
from homelab_fleet.core.events import EventEnvelope
from homelab_fleet.core.metrics_db import (
    DEFAULT_RETENTION_S,
    STATIC_SPEC_METRICS,
    format_prometheus_text,
    merge_latest_samples,
)
from homelab_fleet.core.runtime import Runtime, StatePatch, StateSnapshot
from homelab_fleet.core.service import TIER_ORDER, ActionError, BoundAction, Service
from homelab_fleet.domain.secrets import scrub_loc_segment, scrub_secrets_in_text
from homelab_fleet.services.inventory import InventoryService
from homelab_fleet.services.profiles import EnrollmentRedeemResult, ProfilesService, RedeemEnrollmentInput
from homelab_fleet.services.topology import TopologyService

_MAX_ENROLL_BODY_BYTES = 16 * 1024
_MAX_API_BODY_BYTES = 2 * 1024 * 1024


class _BodyTooLargeError(Exception):
    """Raised when an HTTP request stream exceeds the route's byte budget."""


class _BodySizeLimitMiddleware:
    """Pure ASGI body size cap enforced before JSON decoding or Pydantic validation."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", ""))
        limit = _MAX_ENROLL_BODY_BYTES if path == "/api/enroll" else _MAX_API_BODY_BYTES
        for raw_key, raw_val in scope.get("headers", ()):
            if raw_key.lower() == b"content-length":
                try:
                    declared = int(raw_val.decode("ascii").strip())
                except (UnicodeDecodeError, ValueError):
                    declared = -1
                if declared < 0 or declared > limit:
                    resp = JSONResponse(status_code=413, content={"detail": "request body too large"})
                    await resp(scope, receive, send)
                    return
        total = 0
        too_large = False
        response_started = False

        async def _limited_receive() -> Any:
            nonlocal total, too_large
            message = await receive()
            if message.get("type") == "http.request":
                total += len(message.get("body", b""))
                if total > limit:
                    too_large = True
                    raise _BodyTooLargeError
            return message

        async def _guarded_send(message: Any) -> None:
            nonlocal response_started
            if too_large:
                return
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, _limited_receive, _guarded_send)
        except _BodyTooLargeError:
            too_large = True
        if too_large and not response_started:
            resp = JSONResponse(status_code=413, content={"detail": "request body too large"})
            await resp(scope, receive, send)


class Health(BaseModel):
    status: Literal["ok"] = "ok"
    services: int


class HelloMessage(BaseModel):
    kind: Literal["hello"] = "hello"
    states: list[StateSnapshot]


class StateMessage(BaseModel):
    kind: Literal["state"] = "state"
    patch: StatePatch


class EventMessage(BaseModel):
    kind: Literal["event"] = "event"
    event: EventEnvelope


STREAM_MODELS: tuple[type[BaseModel], ...] = (HelloMessage, StateMessage, EventMessage)
_SCHEMA_REF = "#/components/schemas/"


class _SlidingWindowRateLimiter:
    """Bounded per-key sliding-window rate limiter that never evicts actively blocked buckets."""

    def __init__(self, *, max_requests: int = 10, window_s: float = 60.0, max_keys: int = 512) -> None:
        self._max_requests = max_requests
        self._window_s = window_s
        self._max_keys = max_keys
        self._hits: dict[str, deque[float]] = {}
        self._audited_limited: set[str] = set()

    def _evict_expired(self, ts: float) -> None:
        cutoff = ts - self._window_s
        for key in list(self._hits):
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if not bucket:
                self._hits.pop(key, None)
                self._audited_limited.discard(key)
        if len(self._hits) < self._max_keys:
            return
        # Evict only non-blocked keys so decoy floods cannot reset an actively rate-limited attacker.
        non_blocked = [key for key, bucket in self._hits.items() if len(bucket) < self._max_requests]
        for key in non_blocked:
            self._hits.pop(key, None)
            self._audited_limited.discard(key)
            if len(self._hits) < self._max_keys:
                break

    def check(self, key: str, *, now: float | None = None) -> tuple[bool, bool]:
        """Return `(allowed, should_audit_denial)`."""
        ts = time.monotonic() if now is None else now
        if key not in self._hits and len(self._hits) >= self._max_keys:
            self._evict_expired(ts)
            if len(self._hits) >= self._max_keys:
                # All buckets are actively blocked inside the window: fail closed without evicting attackers.
                return False, False
        bucket = self._hits.setdefault(key, deque())
        cutoff = ts - self._window_s
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self._max_requests:
            first_denial = key not in self._audited_limited
            self._audited_limited.add(key)
            return False, first_denial
        self._audited_limited.discard(key)
        bucket.append(ts)
        return True, False


def _refs(node: object) -> Iterator[str]:
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith(_SCHEMA_REF):
            yield ref.removeprefix(_SCHEMA_REF)
        for value in node.values():
            yield from _refs(value)
    elif isinstance(node, list):
        for value in node:
            yield from _refs(value)


def _closure(schemas: dict[str, Any], roots: Iterable[str]) -> set[str]:
    seen: set[str] = set()
    pending = list(roots)
    while pending:
        name = pending.pop()
        if name in seen or name not in schemas:
            continue
        seen.add(name)
        pending.extend(_refs(schemas[name]))
    return seen


def require_output_fields(document: dict[str, Any], *, extra_outputs: Iterable[str]) -> None:
    """Mark every field required on response-only schemas so TS clients avoid spurious optional checks."""
    schemas: dict[str, Any] = document.get("components", {}).get("schemas", {})
    inputs: list[str] = []
    outputs: list[str] = list(extra_outputs)
    for operations in document.get("paths", {}).values():
        for operation in operations.values():
            if not isinstance(operation, dict):
                continue
            inputs.extend(_refs(operation.get("requestBody", {})))
            inputs.extend(_refs(operation.get("parameters", [])))
            outputs.extend(_refs(operation.get("responses", {})))
    for name in _closure(schemas, outputs) - _closure(schemas, inputs):
        schema = schemas[name]
        if isinstance(schema.get("properties"), dict):
            schema["required"] = list(schema["properties"])


def _typed_endpoint(
    parameter: str,
    annotation: type[BaseModel] | None,
    returns: type[BaseModel],
    call: Callable[..., Awaitable[Any]],
    *,
    with_request: bool = False,
) -> Callable[..., Awaitable[Any]]:
    async def endpoint(**kwargs: Any) -> Any:
        return await call(**kwargs)

    params: list[inspect.Parameter] = []
    if with_request:
        params.append(inspect.Parameter("http_request", inspect.Parameter.KEYWORD_ONLY, annotation=Request))
    if annotation is not None:
        params.append(inspect.Parameter(parameter, inspect.Parameter.KEYWORD_ONLY, annotation=annotation))
    endpoint.__signature__ = inspect.Signature(params, return_annotation=returns)  # type: ignore[attr-defined]
    return endpoint


def _mount_service(
    router: APIRouter,
    service: Service[Any, Any],
    trusted_proxies: frozenset[str],
    *,
    allow_local_operator: bool,
) -> None:
    base = f"/api/services/{service.id}"
    snapshot_model = create_model(
        f"{service.State.__name__}Snapshot", __base__=BaseModel, rev=(int, ...), state=(service.State, ...)
    )

    async def get_config(http_request: Request) -> BaseModel:
        client_host = http_request.client.host if http_request.client else None
        resolve_http_identity(
            http_request.headers, client_host, trusted_proxies, allow_local_operator=allow_local_operator
        )
        await service.runtime.sync_external_changes()
        current: BaseModel = service.config
        return current

    async def put_config(http_request: Request, config: BaseModel) -> BaseModel:
        client_host = http_request.client.host if http_request.client else None
        actor, tier = resolve_http_identity(
            http_request.headers, client_host, trusted_proxies, allow_local_operator=allow_local_operator
        )
        if TIER_ORDER[tier] < TIER_ORDER["full_operator"]:
            await service.runtime.record_audit(
                actor=actor,
                channel="api",
                tier=tier,
                action=f"{service.id}.update-config",
                summary=f"Denied config update for {service.id}: requires full_operator",
                outcome="denied:403",
            )
            raise ActionError("updating service configuration requires full_operator tier", status=403)
        await service.runtime.sync_external_changes()
        updated: BaseModel = await service.update_config(config)
        await service.runtime.record_audit(
            actor=actor,
            channel="api",
            tier=tier,
            action=f"{service.id}.update-config",
            summary=f"Updated {service.title} configuration",
            outcome="ok",
        )
        return updated

    async def get_state(http_request: Request) -> BaseModel:
        client_host = http_request.client.host if http_request.client else None
        resolve_http_identity(
            http_request.headers, client_host, trusted_proxies, allow_local_operator=allow_local_operator
        )
        await service.runtime.sync_external_changes()
        service.runtime.states.flush()
        return snapshot_model(rev=service.runtime.states.snapshot(service.id).rev, state=service.state)

    router.add_api_route(
        f"{base}/config",
        _typed_endpoint("config", None, service.Config, get_config, with_request=True),
        methods=["GET"],
        response_model=service.Config,
        operation_id=f"{service.id}_get_config",
        tags=[service.id],
    )
    router.add_api_route(
        f"{base}/config",
        _typed_endpoint("config", service.Config, service.Config, put_config, with_request=True),
        methods=["PUT"],
        response_model=service.Config,
        operation_id=f"{service.id}_put_config",
        tags=[service.id],
    )
    router.add_api_route(
        f"{base}/state",
        _typed_endpoint("state", None, snapshot_model, get_state, with_request=True),
        methods=["GET"],
        response_model=snapshot_model,
        operation_id=f"{service.id}_get_state",
        tags=[service.id],
    )
    for bound in service.bound_actions():
        _mount_action(router, base, service, bound, trusted_proxies, allow_local_operator=allow_local_operator)


def _mount_action(
    router: APIRouter,
    base: str,
    service: Service[Any, Any],
    bound: BoundAction,
    trusted_proxies: frozenset[str],
    *,
    allow_local_operator: bool,
) -> None:
    async def invoke(http_request: Request, request: BaseModel) -> BaseModel:
        client_host = http_request.client.host if http_request.client else None
        actor, tier = resolve_http_identity(
            http_request.headers, client_host, trusted_proxies, allow_local_operator=allow_local_operator
        )
        return await service.runtime.invoke(
            service.id,
            bound.id,
            request.model_dump(mode="json"),
            actor=actor,
            channel="api",
            tier=tier,
        )

    router.add_api_route(
        f"{base}/actions/{bound.id}",
        _typed_endpoint("request", bound.input_model, bound.output_model, invoke, with_request=True),
        methods=["POST"],
        response_model=bound.output_model,
        operation_id=f"{service.id}_{bound.id.replace('-', '_')}",
        summary=bound.meta.title,
        description=bound.meta.description or "",
        tags=[service.id],
    )


async def _stream(websocket: WebSocket, runtime: Runtime) -> None:
    await websocket.accept()
    await runtime.sync_external_changes()
    runtime.states.flush()
    async with runtime.states.subscribe() as patches, runtime.bus.subscribe() as events:
        await websocket.send_text(HelloMessage(states=runtime.states.snapshots()).model_dump_json())

        async def forward_patches() -> None:
            while True:
                patch = await patches.get()
                message = (
                    HelloMessage(states=runtime.states.snapshots()) if patch is None else StateMessage(patch=patch)
                )
                await websocket.send_text(message.model_dump_json())

        async def forward_events() -> None:
            while True:
                envelope = await events.get()
                await websocket.send_text(EventMessage(event=envelope).model_dump_json())

        async with anyio.create_task_group() as group:

            async def receive() -> None:
                try:
                    while True:
                        raw = await websocket.receive()
                        if raw.get("type") == "websocket.disconnect":
                            group.cancel_scope.cancel()
                            return
                        text = raw.get("text")
                        if not isinstance(text, str):
                            await websocket.close(code=1003, reason="text JSON frames only")
                            group.cancel_scope.cancel()
                            return
                        try:
                            message = json.loads(text)
                        except json.JSONDecodeError:
                            await websocket.close(code=1003, reason="invalid JSON frame")
                            group.cancel_scope.cancel()
                            return
                        if isinstance(message, dict) and message.get("kind") == "resync":
                            await runtime.sync_external_changes()
                            runtime.states.flush()
                            hello = HelloMessage(states=runtime.states.snapshots())
                            await websocket.send_text(hello.model_dump_json())
                except WebSocketDisconnect:
                    group.cancel_scope.cancel()

            group.start_soon(forward_patches)
            group.start_soon(forward_events)
            group.start_soon(receive)


def _spa(static_dir: Path) -> Callable[[str], Awaitable[FileResponse]]:
    root = static_dir.resolve()
    index = root / "index.html"

    async def serve(path: str) -> FileResponse:
        clean = path.strip("/")
        if clean == "api" or clean.startswith("api/") or clean in {"docs", "redoc", "openapi.json"}:
            raise HTTPException(status_code=404)
        candidate = (root / path).resolve()
        if path and candidate.is_file() and root in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(index)

    return serve


def create_app(
    runtime: Runtime,
    *,
    static_dir: Path | None = None,
    allowed_hosts: Iterable[str] = LOOPBACK_HOSTS,
    trusted_proxies: Iterable[str] = (),
    allow_local_operator: bool = True,
    enroll_rate_limit: int = 10,
) -> FastAPI:
    """Create the FastAPI application from a registered Runtime."""
    ready = asyncio.Event()
    worker_access = WorkerAccessManager(runtime)
    proxy_set = frozenset(parse_host_name(ip) for ip in trusted_proxies)
    enroll_limiter = _SlidingWindowRateLimiter(max_requests=enroll_rate_limit, window_s=60.0)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            await runtime.start()
            ready.set()
            yield
        finally:
            ready.clear()
            await worker_access.close()
            await runtime.stop()

    # Disable unauthenticated /docs, /redoc, and /openapi.json routes; CLI exports OpenAPI offline.
    app = FastAPI(
        title="homelab-fleet",
        version="1",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    # Starlette executes middlewares LIFO (last registered is outermost):
    # TrustedHost -> OriginGuard -> authenticate_service_routes -> _BodySizeLimitMiddleware -> router.
    app.add_middleware(_BodySizeLimitMiddleware)

    @app.middleware("http")
    async def authenticate_service_routes(
        request: Request,
        call_next: Callable[[Request], Awaitable[Any]],
    ) -> Any:
        # Enforce HTTP identity and enrollment rate limits before FastAPI parses JSON request bodies.
        path = request.url.path
        if path == "/api/enroll" and request.method.upper() == "POST":
            raw_peer = request.client.host if request.client else None
            peer = resolve_enroll_client_key(request.headers, raw_peer, proxy_set)
            allowed, audit_denial = enroll_limiter.check(peer)
            if not allowed:
                if audit_denial:
                    await runtime.record_audit(
                        actor=f"peer:{peer}",
                        channel="enroll",
                        tier="enroll",
                        action="profiles.enroll",
                        summary=f"Rate-limited enrollment attempt from {peer}",
                        outcome="denied:429",
                    )
                return JSONResponse(status_code=429, content={"detail": "too many enrollment attempts; retry later"})
        if path in {"/api/services", "/metrics"} or path.startswith("/api/services/"):
            client_host = request.client.host if request.client else None
            try:
                request.state.identity = resolve_http_identity(
                    request.headers, client_host, proxy_set, allow_local_operator=allow_local_operator
                )
            except ActionError as error:
                return JSONResponse(status_code=error.status, content={"detail": scrub_secrets_in_text(error.message)})
        return await call_next(request)

    restrict_access(app, allowed_hosts, trusted_proxies=proxy_set)

    @app.exception_handler(ActionError)
    async def action_error(_request: Request, error: ActionError) -> JSONResponse:
        return JSONResponse(status_code=error.status, content={"detail": scrub_secrets_in_text(error.message)})

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, error: RequestValidationError) -> JSONResponse:
        sanitized: list[dict[str, Any]] = []
        for item in error.errors():
            clean_loc = [scrub_loc_segment(part) for part in item.get("loc", ())]
            sanitized.append(
                {
                    "type": item.get("type", "value_error"),
                    "loc": clean_loc,
                    "msg": scrub_secrets_in_text(str(item.get("msg", "validation error"))),
                }
            )
        return JSONResponse(status_code=422, content={"detail": sanitized})

    @app.get("/api/health", operation_id="health")
    async def health() -> Health:
        if not ready.is_set():
            raise HTTPException(status_code=503, detail="starting")
        return Health(services=len(runtime.services))

    @app.get("/metrics", include_in_schema=False)
    async def prometheus_metrics(http_request: Request) -> PlainTextResponse:
        client_host = http_request.client.host if http_request.client else None
        resolve_http_identity(http_request.headers, client_host, proxy_set, allow_local_operator=allow_local_operator)
        if not ready.is_set():
            raise HTTPException(status_code=503, detail="starting")
        inv = runtime.services.get("inventory")
        topo = runtime.services.get("topology")
        active_node_ids: set[str] | None = None
        if isinstance(topo, TopologyService):
            await topo.reload_from_db()
            active_node_ids = {node.id for node in topo.committed.nodes}
            if isinstance(inv, InventoryService):
                active_node_ids.add(inv.config.local_host_node_id)
        slowest_s = max(300.0, float(inv.config.poll_interval_s) * 10.0) if isinstance(inv, InventoryService) else 300.0
        max_age_s = min(DEFAULT_RETENTION_S, max(600.0, 3.0 * slowest_s))
        db_samples = await runtime.metrics_db.latest_samples(max_age_s=max_age_s)
        db_static = await runtime.metrics_db.latest_static_gauges(max_age_s=max_age_s)
        mem_static = (
            inv.fresh_static_prometheus_samples(max_age_s=max_age_s) if isinstance(inv, InventoryService) else []
        )
        if active_node_ids is not None:
            db_samples = [s for s in db_samples if s.metric not in STATIC_SPEC_METRICS or s.node_id in active_node_ids]
            db_static = [s for s in db_static if s.node_id in active_node_ids]
            mem_static = [s for s in mem_static if s.node_id in active_node_ids]
        samples = merge_latest_samples(db_samples, db_static, mem_static)
        return PlainTextResponse(
            format_prometheus_text(samples),
            media_type="text/plain; version=0.0.4; charset=utf-8",
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/api/enroll", response_model=EnrollmentRedeemResult, operation_id="enroll_node", tags=["profiles"])
    async def enroll_node(http_request: Request, request: RedeemEnrollmentInput) -> EnrollmentRedeemResult:
        """Token-authenticated bootstrap endpoint for booting nodes redeeming USB enrollment tickets."""
        raw_peer = http_request.client.host if http_request.client else None
        peer = resolve_enroll_client_key(http_request.headers, raw_peer, proxy_set)
        profiles_service = runtime.services.get("profiles")
        if not isinstance(profiles_service, ProfilesService):
            raise ActionError("profiles service unavailable", status=503)
        try:
            result = await profiles_service.redeem_enrollment_token(request)
        except ActionError as error:
            await runtime.record_audit(
                actor=f"node:{request.node_id}",
                channel="enroll",
                tier="enroll",
                action="profiles.enroll",
                summary=f"Enrollment failed for {request.node_id} from {peer}",
                outcome=f"denied:{error.status}" if error.status == 403 else f"error:{error.status}",
            )
            raise
        await runtime.record_audit(
            actor=f"node:{request.node_id}",
            channel="enroll",
            tier="enroll",
            action="profiles.enroll",
            summary=f"Redeemed enrollment token {result.token_id} for {request.node_id}",
            outcome="ok",
        )
        return result

    @app.get("/api/services", operation_id="list_services")
    async def list_services(http_request: Request) -> list[ServiceDescriptor]:
        client_host = http_request.client.host if http_request.client else None
        resolve_http_identity(http_request.headers, client_host, proxy_set, allow_local_operator=allow_local_operator)
        return [describe(service) for service in runtime.services.values()]

    @app.websocket("/api/events")
    async def events(websocket: WebSocket) -> None:
        client_host = websocket.client.host if websocket.client else None
        try:
            resolve_http_identity(websocket.headers, client_host, proxy_set, allow_local_operator=allow_local_operator)
        except ActionError:
            await websocket.close(code=1008)
            return
        try:
            await _stream(websocket, runtime)
        except* WebSocketDisconnect as disconnected:
            del disconnected

    router = APIRouter()
    mount_worker_access(router, worker_access, proxy_set)
    for service in runtime.services.values():
        _mount_service(router, service, proxy_set, allow_local_operator=allow_local_operator)
    app.include_router(router)

    if static_dir is not None and (static_dir / "index.html").is_file():
        assets = static_dir / "assets"
        if assets.is_dir():
            app.mount("/assets", StaticFiles(directory=assets), name="assets")
        app.add_api_route("/{path:path}", _spa(static_dir), methods=["GET"], include_in_schema=False)

    def openapi() -> dict[str, Any]:
        if app.openapi_schema is None:
            document = get_openapi(title=app.title, version=app.version, routes=app.routes)
            _keys, extra = models_json_schema(
                [(model, "serialization") for model in STREAM_MODELS],
                ref_template="#/components/schemas/{model}",
            )
            document.setdefault("components", {}).setdefault("schemas", {}).update(extra.get("$defs", {}))
            require_output_fields(document, extra_outputs=[model.__name__ for model in STREAM_MODELS])
            app.openapi_schema = document
        return app.openapi_schema

    app.openapi = openapi  # type: ignore[method-assign]
    return app
