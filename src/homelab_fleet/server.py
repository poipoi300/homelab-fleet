"""Application assembly: wire all services into a Runtime and create the ASGI app."""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path

from fastapi import FastAPI

from homelab_fleet.api.access import LOOPBACK_HOSTS
from homelab_fleet.api.app import create_app
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.runtime import Runtime
from homelab_fleet.drivers.protocol import DriverContext, LiveDriverRegistry
from homelab_fleet.drivers.registry import default_live_driver_registry
from homelab_fleet.services.audit import AuditService
from homelab_fleet.services.capabilities import CapabilitiesService
from homelab_fleet.services.dashboard import DashboardService
from homelab_fleet.services.drivers import DriversService
from homelab_fleet.services.inventory import InventoryService
from homelab_fleet.services.monitoring import MonitoringService
from homelab_fleet.services.planner import PlannerService
from homelab_fleet.services.profiles import ProfilesService
from homelab_fleet.services.rack import RackService
from homelab_fleet.services.topology import TopologyService


def build_runtime(
    paths: DataPaths | None = None,
    *,
    driver_registry: LiveDriverRegistry | None = None,
    driver_context: DriverContext | None = None,
    enable_background_sampler: bool = False,
) -> Runtime:
    """Assemble the full set of self-describing services without opening I/O yet."""
    runtime = Runtime(paths or DataPaths.default())
    registry = driver_registry if driver_registry is not None else default_live_driver_registry()
    ctx = driver_context if driver_context is not None else DriverContext()
    topology = TopologyService(runtime)
    rack = RackService(runtime, topology)
    inventory = InventoryService(
        runtime,
        topology,
        driver_registry=registry,
        driver_context=ctx,
        enable_background_sampler=enable_background_sampler,
    )
    profiles = ProfilesService(runtime, topology)
    planner = PlannerService(
        runtime,
        topology,
        profiles,
        inventory=inventory,
        driver_registry=registry,
        driver_context=ctx,
    )
    dashboard = DashboardService(runtime, topology, inventory, profiles, planner=planner)
    capabilities = CapabilitiesService(
        runtime,
        topology,
        inventory,
        planner,
        user_bus_override=ctx.user_bus_available,
    )
    monitoring = MonitoringService(runtime, topology, inventory)
    drivers = DriversService(runtime)
    audit = AuditService(runtime)
    runtime.register(
        [topology, rack, dashboard, capabilities, monitoring, profiles, planner, inventory, drivers, audit]
    )
    return runtime


STATIC_DIR_ENV = "HOMELAB_FLEET_STATIC_DIR"


def default_static_dir() -> Path | None:
    """Locate the built WebUI dist directory via `HOMELAB_FLEET_STATIC_DIR`, repo checkout, or CWD."""
    override = os.environ.get(STATIC_DIR_ENV)
    if override:
        candidate = Path(override).expanduser().resolve()
        return candidate if (candidate / "index.html").is_file() else None
    for base in (Path(__file__).resolve().parents[2], Path.cwd()):
        candidate = base / "web" / "dist"
        if (candidate / "index.html").is_file():
            return candidate
    return None


def build_app(
    *,
    paths: DataPaths | None = None,
    static_dir: Path | None = None,
    allowed_hosts: Iterable[str] = LOOPBACK_HOSTS,
    trusted_proxies: Iterable[str] = (),
    allow_local_operator: bool = True,
    enable_background_sampler: bool = False,
) -> FastAPI:
    """Construct the FastAPI app ready for uvicorn or OpenAPI export."""
    runtime = build_runtime(paths, enable_background_sampler=enable_background_sampler)
    return create_app(
        runtime,
        static_dir=static_dir if static_dir is not None else default_static_dir(),
        allowed_hosts=allowed_hosts,
        trusted_proxies=trusted_proxies,
        allow_local_operator=allow_local_operator,
    )
