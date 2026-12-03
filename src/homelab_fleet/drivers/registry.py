"""Live driver registry factory wiring every Phase 2 hardware and control-plane driver."""

from __future__ import annotations

from homelab_fleet.drivers.brain import AppServiceDriver, AutheliaDriver, CaddyDriver, WireGuardDriver
from homelab_fleet.drivers.cloudflare import CloudflareDriver
from homelab_fleet.drivers.ipmi import IpmiBmcDriver
from homelab_fleet.drivers.pihole import PiholeDriver
from homelab_fleet.drivers.prometheus import PrometheusDriver
from homelab_fleet.drivers.protocol import LiveDriverRegistry
from homelab_fleet.drivers.truenas import TrueNasDriver
from homelab_fleet.drivers.unifi import UniFiSwitchDriver


def default_live_driver_registry() -> LiveDriverRegistry:
    """Return the default live driver registry covering the spine, blades, switch, Cloudflare, apps, and monitoring."""
    return LiveDriverRegistry(
        (
            PiholeDriver(),
            TrueNasDriver(),
            IpmiBmcDriver(),
            UniFiSwitchDriver(),
            CaddyDriver(),
            AutheliaDriver(),
            WireGuardDriver(),
            AppServiceDriver(),
            CloudflareDriver(),
            PrometheusDriver(),
        )
    )
