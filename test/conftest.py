"""Hermetic pytest fixtures isolating unit tests from live workstation listeners."""

from __future__ import annotations

from types import SimpleNamespace

import psutil
import pytest

_STUB_LISTEN_CONNS = (SimpleNamespace(status=psutil.CONN_LISTEN, laddr=SimpleNamespace(port=22)),)


@pytest.fixture(autouse=True)
def _isolate_host_listening_ports(monkeypatch: pytest.MonkeyPatch) -> None:
    """Return a deterministic stub listener (port 22) so live host services (e.g. :8000) never leak into tests."""
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": list(_STUB_LISTEN_CONNS))
