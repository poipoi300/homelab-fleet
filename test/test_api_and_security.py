"""FastAPI HTTP/WS endpoints, OriginGuard, trusted-proxy auth, /api/enroll, and 422 secret scrubbing."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.datastructures import Headers

from homelab_fleet.api.access import (
    is_loopback_peer,
    origin_host,
    parse_host_name,
    resolve_actor,
    resolve_enroll_client_key,
    resolve_http_identity,
)
from homelab_fleet.api.app import _SlidingWindowRateLimiter
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.service import ActionError
from homelab_fleet.server import build_app, build_runtime
from homelab_fleet.services.profiles import (
    ProfilesService,
)
from homelab_fleet.services.topology import (
    TopologyService,
)

DUMMY_SHA = "b" * 64
DUMMY_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForIntegrationTests operator@test"
DUMMY_WG_PUBKEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="


def test_access_helpers_enforce_fail_closed_trusted_proxies_and_no_testclient_bypass() -> None:
    assert parse_host_name("[::1]") == "::1"
    assert parse_host_name("::ffff:127.0.0.1") == "127.0.0.1"
    assert parse_host_name("Fleet.Home.Arpa") == "fleet.home.arpa"
    with pytest.raises(ValueError):
        parse_host_name("*.home.arpa")
    assert origin_host("http://127.0.0.1:5180") == "127.0.0.1"
    assert origin_host("null") is None
    assert is_loopback_peer("127.0.0.1") is True
    assert is_loopback_peer("testclient") is False

    # Bounded rate limiter never evicts actively blocked buckets when decoy peers flood max_keys
    limiter = _SlidingWindowRateLimiter(max_requests=1, window_s=10.0, max_keys=2)
    assert limiter.check("peer-a", now=0.0) == (True, False)
    assert limiter.check("peer-a", now=1.0) == (False, True)
    assert limiter.check("peer-a", now=2.0) == (False, False)
    assert limiter.check("peer-b", now=2.0) == (True, False)
    # Decoy peer-c at t=3.0 cannot evict actively blocked peer-a (all buckets blocked -> fail closed)
    assert limiter.check("peer-c", now=3.0) == (False, False)
    assert limiter.check("peer-a", now=3.5) == (False, False)
    # Once window expires, stale buckets are evicted cleanly
    assert limiter.check("peer-c", now=20.0) == (True, False)
    assert limiter.check("peer-d", now=21.0) == (True, False)

    # Duplicate Remote-User headers rejected fail-closed (401), multiple Remote-Groups headers combined
    dup_user_headers = Headers(raw=[(b"remote-user", b"alice"), (b"remote-user", b"admin")])
    with pytest.raises(ActionError) as dup_user_err:
        resolve_http_identity(dup_user_headers, "192.168.2.2", frozenset({"192.168.2.2"}))
    assert dup_user_err.value.status == 401
    multi_group_headers = Headers(
        raw=[(b"remote-user", b"operator"), (b"remote-groups", b"users"), (b"remote-groups", b"admins")]
    )
    with pytest.raises(ActionError) as dup_group_err:
        resolve_http_identity(multi_group_headers, "192.168.2.2", frozenset({"192.168.2.2"}))
    assert dup_group_err.value.status == 401

    # Trusted-proxy X-Forwarded-For extracts rightmost untrusted client IP and normalizes IPv6 to /64
    xff_headers = Headers({"x-forwarded-for": "203.0.113.5, 192.168.2.6, 127.0.0.1"})
    assert resolve_enroll_client_key(xff_headers, "127.0.0.1", frozenset({"127.0.0.1"})) == "192.168.2.6"
    assert resolve_enroll_client_key(xff_headers, "::ffff:192.168.2.7", frozenset({"127.0.0.1"})) == "192.168.2.7"
    v6_a = resolve_enroll_client_key(
        Headers({"x-forwarded-for": "2001:db8:abcd:1::1"}), "127.0.0.1", frozenset({"127.0.0.1"})
    )
    v6_b = resolve_enroll_client_key(
        Headers({"x-forwarded-for": "2001:db8:abcd:1::9999"}), "127.0.0.1", frozenset({"127.0.0.1"})
    )
    assert v6_a == v6_b == "2001:db8:abcd:1::/64"

    # Non-blocked bucket eviction when max_keys is full while another peer is blocked
    lim2 = _SlidingWindowRateLimiter(max_requests=2, window_s=60.0, max_keys=2)
    assert lim2.check("attacker", now=1.0) == (True, False)
    assert lim2.check("attacker", now=1.1) == (True, False)
    assert lim2.check("attacker", now=1.2) == (False, True)
    assert lim2.check("normal-1", now=1.3) == (True, False)
    assert lim2.check("normal-2", now=1.4) == (True, False)
    assert lim2.check("attacker", now=1.5) == (False, False)

    headers = Headers({"remote-user": "operator"})
    assert resolve_actor(headers, "192.168.2.2", frozenset({"192.168.2.2"})) == "operator"
    assert resolve_actor(headers, "192.168.2.99", frozenset({"192.168.2.2"})) == "local"

    # Fail-closed Remote-Groups mapping: missing or unknown group -> read_only!
    assert resolve_http_identity(Headers({}), "127.0.0.1", frozenset()) == ("local", "full_operator")
    assert resolve_http_identity(
        Headers({"remote-user": "operator", "remote-groups": "admins"}), "192.168.2.2", frozenset({"192.168.2.2"})
    ) == ("operator", "full_operator")
    assert resolve_http_identity(
        Headers({"remote-user": "ops", "remote-groups": "fleet-operator"}), "192.168.2.2", frozenset({"192.168.2.2"})
    ) == ("ops", "full_operator")
    assert resolve_http_identity(
        Headers({"remote-user": "toggler", "remote-groups": "fleet-apply-safe"}),
        "192.168.2.2",
        frozenset({"192.168.2.2"}),
    ) == ("toggler", "apply_safe")
    assert resolve_http_identity(
        Headers({"remote-user": "planner", "remote-groups": "fleet-planner"}),
        "192.168.2.2",
        frozenset({"192.168.2.2"}),
    ) == ("planner", "plan_only")
    assert resolve_http_identity(
        Headers({"remote-user": "family", "remote-groups": "users"}),
        "192.168.2.2",
        frozenset({"192.168.2.2"}),
    ) == ("family", "read_only")
    assert resolve_http_identity(
        Headers({"remote-user": "nogroups"}),
        "192.168.2.2",
        frozenset({"192.168.2.2"}),
    ) == ("nogroups", "read_only")
    # Same-host loopback proxy (--trusted-proxy 127.0.0.1) blocks ALL loopback aliases without Remote-User!
    for loopback_peer in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "127.0.0.2"):
        with pytest.raises(ActionError) as same_host_no_user:
            resolve_http_identity(Headers({}), loopback_peer, frozenset({"127.0.0.1"}))
        assert same_host_no_user.value.status == 401
    with pytest.raises(ActionError) as untrusted_peer:
        resolve_http_identity(Headers({"remote-user": "spoof"}), "192.168.2.99", frozenset({"192.168.2.2"}))
    assert untrusted_peer.value.status == 403


def test_fastapi_http_websocket_spa_enroll_and_origin_guard(tmp_path: Path) -> None:
    static_dir = tmp_path / "dist"
    (static_dir / "assets").mkdir(parents=True)
    (static_dir / "index.html").write_text("<!doctype html><html><body>fleet</body></html>", encoding="utf-8")
    (static_dir / "assets" / "app.js").write_text("console.log('ok');", encoding="utf-8")

    app = build_app(
        paths=DataPaths(tmp_path / "data"),
        static_dir=static_dir,
        allowed_hosts=("127.0.0.1", "localhost", "192.168.2.2"),
    )
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        assert client.get("/api/health").json() == {"status": "ok", "services": 10}

        assert "fleet" in client.get("/").text
        assert "console.log" in client.get("/assets/app.js").text
        assert client.get("/api/nonexistent").status_code == 404

        forbidden = client.get("/api/services", headers={"Origin": "https://evil.example"})
        assert forbidden.status_code == 403
        # Cross-port localhost Origin (e.g. ComfyUI :8188 against :8780) is blocked on HTTP and WS!
        cross_port = client.get("/api/services", headers={"Origin": "http://localhost:8188"})
        assert cross_port.status_code == 403

        descriptors = client.get("/api/services").json()
        service_ids = {desc["id"] for desc in descriptors}
        assert {
            "dashboard",
            "capabilities",
            "monitoring",
            "topology",
            "rack",
            "profiles",
            "planner",
            "inventory",
            "drivers",
            "audit",
        } == service_ids

        # Config GET/PUT round-trip + audit trail
        cfg = client.get("/api/services/dashboard/config").json()
        assert cfg["show_planned_cards"] is True
        updated_cfg = client.put("/api/services/dashboard/config", json={**cfg, "show_planned_cards": False})
        assert updated_cfg.status_code == 200
        audit_state = client.get("/api/services/audit/state").json()["state"]
        assert any(entry["action"] == "dashboard.update-config" for entry in audit_state["recent"])

        # Dashboard cards & controllable toggle
        dash_state = client.get("/api/services/dashboard/state").json()["state"]
        assert dash_state["total_count"] >= 5
        toggled = client.post(
            "/api/services/dashboard/actions/toggle-service",
            json={"node_id": "forge-dashboard-app", "enabled": False},
        )
        assert toggled.status_code == 200
        assert toggled.json()["enabled"] is False
        assert toggled.json()["status"] == "stopped"

        denied = client.post(
            "/api/services/dashboard/actions/toggle-service",
            json={"node_id": "bitwarden-app", "enabled": False},
        )
        assert denied.status_code == 403

        # Invalid ProfilesConfig.hub_url is rejected at PUT /config (HTTP 422, never deferred HTTP 500)
        bad_prof_cfg = client.put(
            "/api/services/profiles/config",
            json={"hub_url": "http://192.168.2.2:8780", "hub_cert_sha256": "0" * 64, "enrollment_ttl_s": 3600},
        )
        assert bad_prof_cfg.status_code == 422

        # Deleting a referenced host returns HTTP 422 + audit row (never HTTP 500!)
        assert (
            client.post(
                "/api/services/topology/actions/create-draft",
                json={"draft_id": "del-ref", "title": "Delete referenced host", "source": "ui"},
            ).status_code
            == 200
        )
        del_host = client.post(
            "/api/services/topology/actions/delete-node",
            json={"draft_id": "del-ref", "node_id": "brain-1"},
        )
        assert del_host.status_code == 422

        # Placeholder all-zero hub_cert_sha256 is allowed for preview-usb-bundle (200) but refused on HTTPS build (422)
        preview_resp = client.post(
            "/api/services/profiles/actions/preview-usb-bundle",
            json={
                "node_id": "truenas-r1-c2",
                "bundle": {"ssh_authorized_keys": [DUMMY_PUBKEY], "arcus_sha256": DUMMY_SHA},
            },
        )
        assert preview_resp.status_code == 200
        placeholder_build = client.post(
            "/api/services/profiles/actions/build-usb-bundle",
            json={
                "node_id": "truenas-r1-c2",
                "bundle": {"ssh_authorized_keys": [DUMMY_PUBKEY], "arcus_sha256": DUMMY_SHA},
            },
        )
        assert placeholder_build.status_code == 422

        # Configure real hub TLS pin, mint a real USB bundle, then redeem from a non-loopback node via POST /api/enroll
        set_pin = client.put(
            "/api/services/profiles/config",
            json={"hub_url": "https://fleet.home.arpa", "hub_cert_sha256": DUMMY_SHA, "enrollment_ttl_s": 86400},
        )
        assert set_pin.status_code == 200
        bundle_resp = client.post(
            "/api/services/profiles/actions/build-usb-bundle",
            json={
                "node_id": "truenas-r1-c2",
                "bundle": {"ssh_authorized_keys": [DUMMY_PUBKEY], "arcus_sha256": DUMMY_SHA},
            },
        )
        assert bundle_resp.status_code == 200
        ticket_data = json.loads(bundle_resp.json()["files"]["enrollment.json"])

        with client.websocket_connect("/api/events", headers={"host": "127.0.0.1:8780"}) as ws:
            hello = ws.receive_json()
            assert hello["kind"] == "hello"
            res = client.post(
                "/api/services/dashboard/actions/toggle-service",
                json={"node_id": "forge-dashboard-app", "enabled": True},
            )
            assert res.status_code == 200
            ws.send_json({"kind": "resync"})
            seen_kinds: set[str] = set()
            for _ in range(10):
                frame = ws.receive_json()
                seen_kinds.add(frame["kind"])
                if "hello" in seen_kinds and ("state" in seen_kinds or "event" in seen_kinds):
                    break
            assert "hello" in seen_kinds

    # Non-loopback booting node (192.168.2.6) cannot read /api/services (403) but CAN enroll via POST /api/enroll!
    with TestClient(app, base_url="http://192.168.2.2:8780", client=("192.168.2.6", 55000)) as boot_client:
        assert boot_client.get("/api/services").status_code == 403
        enroll_ok = boot_client.post(
            "/api/enroll",
            json={
                "node_id": "truenas-r1-c2",
                "one_time_token": ticket_data["one_time_token"],
                "wireguard_public_key": DUMMY_WG_PUBKEY,
            },
        )
        assert enroll_ok.status_code == 200
        body = enroll_ok.json()
        assert body["token_id"] == ticket_data["token_id"]
        assert body["wireguard_public_key_stored"] is True
        # Replay is immediately blocked (403)
        replay = boot_client.post(
            "/api/enroll",
            json={
                "node_id": "truenas-r1-c2",
                "one_time_token": ticket_data["one_time_token"],
            },
        )
        assert replay.status_code == 403
        # Rate limiter triggers HTTP 429 on excessive probes
        statuses = [
            boot_client.post(
                "/api/enroll",
                json={"node_id": "truenas-r1-c2", "one_time_token": "x" * 24},
            ).status_code
            for _ in range(12)
        ]
        assert 429 in statuses


def test_caddy_https_sso_origin_guard_and_ws_error_handling(tmp_path: Path) -> None:
    import uvicorn
    from starlette.websockets import WebSocketDisconnect

    same_host_app = build_app(
        paths=DataPaths(tmp_path / "sso-loopback"),
        allowed_hosts=("127.0.0.1", "localhost", "fleet.home.arpa"),
        trusted_proxies=("127.0.0.1",),
    )
    # Verify uvicorn Config with proxy_headers=False leaves ASGI app unwrapped so peer IP is never overwritten
    cfg = uvicorn.Config(same_host_app, host="127.0.0.1", port=8780, proxy_headers=False)
    cfg.load()
    assert cfg.loaded_app is same_host_app
    # FastAPI app.openapi() still works for CLI export while live HTTP docs/schema routes are disabled (404)
    assert same_host_app.openapi()["info"]["title"] == "homelab-fleet"

    sso_headers = {
        "Host": "fleet.home.arpa",
        "Origin": "https://fleet.home.arpa",
        "X-Forwarded-Proto": "https",
        "X-Forwarded-For": "192.168.2.50",
        "Remote-User": "operator",
        "Remote-Groups": "admins",
    }
    with TestClient(same_host_app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 51000)) as client:
        for disabled_path in ("/docs", "/redoc", "/openapi.json"):
            assert client.get(disabled_path, headers=sso_headers).status_code == 404
        assert client.get("/api/services", headers=sso_headers).status_code == 200
        created = client.post(
            "/api/services/topology/actions/create-draft",
            headers=sso_headers,
            json={"draft_id": "caddy-sso-draft", "title": "Via Caddy HTTPS", "source": "ui"},
        )
        assert created.status_code == 200
        # Scheme/port downgrade Origin (http port 80 vs https port 443) and malformed X-Forwarded-Host are rejected
        bad_origin = client.post(
            "/api/services/topology/actions/create-draft",
            headers={**sso_headers, "Origin": "http://fleet.home.arpa"},
            json={"draft_id": "bad-origin", "title": "Downgraded", "source": "ui"},
        )
        assert bad_origin.status_code == 403
        bad_xfh = client.get(
            "/api/services",
            headers={**sso_headers, "X-Forwarded-Host": "fleet.home.arpa:notaport"},
        )
        assert bad_xfh.status_code == 403
        # Forbidden WebSocket origin closes cleanly with code 1008 without ASGI server error
        with (
            pytest.raises(WebSocketDisconnect) as ws_err,
            client.websocket_connect("/api/events", headers={**sso_headers, "Origin": "https://evil.example"}) as ws,
        ):
            ws.receive_json()
        assert ws_err.value.code == 1008
        # Origin with userinfo or non-empty path is rejected fail-closed (403)
        assert (
            client.get("/api/services", headers={**sso_headers, "Origin": "https://evil@fleet.home.arpa"}).status_code
            == 403
        )
        assert (
            client.get("/api/services", headers={**sso_headers, "Origin": "https://fleet.home.arpa/path"}).status_code
            == 403
        )
        # Non-JSON and binary WebSocket frames close cleanly with 1003 without crashing server task group
        with client.websocket_connect("/api/events", headers=sso_headers) as ws:
            assert ws.receive_json()["kind"] == "hello"
            ws.send_text("{not-json")
            with pytest.raises(WebSocketDisconnect) as bad_json_ws:
                ws.receive_json()
            assert bad_json_ws.value.code == 1003
        with client.websocket_connect("/api/events", headers=sso_headers) as ws:
            assert ws.receive_json()["kind"] == "hello"
            ws.send_bytes(b"\x00\x01\x02")
            with pytest.raises(WebSocketDisconnect) as bin_ws:
                ws.receive_json()
            assert bin_ws.value.code == 1003
        # Same-process PUT /config emits service.config_reloaded event over live WS
        with client.websocket_connect("/api/events", headers=sso_headers) as ws:
            assert ws.receive_json()["kind"] == "hello"
            cur_cfg = client.get("/api/services/dashboard/config", headers=sso_headers).json()
            assert (
                client.put(
                    "/api/services/dashboard/config",
                    headers=sso_headers,
                    json={**cur_cfg, "show_planned_cards": not cur_cfg["show_planned_cards"]},
                ).status_code
                == 200
            )
            reloaded_seen = False
            for _ in range(5):
                frame = ws.receive_json()
                if frame.get("kind") == "event" and frame["event"]["type"] == "service.config_reloaded":
                    reloaded_seen = True
                    break
            assert reloaded_seen is True

    # --no-local-operator (allow_local_operator=False) rejects direct loopback while allowing trusted proxy
    no_local_app = build_app(
        paths=DataPaths(tmp_path / "sso-no-local"),
        allowed_hosts=("127.0.0.1", "localhost", "fleet.home.arpa"),
        trusted_proxies=("172.18.0.5",),
        allow_local_operator=False,
    )
    with TestClient(no_local_app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 51500)) as local_denied:
        assert local_denied.get("/api/services").status_code == 403
    with TestClient(no_local_app, base_url="http://172.18.0.1:8780", client=("172.18.0.5", 51501)) as proxy_ok:
        assert proxy_ok.get("/api/services", headers=sso_headers).status_code == 200

    docker_caddy_app = build_app(
        paths=DataPaths(tmp_path / "sso-docker"),
        allowed_hosts=("127.0.0.1", "localhost", "fleet.home.arpa"),
        trusted_proxies=("172.18.0.5",),
    )
    with TestClient(docker_caddy_app, base_url="http://172.18.0.1:8780", client=("172.18.0.5", 52000)) as dclient:
        assert dclient.get("/api/services", headers=sso_headers).status_code == 200
        # Custom external HTTPS port via X-Forwarded-Port is honored only from trusted proxy
        assert (
            dclient.get(
                "/api/services",
                headers={
                    **sso_headers,
                    "Origin": "https://fleet.home.arpa:8443",
                    "X-Forwarded-Port": "8443",
                },
            ).status_code
            == 200
        )
    # Untrusted peer spoofing X-Forwarded-Proto: https cannot bypass OriginGuard scheme/port check
    with TestClient(docker_caddy_app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 52001)) as spoof_client:
        spoofed = spoof_client.get(
            "/api/services",
            headers={
                "Host": "fleet.home.arpa",
                "Origin": "https://fleet.home.arpa",
                "X-Forwarded-Proto": "https",
            },
        )
        assert spoofed.status_code == 403


def test_api_origin_guard_422_redaction_wg_uniqueness_and_decommission_revoke(tmp_path: Path) -> None:
    import hashlib

    from pydantic import JsonValue
    from starlette.websockets import WebSocketDisconnect

    from homelab_fleet.core.db import EnrollmentError
    from homelab_fleet.services.profiles import RedeemEnrollmentInput

    app_data = tmp_path / "api-r11"
    app = build_app(paths=DataPaths(app_data), allowed_hosts=["127.0.0.1", "localhost"], trusted_proxies=["127.0.0.1"])
    ts_key = "tskey-auth-kQ9xYz1CNTRL-AbCdEfGhIjKlMnOpQrSt"
    fullwidth_pw = "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44"
    proxied_headers = {"Remote-User": "operator", "Remote-Groups": "admins"}
    bundle_req: dict[str, JsonValue] = {
        "ssh_authorized_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKeyForHomelabFleetOnly operator@box"],
        "arcus_sha256": "a" * 64,
    }

    with TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000)) as client:
        for bad_xfh in (
            "127.0.0.1:80/evil",
            "attacker@127.0.0.1:80",
            "127.0.0.1/evil",
            "127.0.0.1:",
            "127.0.0.1:99999",
        ):
            r_xfh = client.get(
                "/api/services",
                headers={**proxied_headers, "Origin": "http://127.0.0.1", "X-Forwarded-Host": bad_xfh},
            )
            assert r_xfh.status_code == 403, f"expected 403 for XFH={bad_xfh!r}, got {r_xfh.status_code}"
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect(
                "/api/events",
                headers={**proxied_headers, "Origin": "http://127.0.0.1", "X-Forwarded-Host": "127.0.0.1:80/evil"},
            ),
        ):
            pass

        r_cd = client.post(
            "/api/services/topology/actions/create-draft",
            headers=proxied_headers,
            json={"draft_id": "leak-r11", "title": "Leak test"},
        )
        assert r_cd.status_code == 200
        topo_state = client.get("/api/services/topology/state", headers=proxied_headers).json()["state"]
        bw_node = next(n for n in topo_state["committed"]["nodes"] if n["id"] == "bitwarden-app")
        bad_node = dict(bw_node)
        bad_node["overrides"] = {fullwidth_pw: "SuperHunter2Secret", "tailscale_authkey": ts_key}
        r_leak = client.post(
            "/api/services/topology/actions/upsert-node",
            headers=proxied_headers,
            json={"draft_id": "leak-r11", "node": bad_node},
        )
        assert r_leak.status_code == 422
        assert "SuperHunter2Secret" not in r_leak.text
        assert ts_key not in r_leak.text

        r_cfg = client.put(
            "/api/services/profiles/config",
            headers=proxied_headers,
            json={
                "hub_url": "https://192.168.2.2:8443",
                "hub_cert_sha256": "b" * 64,
                "enrollment_ttl_s": 3600,
            },
        )
        assert r_cfg.status_code == 200
        b_c2 = client.post(
            "/api/services/profiles/actions/build-usb-bundle",
            headers=proxied_headers,
            json={"node_id": "truenas-r1-c2", "bundle": bundle_req},
        )
        assert b_c2.status_code == 200
        tok_c2 = json.loads(b_c2.json()["files"]["enrollment.json"])["one_time_token"]
        assert tok_c2.startswith("enr_tok_") and len(tok_c2.removeprefix("enr_tok_")) == 64

        b_r2c1 = client.post(
            "/api/services/profiles/actions/build-usb-bundle",
            headers=proxied_headers,
            json={"node_id": "truenas-r2-c1", "bundle": bundle_req},
        )
        assert b_r2c1.status_code == 200
        tok_r2c1 = json.loads(b_r2c1.json()["files"]["enrollment.json"])["one_time_token"]

        b_r2c2 = client.post(
            "/api/services/profiles/actions/build-usb-bundle",
            headers=proxied_headers,
            json={"node_id": "truenas-r2-c2", "bundle": bundle_req},
        )
        assert b_r2c2.status_code == 200
        tok_r2c2 = json.loads(b_r2c2.json()["files"]["enrollment.json"])["one_time_token"]

        shared_wg = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
        enr1 = client.post(
            "/api/enroll",
            json={"node_id": "truenas-r1-c2", "one_time_token": tok_c2, "wireguard_public_key": shared_wg},
        )
        assert enr1.status_code == 200
        enr_dup_wg = client.post(
            "/api/enroll",
            json={"node_id": "truenas-r2-c1", "one_time_token": tok_r2c1, "wireguard_public_key": shared_wg},
        )
        assert enr_dup_wg.status_code == 409

        client.post(
            "/api/services/topology/actions/create-draft",
            headers=proxied_headers,
            json={"draft_id": "decom-r2c2", "title": "Decommission r2-c2"},
        )
        blade_r2c2 = next(n for n in topo_state["committed"]["nodes"] if n["id"] == "truenas-r2-c2")
        blade_r2c2_decom = dict(blade_r2c2, lifecycle="decommissioned")
        client.post(
            "/api/services/topology/actions/upsert-node",
            headers=proxied_headers,
            json={"draft_id": "decom-r2c2", "node": blade_r2c2_decom},
        )
        sim_decom = client.post(
            "/api/services/planner/actions/simulate",
            headers=proxied_headers,
            json={"draft_id": "decom-r2c2"},
        ).json()
        r_apply_decom = client.post(
            "/api/services/planner/actions/apply",
            headers=proxied_headers,
            json={"draft_id": "decom-r2c2", "expected_topology_hash": sim_decom["topology_hash"]},
        )
        assert r_apply_decom.status_code == 200
        enr_decom = client.post(
            "/api/enroll",
            json={
                "node_id": "truenas-r2-c2",
                "one_time_token": tok_r2c2,
                "wireguard_public_key": "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=",
            },
        )
        assert enr_decom.status_code in {403, 409}

    async def verify_unrevoked_decom_guard() -> None:
        rt = build_runtime(DataPaths(app_data))
        await rt.start()
        try:
            prof = rt.services["profiles"]
            assert isinstance(prof, ProfilesService)
            raw_tok = "direct-unrevoked-decom-token"
            tok_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
            await rt.db.execute(
                "INSERT INTO enrollment_tokens (token_id, node_id, token_hash, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?)",
                ("enr-direct-decom", "truenas-r2-c2", tok_hash, 1.0, 9999999999.0),
            )
            with pytest.raises(ActionError) as prof_decom_err:
                await prof.redeem_enrollment_token(
                    RedeemEnrollmentInput(node_id="truenas-r2-c2", one_time_token=raw_tok)
                )
            assert prof_decom_err.value.status == 409
            with pytest.raises(EnrollmentError) as db_decom_err:
                await rt.db.consume_enrollment_atomic(
                    token_hash=tok_hash,
                    node_id="truenas-r2-c2",
                    now=2.0,
                    wireguard_public_key=None,
                )
            assert db_decom_err.value.status == 409
        finally:
            await rt.stop()

    asyncio.run(verify_unrevoked_decom_guard())


def test_api_xfh_validation_auth_precedence_secretref_422_and_reset_seed_revoke(tmp_path: Path) -> None:
    import base64

    from pydantic import JsonValue

    app = build_app(
        paths=DataPaths(tmp_path / "api-r12"),
        allowed_hosts=["127.0.0.1", "localhost", "fleet.home.arpa"],
        trusted_proxies=["192.168.2.2"],
    )
    proxied_headers = {"Remote-User": "operator", "Remote-Groups": "admins", "X-Forwarded-Proto": "https"}
    bundle_req: dict[str, JsonValue] = {
        "ssh_authorized_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKeyForHomelabFleetOnly operator@box"],
        "arcus_sha256": "a" * 64,
    }

    with TestClient(app, base_url="http://127.0.0.1:8780", client=("192.168.2.2", 50000)) as client:
        for bad_xfh in (
            "evil.example:443",
            "evil.example",
            "not!a!host:443",
            "fleet.home.arpa, evil/bad",
            "fleet.home.arpa, ",
        ):
            r_bad = client.get(
                "/api/services",
                headers={**proxied_headers, "X-Forwarded-Host": bad_xfh, "Origin": "https://fleet.home.arpa"},
            )
            assert r_bad.status_code == 403, f"expected 403 for XFH={bad_xfh!r}, got {r_bad.status_code}"

        r_ok = client.get(
            "/api/services",
            headers={**proxied_headers, "X-Forwarded-Host": "fleet.home.arpa:443", "Origin": "https://fleet.home.arpa"},
        )
        assert r_ok.status_code == 200

        # Unauthenticated request with invalid body returns 401 BEFORE 422 body validation
        r_unauth_bad = client.post(
            "/api/services/topology/actions/upsert-node",
            json={"draft_id": "missing", "node": {"bad": True}},
        )
        assert r_unauth_bad.status_code == 401

        # HTTP 422 on raw string passed to SecretRef field (`api_secret`) omits raw secret
        r_cd = client.post(
            "/api/services/topology/actions/create-draft",
            headers=proxied_headers,
            json={"draft_id": "r12-sec", "title": "SecretRef 422"},
        )
        assert r_cd.status_code == 200
        topo_state = client.get("/api/services/topology/state", headers=proxied_headers).json()["state"]
        sw = dict(next(n for n in topo_state["committed"]["nodes"] if n["id"] == "unifi-sw-1"))
        sw_cfg = dict(sw["config"])
        sw_cfg["api_secret"] = "Tr0ub4dor&3-unifi-admin"
        sw["config"] = sw_cfg
        r_422 = client.post(
            "/api/services/topology/actions/upsert-node",
            headers=proxied_headers,
            json={"draft_id": "r12-sec", "node": sw},
        )
        assert r_422.status_code == 422
        assert "Tr0ub4dor&3-unifi-admin" not in r_422.text
        assert "input" not in r_422.json()["detail"][0]

        # Non-canonical WireGuard base64 trailing bits rejected with 422
        r_cfg = client.put(
            "/api/services/profiles/config",
            headers=proxied_headers,
            json={"hub_url": "https://fleet.home.arpa", "hub_cert_sha256": "b" * 64, "enrollment_ttl_s": 3600},
        )
        assert r_cfg.status_code == 200
        b_blade = client.post(
            "/api/services/profiles/actions/build-usb-bundle",
            headers=proxied_headers,
            json={"node_id": "truenas-r1-c2", "bundle": bundle_req},
        )
        assert b_blade.status_code == 200
        tok_blade = json.loads(b_blade.json()["files"]["enrollment.json"])["one_time_token"]
        canon_wg = base64.b64encode(bytes(range(32))).decode("ascii")
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        alt_char = alphabet[alphabet.index(canon_wg[42]) ^ 1]
        noncanon_wg = canon_wg[:42] + alt_char + "="
        assert base64.b64decode(noncanon_wg) == base64.b64decode(canon_wg)
        r_noncanon = client.post(
            "/api/enroll",
            json={"node_id": "truenas-r1-c2", "one_time_token": tok_blade, "wireguard_public_key": noncanon_wg},
        )
        assert r_noncanon.status_code == 422

        # reset-seed revokes active enrollment tokens and clears enrolled_nodes
        r_reset = client.post("/api/services/topology/actions/reset-seed", headers=proxied_headers, json={})
        assert r_reset.status_code == 200
        r_after_reset = client.post(
            "/api/enroll",
            json={"node_id": "truenas-r1-c2", "one_time_token": tok_blade},
        )
        assert r_after_reset.status_code == 403
        assert "revoked" in r_after_reset.text


def test_api_and_ws_reject_escaped_secrets_and_duplicate_origin_headers(tmp_path: Path) -> None:
    from starlette.types import Message, Receive, Scope, Send

    from homelab_fleet.api.access import OriginGuard

    ant_key = "sk-ant-api03-Zq9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe"
    ghp_zwsp = "ghp_\u200bA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

    app = build_app(paths=DataPaths(tmp_path / "r13-http"), static_dir=Path("/nonexistent"))
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        for bad_title in (f"\t{ant_key}", f"\n{ghp_zwsp}", ghp_zwsp):
            resp = client.post(
                "/api/services/topology/actions/create-draft",
                json={"draft_id": "sec-r13", "title": bad_title},
            )
            assert resp.status_code == 422
            assert "Zq9Xw8Vu7Ts6" not in resp.text
            assert "A1b2C3d4E5f6" not in resp.text

        enroll_resp = client.post(
            "/api/enroll",
            json={"node_id": f"\t{ant_key}", "one_time_token": "tok-" + "a" * 32},
        )
        assert enroll_resp.status_code == 422
        assert "Zq9Xw8Vu7Ts6" not in enroll_resp.text

        dup_origin = client.get(
            "/api/services",
            headers=[("origin", "http://127.0.0.1:8780"), ("origin", "https://evil.example")],
        )
        assert dup_origin.status_code == 403

    async def verify_ws_dup_origin() -> None:
        sent: list[Message] = []

        async def _noop_app(_scope: Scope, _recv: Receive, _send: Send) -> None:
            return None

        async def _recv() -> Message:
            return {"type": "websocket.connect"}

        async def _send(msg: Message) -> None:
            sent.append(msg)

        guard = OriginGuard(_noop_app, allowed_hosts=frozenset({"127.0.0.1"}))
        ws_scope: Scope = {
            "type": "websocket",
            "scheme": "ws",
            "client": ("127.0.0.1", 50000),
            "server": ("127.0.0.1", 8780),
            "headers": [
                (b"host", b"127.0.0.1:8780"),
                (b"origin", b"http://127.0.0.1:8780"),
                (b"origin", b"https://evil.example"),
            ],
        }
        await guard(ws_scope, _recv, _send)
        assert sent == [{"type": "websocket.close", "code": 1008}]

    asyncio.run(verify_ws_dup_origin())


def test_origin_guard_rejects_multi_xfh_and_cross_host_proxied_origin(tmp_path: Path) -> None:
    """Every X-Forwarded-Host token must be allowed, and proxied Origin must match the effective proxied host."""
    app = build_app(
        paths=DataPaths(tmp_path / "xfh-strict"),
        static_dir=Path("/nonexistent"),
        allowed_hosts=("127.0.0.1", "fleet.home.arpa"),
        trusted_proxies=("127.0.0.1",),
        allow_local_operator=False,
    )
    auth = {"Remote-User": "operator", "Remote-Groups": "admins"}
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        # Unauthorized second token in comma-separated X-Forwarded-Host -> 403
        r_multi = client.get(
            "/api/services",
            headers={**auth, "X-Forwarded-Proto": "https", "X-Forwarded-Host": "fleet.home.arpa, evil.example"},
        )
        assert r_multi.status_code == 403

        # Cross-allowed-host Origin mismatch against proxied X-Forwarded-Host -> 403
        r_cross = client.get(
            "/api/services",
            headers={
                **auth,
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "fleet.home.arpa",
                "Origin": "https://127.0.0.1",
            },
        )
        assert r_cross.status_code == 403

        # Matching proxied Origin succeeds -> 200
        r_ok = client.get(
            "/api/services",
            headers={
                **auth,
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "fleet.home.arpa",
                "Origin": "https://fleet.home.arpa",
            },
        )
        assert r_ok.status_code == 200


def test_all_registered_service_configs_and_observations_reject_inline_secrets(tmp_path: Path) -> None:
    """No registered Service.Config model or NodeObservation can accept, persist, or broadcast plaintext secrets."""
    from pydantic import ValidationError

    from homelab_fleet.drivers.base import NodeObservation

    app = build_app(
        paths=DataPaths(tmp_path / "cfg-secrets"),
        static_dir=Path("/nonexistent"),
        allowed_hosts=("127.0.0.1", "fleet.home.arpa"),
        trusted_proxies=("127.0.0.1",),
        allow_local_operator=False,
    )
    admin_headers = {
        "Host": "fleet.home.arpa",
        "X-Forwarded-Proto": "https",
        "Remote-User": "alice",
        "Remote-Groups": "admins",
    }
    reader_headers = {
        "Host": "fleet.home.arpa",
        "X-Forwarded-Proto": "https",
        "Remote-User": "bob",
    }
    secret_str = "password=hunter2Sup3rS3cret"
    aws_key = "AKIAABCDEFGHIJKLMNOP"
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        # Reject secret in InventoryConfig local_host_node_id and forge_scan_roots with zero echo
        for bad_cfg in (
            {"local_host_node_id": secret_str, "forge_scan_roots": []},
            {"local_host_node_id": "workstation-1", "forge_scan_roots": [f"/srv?token={aws_key}", aws_key]},
        ):
            resp = client.put("/api/services/inventory/config", headers=admin_headers, json=bad_cfg)
            assert resp.status_code == 422
            assert "hunter2Sup3rS3cret" not in resp.text
            assert aws_key not in resp.text

        # Read-only viewer GET /config and WebSocket hello remain completely clean
        cfg_resp = client.get("/api/services/inventory/config", headers=reader_headers)
        assert cfg_resp.status_code == 200
        assert cfg_resp.json()["local_host_node_id"] == "workstation-1"
        assert cfg_resp.json()["forge_scan_roots"] == []

        with client.websocket_connect("/api/events", headers=reader_headers) as ws:
            hello = json.dumps(ws.receive_json())
            assert "hunter2Sup3rS3cret" not in hello
            assert aws_key not in hello

        # Loop over every registered service and verify string/list[str] config fields reject inline secrets
        for desc in client.get("/api/services", headers=admin_headers).json():
            props = desc.get("config_schema", {}).get("properties", {})
            current_cfg = client.get(f"/api/services/{desc['id']}/config", headers=admin_headers).json()
            for field_name, field_schema in props.items():
                payload = dict(current_cfg)
                if field_schema.get("type") == "string":
                    payload[field_name] = f"https://fleet.home.arpa?password={aws_key}"
                elif field_schema.get("type") == "array" and field_schema.get("items", {}).get("type") == "string":
                    payload[field_name] = [f"/tmp/{secret_str}"]
                else:
                    continue
                res = client.put(f"/api/services/{desc['id']}/config", headers=admin_headers, json=payload)
                assert res.status_code == 422, f"{desc['id']}.{field_name} accepted inline secret"
                assert aws_key not in res.text and "hunter2Sup3rS3cret" not in res.text

    # NodeObservation validates node_id slug and rejects inline secrets in detail/metrics
    with pytest.raises(ValidationError):
        NodeObservation(node_id=secret_str, status="online", observed_at=1.0)
    with pytest.raises(ValidationError):
        NodeObservation(node_id="workstation-1", status="online", observed_at=1.0, detail=secret_str)


def test_origin_guard_requires_direct_origin_host_match_and_bool_schema_version_fails(tmp_path: Path) -> None:
    """Direct requests reject cross-allowed-host Origin/Host mismatch, and boolean schema_version is rejected."""
    app = build_app(
        paths=DataPaths(tmp_path / "direct-origin"),
        static_dir=Path("/nonexistent"),
        allowed_hosts=("127.0.0.1", "fleet.home.arpa"),
    )
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        # Cross-allowed-host Origin against direct Host: 127.0.0.1:8780 -> 403
        mismatch = client.get("/api/services", headers={"Origin": "http://fleet.home.arpa:8780"})
        assert mismatch.status_code == 403
        # Matching direct Origin -> 200
        matched = client.get("/api/services", headers={"Origin": "http://127.0.0.1:8780"})
        assert matched.status_code == 200

    with pytest.raises(RuntimeError, match="unsupported topology schema_version"):
        TopologyService._validate_stored_graph({"schema_version": True, "revision": 1, "racks": [], "nodes": []})
    with pytest.raises(RuntimeError, match="unsupported draft topology schema_version"):
        TopologyService._validate_stored_draft({"graph": {"schema_version": True}})


def test_enroll_body_size_limit_early_rate_limit_no_redos_and_attached_cli_secret_rejection(tmp_path: Path) -> None:
    """/api/enroll caps body size (413), rate-limits 422 floods (429), stays fast (<0.5s), and blocks BD-2 secrets."""
    import time
    from collections.abc import Iterator

    from homelab_fleet.api.app import create_app

    app_data = tmp_path / "enroll-hardening"
    app = create_app(build_runtime(DataPaths(app_data)), static_dir=Path("/nonexistent"), enroll_rate_limit=5)
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        # 0. Disallowed Origin is rejected at perimeter (403) BEFORE touching enroll rate limit
        r_origin = client.post(
            "/api/enroll",
            json={"bad": True},
            headers={"origin": "https://evil.example"},
        )
        assert r_origin.status_code == 403

        # 1. >16 KiB /api/enroll body rejected with 413 BEFORE parsing JSON
        huge_body = json.dumps({"node_id": "truenas-r1-c2", "one_time_token": "x" * 16, "pad": "A" * 20000})
        r_big = client.post("/api/enroll", content=huge_body, headers={"content-type": "application/json"})
        assert r_big.status_code == 413

        # Streaming chunked body >16 KiB without Content-Length also gets 413
        def _chunks() -> Iterator[bytes]:
            yield b'{"node_id":"truenas-r1-c2","one_time_token":"'
            for _ in range(20):
                yield b"a" * 1024
            yield b'"}'

        r_stream = client.post("/api/enroll", content=_chunks(), headers={"content-type": "application/json"})
        assert r_stream.status_code == 413

        # 2. 10 KB adversarial ReDoS key on /api/enroll returns fast 422 with [OVERSIZED_KEY], NEVER freezes server
        evil_key = "echo :x " * 1250
        t0 = time.perf_counter()
        r_redos = client.post(
            "/api/enroll",
            content=json.dumps({"node_id": "truenas-r1-c2", "one_time_token": "x" * 16, evil_key: 1}),
            headers={"content-type": "application/json"},
        )
        elapsed = time.perf_counter() - t0
        assert r_redos.status_code == 422
        assert elapsed < 0.5, f"/api/enroll took {elapsed:.3f}s on 10KB adversarial key"
        assert "[OVERSIZED_KEY]" in r_redos.text
        assert "echo :x" not in r_redos.text

        # 3. Oversized (413) + malformed (422) requests count against enroll rate limiter and trigger 429
        for _ in range(2):
            assert client.post("/api/enroll", json={"bad": True}).status_code == 422
        assert client.post("/api/enroll", json={"bad": True}).status_code == 429

        # 4. Attached CLI flags, numbered/suffixed keys, and .netrc strings are rejected (422) & absent from SQLite
        assert (
            client.post(
                "/api/services/topology/actions/create-draft",
                json={"draft_id": "smuggle-bd2", "title": "Smuggle test"},
            ).status_code
            == 200
        )
        topo_state = client.get("/api/services/topology/state").json()["state"]
        pc = next(n for n in topo_state["committed"]["nodes"] if n["id"] == "workstation-1")
        smuggle_cases = (
            ("curl -uadmin:Hunter2curl https://192.168.2.4/api", "Hunter2curl"),
            ("smbclient //nas/share -Uadmin%Hunter2smb", "Hunter2smb"),
            ("docker login -pHunter2docker -u operator registry.home.arpa", "Hunter2docker"),
            ("admin_password1=Hunter2pw1", "Hunter2pw1"),
            ("machine nas login admin password Hunter2netrc", "Hunter2netrc"),
        )
        for text, marker in smuggle_cases:
            bad_pc = {**pc, "overrides": {"notes": text}}
            resp = client.post(
                "/api/services/topology/actions/upsert-node",
                json={"draft_id": "smuggle-bd2", "node": bad_pc},
            )
            assert resp.status_code == 422, f"expected 422 for {text!r}, got {resp.status_code}"
            assert marker not in resp.text
        db_bytes = (app_data / "fleet.sqlite").read_bytes()
        for _text, marker in smuggle_cases:
            assert marker.encode("utf-8") not in db_bytes

        # 5. Secret-bearing or oversized IDs on delete/simulate/revoke fail fast with 422 and zero echo
        for endpoint, payload in (
            (
                "/api/services/topology/actions/delete-node",
                {"draft_id": "smuggle-bd2", "node_id": "htpasswd -b /etc/h admin Hunter2IdLeak"},
            ),
            (
                "/api/services/topology/actions/delete-edge",
                {"draft_id": "smuggle-bd2", "edge_id": "password: correct horse battery staple"},
            ),
            (
                "/api/services/planner/actions/simulate",
                {"draft_id": "a" * 200_000},
            ),
            (
                "/api/services/profiles/actions/revoke-enrollment",
                {"token_id": "htpasswd -b /etc/h admin Hunter2RevokeLeak"},
            ),
        ):
            t_id = time.perf_counter()
            r_id = client.post(endpoint, json=payload)
            assert r_id.status_code == 422, f"{endpoint} returned {r_id.status_code}: {r_id.text}"
            assert (time.perf_counter() - t_id) < 0.5
            for leak in ("Hunter2IdLeak", "Hunter2RevokeLeak", "battery", "staple"):
                assert leak not in r_id.text
