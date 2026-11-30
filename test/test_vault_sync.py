"""Tests for profile-level Vaultwarden DNS static-secret provisioning (`vault_sync`)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from homelab_fleet.domain.profiles import NodeProfile, resolve_profile
from homelab_fleet.domain.provisioning import (
    BundleRequest,
    EnrollmentTicket,
    _sanitize_bundle_vault_sync,
    _sanitize_vault_binding,
    _validate_vault_server_url,
    build_usb_bundle,
)
from homelab_fleet.domain.seed import default_mixins, default_profiles
from homelab_fleet.domain.topology import FleetNode, LinuxHostConfig, node_kind_defaults

DUMMY_SHA = "b" * 64
DUMMY_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForVaultSyncTestsOnly operator@test"


def test_vault_sync_inherits_and_merges_across_profiles() -> None:
    profiles = default_profiles()
    mixins = default_mixins()

    resolved_base = resolve_profile(
        "ubuntu-server-base",
        profiles,
        mixins,
        defaults=node_kind_defaults("linux_host"),
    )
    assert resolved_base.values["vault_sync"] == {
        "server_url": "https://vault.homelab.example",
        "bindings": [
            {
                "id": "gh-cli",
                "item": "homelab/github/fleet-pat",
                "attribute": "password",
                "target": "gh",
                "optional": True,
            }
        ],
    }

    resolved_worker = resolve_profile(
        "ubuntu-t3-worker",
        profiles,
        mixins,
        defaults=node_kind_defaults("linux_host"),
        overrides={"vault_sync": {"server_url": "https://vault.home.arpa"}},
    )
    vault_sync = resolved_worker.values["vault_sync"]
    assert isinstance(vault_sync, dict)
    assert vault_sync["server_url"] == "https://vault.home.arpa"
    bindings = vault_sync["bindings"]
    assert isinstance(bindings, list)
    assert [b["id"] for b in bindings if isinstance(b, dict)] == ["gh-cli", "openrouter-env"]


def test_vault_sync_usb_bundle_emits_manifest_and_installs_it() -> None:
    profiles = default_profiles()
    mixins = default_mixins()
    worker = FleetNode(
        id="worker-r1-c2",
        label="T3 Worker R1-C2",
        profile_id="ubuntu-t3-worker",
        config=LinuxHostConfig(
            hostname="worker-r1-c2",
            os_family="ubuntu",
            management_ip="192.168.2.15",
            ssh_user="operator",
            arcus_profile="server-worker",
        ),
    )
    resolved = resolve_profile(
        "ubuntu-t3-worker",
        profiles,
        mixins,
        defaults=node_kind_defaults("linux_host"),
        overrides={
            "vault_sync": {
                "bindings": [
                    {
                        "id": "custom-file",
                        "item": "homelab/tools/config",
                        "attribute": "notes",
                        "target": "file",
                        "path": ".config/homelab-secrets/tool.conf",
                        "optional": True,
                    },
                    {
                        "id": "gh-enterprise",
                        "item": "homelab/github/ghe",
                        "attribute": "field:api_pat",
                        "target": "gh",
                        "host": "git.example.com",
                    },
                ]
            }
        },
        node_id=worker.id,
    )
    req = BundleRequest(
        ssh_authorized_keys=[DUMMY_PUBKEY],
        arcus_version="v0.14.0",
        arcus_sha256=DUMMY_SHA,
    )
    ticket = EnrollmentTicket(
        token_id="tok-vault-sync-1",
        node_id=worker.id,
        hub_url="http://127.0.0.1:8787",
        hub_cert_sha256=DUMMY_SHA,
        expires_at=9999999999.0,
        one_time_token="short-lived-enrollment-value",
    )
    bundle = build_usb_bundle(worker, resolved, req, ticket)

    assert "bootstrap/vault-sync-manifest.json" in bundle.files
    manifest = json.loads(bundle.files["bootstrap/vault-sync-manifest.json"])
    assert manifest["server_url"] == "https://vault.homelab.example"
    by_id = {entry["id"]: entry for entry in manifest["bindings"]}
    assert set(by_id) == {"gh-cli", "openrouter-env", "custom-file", "gh-enterprise"}
    assert by_id["custom-file"]["path"] == ".config/homelab-secrets/tool.conf"
    assert by_id["gh-enterprise"]["host"] == "git.example.com"

    assert "/etc/homelab-fleet/vault-sync-manifest.json" in bundle.files["user-data"]
    assert "~/.config/homelab-secrets/manifest.json" in bundle.files["bootstrap/install.sh"]
    assert 'install -d -m 0700 -o "$SSH_USER"' not in bundle.files["bootstrap/install.sh"]

    resolved_json = json.loads(bundle.files["profile.resolved.json"])
    assert resolved_json["values"]["vault_sync"] == manifest
    assert any(p["path"].startswith("vault_sync.") for p in resolved_json["provenance"])


def test_vault_sync_rejects_raw_ip_non_https_and_invalid_bindings() -> None:
    # Server URL must be HTTPS + multi-label DNS FQDN (never raw IP, shorthand 127.1, single label, HTTP, query/frag).
    assert _validate_vault_server_url("https://vault.homelab.example/") == "https://vault.homelab.example"
    assert _validate_vault_server_url("https://vault.home.arpa:8443/sub") == "https://vault.home.arpa:8443/sub"
    assert _validate_vault_server_url("http://vault.homelab.example") is None
    assert _validate_vault_server_url("https://192.168.2.2") is None
    assert _validate_vault_server_url("https://127.1") is None
    assert _validate_vault_server_url("https://vault") is None
    assert _validate_vault_server_url("https://vault.homelab.example:abc") is None
    assert _validate_vault_server_url("https://[::1]") is None
    assert _validate_vault_server_url("https://vault.homelab.example?x=1") is None
    assert _validate_vault_server_url("https://vault.homelab.example#frag") is None
    assert _validate_vault_server_url("https://bad_host") is None

    # Binding validation rejects non-dict, bad slug, bad attr, bad env_var, path traversal, dotfiles dir, bad host.
    assert _sanitize_vault_binding("not-a-dict") is None
    assert _sanitize_vault_binding({"id": 123, "item": "x", "target": "gh"}) is None
    assert _sanitize_vault_binding({"id": "BAD SLUG", "item": "x", "target": "gh"}) is None
    assert _sanitize_vault_binding({"id": "ok", "item": "bad\nitem", "target": "gh"}) is None
    assert _sanitize_vault_binding({"id": "ok", "item": "x", "attribute": "badattr", "target": "gh"}) is None
    assert _sanitize_vault_binding({"id": "ok", "item": "x", "target": "env", "env_var": "bad-var"}) is None
    assert _sanitize_vault_binding({"id": "ok", "item": "x", "target": "file", "path": "/etc/passwd"}) is None
    assert _sanitize_vault_binding({"id": "ok", "item": "x", "target": "file", "path": ".config/../.ssh/id"}) is None
    assert _sanitize_vault_binding({"id": "ok", "item": "x", "target": "file", "path": ".config/arcus/leak"}) is None
    assert _sanitize_vault_binding({"id": "ok", "item": "x", "target": "gh", "host": 123}) is None
    assert _sanitize_vault_binding({"id": "ok", "item": "x", "target": "gh", "host": "bad_host"}) is None
    assert _sanitize_vault_binding({"id": "ok", "item": "x", "target": "gh", "host": "127.1"}) is None
    assert _sanitize_vault_binding({"id": "ok", "item": "x", "target": "gh", "host": "singlelabel"}) is None
    assert _sanitize_vault_binding({"id": "ok", "item": "x", "target": "unknown"}) is None

    # Top-level vault_sync validation rejects invalid server_url or non-list bindings.
    assert _sanitize_bundle_vault_sync("nope") is None
    assert _sanitize_bundle_vault_sync({"server_url": 123}) is None
    assert _sanitize_bundle_vault_sync({"server_url": "https://192.168.2.2", "bindings": []}) is None
    assert _sanitize_bundle_vault_sync({"server_url": "https://vault.homelab.example", "bindings": "bad"}) is None

    # Malformed vault_sync override is stripped cleanly by bundle sanitizer (no manifest emitted).
    profiles = default_profiles()
    mixins = default_mixins()
    worker = FleetNode(
        id="worker-bad-vault",
        label="Worker Bad Vault",
        profile_id="ubuntu-t3-worker",
        config=LinuxHostConfig(
            hostname="worker-bad-vault",
            os_family="ubuntu",
            management_ip="192.168.2.16",
            ssh_user="operator",
        ),
    )
    resolved_bad = resolve_profile(
        "ubuntu-t3-worker",
        profiles,
        mixins,
        defaults=node_kind_defaults("linux_host"),
        overrides={"vault_sync": {"server_url": "https://192.168.2.2", "bindings": []}},
        node_id=worker.id,
    )
    bundle = build_usb_bundle(
        worker,
        resolved_bad,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="tok-bad-vault-1",
            node_id=worker.id,
            hub_url="http://127.0.0.1:8787",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="short-lived-enrollment-value",
        ),
    )
    assert "bootstrap/vault-sync-manifest.json" not in bundle.files


def test_truenas_profile_forbids_vault_sync() -> None:
    with pytest.raises(ValueError, match="forbid non-appliance keys"):
        NodeProfile(
            id="bad-blade-vault",
            title="Invalid TrueNAS vault_sync",
            node_kind="truenas_blade",
            values={"vault_sync": {"server_url": "https://vault.homelab.example", "bindings": []}},
        )


async def test_profiles_service_backfills_vault_sync_preserving_overrides(tmp_path: Path) -> None:
    from homelab_fleet.core.paths import DataPaths
    from homelab_fleet.server import build_runtime
    from homelab_fleet.services.profiles import ProfilesService

    paths = DataPaths(tmp_path / "legacy-fleet")
    rt1 = build_runtime(paths)
    await rt1.start()
    try:
        defaults = default_profiles()
        legacy_base = defaults["ubuntu-server-base"].model_copy(
            update={"values": {k: v for k, v in defaults["ubuntu-server-base"].values.items() if k != "vault_sync"}}
        )
        custom_worker = defaults["ubuntu-t3-worker"].model_copy(
            update={
                "values": {
                    **defaults["ubuntu-t3-worker"].values,
                    "vault_sync": {"server_url": "https://vault.custom.example", "bindings": []},
                }
            }
        )
        await rt1.db.kv_put("profiles", "ubuntu-server-base", legacy_base.model_dump(mode="json"))
        await rt1.db.kv_put("profiles", "ubuntu-t3-worker", custom_worker.model_dump(mode="json"))
    finally:
        await rt1.stop()

    rt2 = build_runtime(paths)
    await rt2.start()
    try:
        svc = rt2.services["profiles"]
        assert isinstance(svc, ProfilesService)
        loaded = svc.profiles_map()
        assert loaded["ubuntu-server-base"].values["vault_sync"] == defaults["ubuntu-server-base"].values["vault_sync"]
        assert loaded["ubuntu-t3-worker"].values["vault_sync"] == {
            "server_url": "https://vault.custom.example",
            "bindings": [],
        }
    finally:
        await rt2.stop()
