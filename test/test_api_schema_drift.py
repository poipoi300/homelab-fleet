"""Ensure committed OpenAPI, ServiceDescriptor fixtures, and generated TS types match live app."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from homelab_fleet.cli import export_descriptors_document, export_openapi_document

ROOT = Path(__file__).resolve().parents[1]


def test_committed_openapi_matches_live_app() -> None:
    openapi_path = ROOT / "web" / "openapi.json"
    assert openapi_path.is_file(), "Run `bun run --cwd web gen:api` to generate web/openapi.json"
    committed = json.loads(openapi_path.read_text(encoding="utf-8"))
    assert committed == export_openapi_document()


def test_committed_service_descriptors_match_live_runtime() -> None:
    desc_path = ROOT / "web" / "test" / "fixtures" / "services.json"
    assert desc_path.is_file(), "Run `bun run --cwd web gen:api` to generate web/test/fixtures/services.json"
    committed = json.loads(desc_path.read_text(encoding="utf-8"))
    assert committed == export_descriptors_document()


def test_committed_typescript_schema_matches_openapi_and_is_imported() -> None:
    schema_ts = ROOT / "web" / "src" / "api" / "schema.d.ts"
    client_ts = ROOT / "web" / "src" / "api" / "client.ts"
    assert schema_ts.is_file(), "Run `bun run --cwd web gen:api` to generate web/src/api/schema.d.ts"
    assert 'from "./schema.d"' in client_ts.read_text(encoding="utf-8")

    # Verify exact byte equality whenever bunx is available (Linux/macOS/Windows CI also checks this in web-gates).
    bunx = shutil.which("bunx")
    if bunx is not None and (ROOT / "web" / "node_modules").is_dir():
        with tempfile.TemporaryDirectory() as tmpdir:
            generated = Path(tmpdir) / "schema.d.ts"
            subprocess.run(
                [bunx, "--cwd", str(ROOT / "web"), "openapi-typescript", "openapi.json", "-o", str(generated)],
                check=True,
                capture_output=True,
                text=True,
            )
            committed = schema_ts.read_text(encoding="utf-8").replace("\r\n", "\n")
            fresh = generated.read_text(encoding="utf-8").replace("\r\n", "\n")
            assert committed == fresh, "web/src/api/schema.d.ts drifted; run `bun run --cwd web gen:api`"
