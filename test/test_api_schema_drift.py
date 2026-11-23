"""Ensure committed OpenAPI and ServiceDescriptor fixtures match live application output."""

from __future__ import annotations

import json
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
