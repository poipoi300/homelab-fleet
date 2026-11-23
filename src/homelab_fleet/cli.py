"""CLI entrypoints for homelab-fleet: serve, openapi, descriptors, plan, mcp."""

from __future__ import annotations

import argparse
import asyncio
import json
from collections.abc import Sequence
from pathlib import Path

import uvicorn

from homelab_fleet.api.access import LOOPBACK_HOSTS
from homelab_fleet.core.descriptors import describe
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.service import CapabilityTier
from homelab_fleet.domain.planner import build_plan
from homelab_fleet.mcp_server.server import FleetMcpServer
from homelab_fleet.server import build_app, build_runtime
from homelab_fleet.services.topology import TopologyService


def _write_json(path: Path | None, document: object) -> None:
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    if path is None:
        print(text, end="")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def export_openapi_document() -> dict[str, object]:
    app = build_app(static_dir=Path("/nonexistent"))
    return app.openapi()


def export_descriptors_document() -> list[dict[str, object]]:
    runtime = build_runtime()
    return [describe(service).model_dump(mode="json", by_alias=True) for service in runtime.services.values()]


async def _run_plan(draft_id: str | None, data_dir: Path | None) -> int:
    paths = DataPaths(data_dir.resolve()) if data_dir else DataPaths.default()
    runtime = build_runtime(paths)
    await runtime.start()
    try:
        topology = runtime.services["topology"]
        assert isinstance(topology, TopologyService)
        drafts = topology.state.drafts
        if not drafts:
            print("No open drafts.")
            return 0
        target = topology.get_draft(draft_id) if draft_id else drafts[0]
        plan = build_plan(topology.committed, target)
        print(json.dumps(plan.model_dump(mode="json"), indent=2, sort_keys=True))
        return 1 if plan.blocked else 0
    finally:
        await runtime.stop()


async def _run_mcp(tier: CapabilityTier, actor: str, data_dir: Path | None) -> int:
    paths = DataPaths(data_dir.resolve()) if data_dir else DataPaths.default()
    runtime = build_runtime(paths)
    await runtime.start()
    try:
        server = FleetMcpServer(runtime, tier=tier, actor=actor)
        await server.serve_stdio()
        return 0
    finally:
        await runtime.stop()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="homelab-fleet", description="API-first homelab & fleet control plane.")
    parser.add_argument("--data-dir", type=Path, default=None, help="Override data directory.")
    sub = parser.add_subparsers(dest="command", required=True)

    serve_cmd = sub.add_parser("serve", help="Run the HTTP/WebSocket API and built WebUI.")
    serve_cmd.add_argument("--host", default="127.0.0.1")
    serve_cmd.add_argument("--port", type=int, default=8780)
    serve_cmd.add_argument("--allow-host", action="append", default=[], help="Additional allowed Host/Origin names.")
    serve_cmd.add_argument("--trusted-proxy", action="append", default=[], help="Trusted reverse-proxy IP for SSO.")

    openapi_cmd = sub.add_parser("openapi", help="Export the live OpenAPI JSON schema.")
    openapi_cmd.add_argument("--output", type=Path, default=None)

    desc_cmd = sub.add_parser("descriptors", help="Export the ServiceDescriptor catalog JSON.")
    desc_cmd.add_argument("--output", type=Path, default=None)

    plan_cmd = sub.add_parser("plan", help="Simulate `fleet plan` against a staged draft.")
    plan_cmd.add_argument("--draft-id", default=None)

    mcp_cmd = sub.add_parser("mcp", help="Run the policy-gated MCP server on stdio.")
    mcp_cmd.add_argument(
        "--tier",
        choices=("read_only", "plan_only", "apply_safe", "full_operator"),
        default="plan_only",
    )
    mcp_cmd.add_argument("--actor", default="mcp-agent")

    args = parser.parse_args(argv)
    if args.command == "openapi":
        _write_json(args.output, export_openapi_document())
        return 0
    if args.command == "descriptors":
        _write_json(args.output, export_descriptors_document())
        return 0
    if args.command == "plan":
        return asyncio.run(_run_plan(args.draft_id, args.data_dir))
    if args.command == "mcp":
        return asyncio.run(_run_mcp(args.tier, args.actor, args.data_dir))
    if args.command == "serve":
        paths = DataPaths(args.data_dir.resolve()) if args.data_dir else DataPaths.default()
        allowed = [*LOOPBACK_HOSTS, *args.allow_host]
        app = build_app(paths=paths, allowed_hosts=allowed, trusted_proxies=args.trusted_proxy)
        uvicorn.run(app, host=args.host, port=args.port)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
