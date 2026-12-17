"""CLI entrypoints for homelab-fleet: serve, openapi, descriptors, plan, approve, apply, mcp."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import sqlite3
import sys
from collections.abc import Sequence
from pathlib import Path

import uvicorn
from pydantic import JsonValue, ValidationError

from homelab_fleet.api.access import LOOPBACK_HOSTS
from homelab_fleet.core.descriptors import describe
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.service import ActionError, CapabilityTier
from homelab_fleet.domain.planner import ExecutionPlan, build_plan
from homelab_fleet.domain.secrets import format_validation_error, scrub_secrets_in_text
from homelab_fleet.drivers.revisions import record_deployed_revision
from homelab_fleet.mcp_server.server import FleetMcpServer
from homelab_fleet.server import build_app, build_runtime
from homelab_fleet.services.profiles import ProfilesService
from homelab_fleet.services.topology import TopologyService

_CLI_STORAGE_ERRORS = (RuntimeError, ValidationError, sqlite3.DatabaseError, json.JSONDecodeError)


def _format_cli_error(error: Exception) -> str:
    if isinstance(error, ValidationError):
        return format_validation_error(error)
    return scrub_secrets_in_text(str(error))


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


def _format_plan_text(plan: ExecutionPlan) -> str:
    lines = [
        f"Plan: {plan.plan_id} (draft={plan.draft_id}, rev={plan.committed_revision}, risk={plan.highest_risk})",
        f"Topology hash: {plan.topology_hash}",
        f"Status: {'BLOCKED' if plan.blocked else 'READY'} | Cut vertices: {', '.join(plan.cut_vertices) or 'none'}",
    ]
    if plan.diagnostics:
        lines.append("Diagnostics:")
        lines.extend(f"  [{diag.severity.upper()}] {diag.code}: {diag.message}" for diag in plan.diagnostics)
    if plan.phases:
        lines.append("Phases:")
        for phase in plan.phases:
            lines.append(f"  {phase.order}. {phase.title} ({'parallel-safe' if phase.parallel_safe else 'ordered'})")
            lines.extend(f"     - [{step.risk}] {step.summary}" for step in phase.steps)
    return "\n".join(lines) + "\n"


async def _run_plan(draft_id: str | None, fmt: str, data_dir: Path | None) -> int:
    paths = DataPaths(data_dir.resolve()) if data_dir else DataPaths.default()
    runtime = build_runtime(paths)
    try:
        try:
            await runtime.start()
            topology = runtime.services["topology"]
            profiles = runtime.services["profiles"]
            assert isinstance(topology, TopologyService)
            assert isinstance(profiles, ProfilesService)
            drafts = topology.state.drafts
            if not drafts and draft_id is None:
                print("No open drafts.")
                return 0
            target = topology.get_draft(draft_id) if draft_id else drafts[0]
            plan = build_plan(
                topology.committed,
                target,
                profiles=profiles.profiles_map(),
                mixins=profiles.mixins_map(),
            )
            if fmt == "text":
                print(_format_plan_text(plan), end="")
            else:
                print(json.dumps(plan.model_dump(mode="json"), indent=2, sort_keys=True))
            return 1 if plan.blocked else 0
        finally:
            await runtime.stop()
    except ActionError as error:
        print(f"error ({error.status}): {scrub_secrets_in_text(error.message)}", file=sys.stderr)
        return 1
    except _CLI_STORAGE_ERRORS as error:
        print(f"error (500): {_format_cli_error(error)}", file=sys.stderr)
        return 1


async def _run_approve(draft_id: str, topology_hash: str, data_dir: Path | None) -> int:
    paths = DataPaths(data_dir.resolve()) if data_dir else DataPaths.default()
    runtime = build_runtime(paths)
    try:
        try:
            await runtime.start()
            actor = getpass.getuser()
            receipt = await runtime.invoke(
                "planner",
                "mint-approval",
                {"draft_id": draft_id, "expected_topology_hash": topology_hash},
                actor=actor,
                channel="cli",
                tier="full_operator",
            )
            print(json.dumps(receipt.model_dump(mode="json"), indent=2, sort_keys=True))
            return 0
        finally:
            await runtime.stop()
    except ActionError as error:
        print(f"error ({error.status}): {scrub_secrets_in_text(error.message)}", file=sys.stderr)
        return 1
    except _CLI_STORAGE_ERRORS as error:
        print(f"error (500): {_format_cli_error(error)}", file=sys.stderr)
        return 1


async def _run_apply(
    draft_id: str,
    approval_token: str | None,
    topology_hash: str,
    data_dir: Path | None,
) -> int:
    paths = DataPaths(data_dir.resolve()) if data_dir else DataPaths.default()
    runtime = build_runtime(paths)
    try:
        try:
            await runtime.start()
            actor = getpass.getuser()
            payload: dict[str, JsonValue] = {"draft_id": draft_id, "expected_topology_hash": topology_hash}
            if approval_token is not None:
                payload["approval_token"] = approval_token
            result = await runtime.invoke(
                "planner",
                "apply",
                payload,
                actor=actor,
                channel="cli",
                tier="full_operator",
            )
            print(json.dumps(result.model_dump(mode="json"), indent=2, sort_keys=True))
            return 0
        finally:
            await runtime.stop()
    except ActionError as error:
        print(f"error ({error.status}): {scrub_secrets_in_text(error.message)}", file=sys.stderr)
        return 1
    except _CLI_STORAGE_ERRORS as error:
        print(f"error (500): {_format_cli_error(error)}", file=sys.stderr)
        return 1


async def _run_clone_blade(
    draft_id: str,
    source_node_id: str,
    data_dir: Path | None,
) -> int:
    paths = DataPaths(data_dir.resolve()) if data_dir else DataPaths.default()
    runtime = build_runtime(paths)
    try:
        try:
            await runtime.start()
            actor = getpass.getuser()
            result = await runtime.invoke(
                "profiles",
                "clone-blade",
                {"draft_id": draft_id, "source_node_id": source_node_id},
                actor=actor,
                channel="cli",
                tier="full_operator",
            )
            print(json.dumps(result.model_dump(mode="json"), indent=2, sort_keys=True))
            return 0
        finally:
            await runtime.stop()
    except ActionError as error:
        print(f"error ({error.status}): {scrub_secrets_in_text(error.message)}", file=sys.stderr)
        return 1
    except _CLI_STORAGE_ERRORS as error:
        print(f"error (500): {_format_cli_error(error)}", file=sys.stderr)
        return 1


async def _run_stage_seed_corrections(draft_id: str, data_dir: Path | None) -> int:
    paths = DataPaths(data_dir.resolve()) if data_dir else DataPaths.default()
    runtime = build_runtime(paths)
    try:
        try:
            await runtime.start()
            actor = getpass.getuser()
            draft = await runtime.invoke(
                "topology",
                "stage-seed-corrections",
                {"draft_id": draft_id},
                actor=actor,
                channel="cli",
                tier="full_operator",
            )
            print(json.dumps(draft.model_dump(mode="json"), indent=2, sort_keys=True))
            return 0
        finally:
            await runtime.stop()
    except ActionError as error:
        print(f"error ({error.status}): {scrub_secrets_in_text(error.message)}", file=sys.stderr)
        return 1
    except _CLI_STORAGE_ERRORS as error:
        print(f"error (500): {_format_cli_error(error)}", file=sys.stderr)
        return 1


async def _run_mcp(tier: CapabilityTier, actor: str, data_dir: Path | None) -> int:
    paths = DataPaths(data_dir.resolve()) if data_dir else DataPaths.default()
    runtime = build_runtime(paths)
    try:
        try:
            await runtime.start()
            server = FleetMcpServer(runtime, tier=tier, actor=actor)
            await server.serve_stdio()
            return 0
        finally:
            await runtime.stop()
    except _CLI_STORAGE_ERRORS as error:
        print(f"error (500): {_format_cli_error(error)}", file=sys.stderr)
        return 1


async def _preflight_serve_store(paths: DataPaths) -> None:
    runtime = build_runtime(paths)
    try:
        await runtime.start()
    finally:
        await runtime.stop()


def _parse_port(raw: str) -> int:
    try:
        port = int(raw)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"invalid port {raw!r}: must be an integer in 1..65535") from error
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port {port} is out of range (expected 1..65535)")
    return port


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="homelab-fleet", description="API-first homelab & fleet control plane.")
    parser.add_argument("--data-dir", type=Path, default=None, help="Override data directory.")
    sub = parser.add_subparsers(dest="command", required=True)

    serve_cmd = sub.add_parser("serve", help="Run the HTTP/WebSocket API and built WebUI.")
    serve_cmd.add_argument("--host", default="127.0.0.1")
    serve_cmd.add_argument("--port", type=_parse_port, default=8780)
    serve_cmd.add_argument("--allow-host", action="append", default=[], help="Additional allowed Host/Origin names.")
    serve_cmd.add_argument("--trusted-proxy", action="append", default=[], help="Trusted reverse-proxy IP for SSO.")
    serve_cmd.add_argument(
        "--static-dir",
        type=Path,
        default=None,
        help="Override built WebUI static directory (defaults to HOMELAB_FLEET_STATIC_DIR or ./web/dist).",
    )
    serve_cmd.add_argument(
        "--no-local-operator",
        action="store_true",
        help="Disable direct unauthenticated loopback operator access (recommended on shared Docker hosts).",
    )

    openapi_cmd = sub.add_parser("openapi", help="Export the live OpenAPI JSON schema.")
    openapi_cmd.add_argument("--output", type=Path, default=None)

    desc_cmd = sub.add_parser("descriptors", help="Export the ServiceDescriptor catalog JSON.")
    desc_cmd.add_argument("--output", type=Path, default=None)

    plan_cmd = sub.add_parser("plan", help="Simulate `fleet plan` against a staged draft.")
    plan_cmd.add_argument("--draft-id", default=None)
    plan_cmd.add_argument("--format", choices=("json", "text"), default="json")

    approve_cmd = sub.add_parser("approve", help="Mint an interactive single-use human approval token for a draft.")
    approve_cmd.add_argument("--draft-id", required=True)
    approve_cmd.add_argument(
        "--topology-hash",
        required=True,
        help="Reviewed 64-hex topology_hash from `homelab-fleet plan`.",
    )

    apply_cmd = sub.add_parser("apply", help="Apply a staged draft through preflight and approval gates.")
    apply_cmd.add_argument("--draft-id", required=True)
    apply_cmd.add_argument(
        "--approval-token",
        default=None,
        help="Approval token, '-' to read from stdin, or omit to use HOMELAB_FLEET_APPROVAL_TOKEN.",
    )
    apply_cmd.add_argument(
        "--topology-hash",
        required=True,
        help="Reviewed 64-hex topology_hash from `homelab-fleet plan`.",
    )

    clone_cmd = sub.add_parser("clone-blade", help="Clone a source TrueNAS blade into planned rack bays as a draft.")
    clone_cmd.add_argument("--draft-id", required=True)
    clone_cmd.add_argument("--source", default="truenas-r1-c1")

    seed_corr_cmd = sub.add_parser(
        "stage-seed-corrections",
        help="Stage a reviewable draft applying updated seed labels and defaults to an existing database.",
    )
    seed_corr_cmd.add_argument("--draft-id", default="seed-corrections")

    revision_cmd = sub.add_parser("record-deployed-revision", help="Publish metadata for a confirmed Compose build.")
    revision_cmd.add_argument("--output", required=True, type=Path)
    revision_cmd.add_argument("--host-node-id", required=True)
    revision_cmd.add_argument("--compose-service", required=True)
    revision_cmd.add_argument("--deployed-sha", required=True)
    revision_cmd.add_argument(
        "--built-at", required=True, help="Build completion time as a timezone-aware ISO timestamp."
    )
    revision_cmd.add_argument("--upstream-sha")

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
        return asyncio.run(_run_plan(args.draft_id, args.format, args.data_dir))
    if args.command == "approve":
        return asyncio.run(_run_approve(args.draft_id, args.topology_hash, args.data_dir))
    if args.command == "apply":
        token = args.approval_token
        if token == "-":
            token = sys.stdin.read().strip() or None
        elif token is None:
            token = os.environ.get("HOMELAB_FLEET_APPROVAL_TOKEN") or None
        return asyncio.run(_run_apply(args.draft_id, token, args.topology_hash, args.data_dir))
    if args.command == "clone-blade":
        return asyncio.run(_run_clone_blade(args.draft_id, args.source, args.data_dir))
    if args.command == "stage-seed-corrections":
        return asyncio.run(_run_stage_seed_corrections(args.draft_id, args.data_dir))
    if args.command == "record-deployed-revision":
        try:
            record_deployed_revision(
                args.output,
                host_node_id=args.host_node_id,
                compose_service=args.compose_service,
                deployed_sha=args.deployed_sha,
                built_at=args.built_at,
                upstream_sha=args.upstream_sha,
            )
        except (OSError, ValueError) as error:
            print(f"error: {_format_cli_error(error)}", file=sys.stderr)
            return 1
        return 0
    if args.command == "mcp":
        return asyncio.run(_run_mcp(args.tier, args.actor, args.data_dir))
    if args.command == "serve":
        paths = DataPaths(args.data_dir.resolve()) if args.data_dir else DataPaths.default()
        try:
            asyncio.run(_preflight_serve_store(paths))
        except _CLI_STORAGE_ERRORS as error:
            print(f"error (500): {_format_cli_error(error)}", file=sys.stderr)
            return 1
        allowed = [*LOOPBACK_HOSTS, *args.allow_host]
        app = build_app(
            paths=paths,
            static_dir=args.static_dir.expanduser().resolve() if args.static_dir else None,
            allowed_hosts=allowed,
            trusted_proxies=args.trusted_proxy,
            allow_local_operator=not args.no_local_operator,
            enable_background_sampler=True,
        )
        # Preserve the real TCP peer address so fail-closed trusted_proxies / OriginGuard cannot be bypassed.
        uvicorn.run(app, host=args.host, port=args.port, proxy_headers=False)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
