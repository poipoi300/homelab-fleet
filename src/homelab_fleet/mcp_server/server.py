"""Policy-gated MCP server generated directly from the Runtime's ServiceDescriptors."""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import Mapping
from typing import Any, TextIO

from pydantic import BaseModel, ConfigDict, JsonValue

from homelab_fleet.core.descriptors import describe
from homelab_fleet.core.runtime import Runtime
from homelab_fleet.core.service import TIER_ORDER, ActionError, CapabilityTier
from homelab_fleet.domain.secrets import scrub_identifier, scrub_secrets_in_text, scrub_untrusted_name

MCP_PROTOCOL_VERSION = "2024-11-05"


class McpToolDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: str
    inputSchema: dict[str, JsonValue]


class FleetMcpServer:
    """Projects registered services into MCP tools with strict capability-tier enforcement."""

    def __init__(self, runtime: Runtime, *, tier: CapabilityTier = "plan_only", actor: str = "mcp-agent") -> None:
        self.runtime = runtime
        self.tier: CapabilityTier = tier
        self.actor = actor

    def list_tools(self) -> list[McpToolDefinition]:
        tools: list[McpToolDefinition] = [
            McpToolDefinition(
                name="fleet_state",
                description="Read the live state snapshot of a fleet service (dashboard, topology, rack, planner).",
                inputSchema={
                    "type": "object",
                    "properties": {"service_id": {"type": "string"}},
                    "required": ["service_id"],
                },
            )
        ]
        for service in self.runtime.services.values():
            descriptor = describe(service)
            for action in descriptor.actions:
                if action.interactive_only:
                    continue
                if TIER_ORDER[action.min_tier] > TIER_ORDER[self.tier]:
                    continue
                detail = action.description or descriptor.description
                tools.append(
                    McpToolDefinition(
                        name=f"{descriptor.id}__{action.id.replace('-', '_')}",
                        description=f"[{action.min_tier}] {action.title}: {detail}",
                        inputSchema=action.input_schema,
                    )
                )
        return tools

    async def call_tool(self, name: str, arguments: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
        if name == "fleet_state":
            service_id = arguments.get("service_id")
            if not isinstance(service_id, str) or service_id not in self.runtime.services:
                safe_sid = scrub_identifier(service_id)
                await self.runtime.record_audit(
                    actor=self.actor,
                    channel="mcp",
                    tier=self.tier,
                    action="fleet.state",
                    summary=f"Unknown service_id {safe_sid}",
                    outcome="error:404",
                )
                raise ActionError(f"unknown service_id {safe_sid}", status=404)
            await self.runtime.sync_external_changes()
            self.runtime.states.flush()
            snap = self.runtime.states.snapshot(service_id).model_dump(mode="json")
            await self.runtime.record_audit(
                actor=self.actor,
                channel="mcp",
                tier=self.tier,
                action="fleet.state",
                summary=f"Read state snapshot for {service_id}",
                outcome="ok",
            )
            return snap

        if "__" not in name:
            safe_name = scrub_identifier(name)
            safe_token = scrub_untrusted_name(name)
            await self.runtime.record_audit(
                actor=self.actor,
                channel="mcp",
                tier=self.tier,
                action=f"mcp.{safe_token}",
                summary=f"Unknown MCP tool {safe_name}",
                outcome="error:404",
            )
            raise ActionError(f"unknown MCP tool {safe_name}", status=404)
        service_id, raw_action = name.split("__", 1)
        action_id = raw_action.replace("_", "-")
        try:
            bound = self.runtime.action(service_id, action_id)
        except ActionError:
            safe_name = scrub_identifier(name)
            safe_action = scrub_untrusted_name(f"{service_id}.{action_id}")
            await self.runtime.record_audit(
                actor=self.actor,
                channel="mcp",
                tier=self.tier,
                action=safe_action,
                summary=f"Unknown MCP action {safe_name}",
                outcome="error:404",
            )
            raise ActionError(f"unknown action {safe_name}", status=404) from None

        if bound.meta.interactive_only:
            await self.runtime.record_audit(
                actor=self.actor,
                channel="mcp",
                tier=self.tier,
                action=f"{service_id}.{action_id}",
                summary=f"Denied interactive-only action {bound.meta.title}",
                outcome="denied:403",
            )
            raise ActionError(
                f"tool {name!r} is interactive-only (UI/CLI) and cannot be invoked via MCP",
                status=403,
            )

        if TIER_ORDER[bound.meta.min_tier] > TIER_ORDER[self.tier]:
            await self.runtime.record_audit(
                actor=self.actor,
                channel="mcp",
                tier=self.tier,
                action=f"{service_id}.{action_id}",
                summary=f"Denied: requires tier {bound.meta.min_tier}",
                outcome="denied:403",
            )
            raise ActionError(
                f"tool {name!r} requires capability tier {bound.meta.min_tier!r}, session has {self.tier!r}",
                status=403,
            )

        result = await self.runtime.invoke(
            service_id,
            action_id,
            dict(arguments),
            actor=self.actor,
            channel="mcp",
            tier=self.tier,
        )
        return result.model_dump(mode="json")

    async def handle_jsonrpc(self, request: Mapping[str, Any]) -> dict[str, Any] | None:
        method = request.get("method")
        has_id = "id" in request
        req_id = request.get("id")
        if request.get("jsonrpc") != "2.0":
            return {
                "jsonrpc": "2.0",
                "id": req_id if has_id else None,
                "error": {"code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'"},
            }
        # JSON-RPC 2.0 notifications omit `id` and must never receive a response.
        if not has_id:
            return None
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "homelab-fleet", "version": "0.1.0"},
                },
            }
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": [tool.model_dump(mode="json") for tool in self.list_tools()]},
            }
        if method == "tools/call":
            params = request.get("params")
            if not isinstance(params, Mapping):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params"},
                }
            tool_name = str(params.get("name", ""))
            raw_args = params.get("arguments")
            args: Any = {} if raw_args is None else raw_args
            if not isinstance(args, Mapping):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Tool arguments must be an object"},
                }
            try:
                payload = await self.call_tool(tool_name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2, sort_keys=True)}],
                        "isError": False,
                    },
                }
            except ActionError as error:
                safe_msg = scrub_secrets_in_text(error.message)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"[HTTP {error.status}] {safe_msg}"}],
                        "isError": True,
                    },
                }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {scrub_untrusted_name(method)}"},
        }

    async def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
        reader = stdin or sys.stdin
        writer = stdout or sys.stdout
        while True:
            line = await asyncio.to_thread(reader.readline)
            if not line:
                break
            raw = line.strip()
            if not raw:
                continue
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as error:
                response: dict[str, Any] | None = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {error.msg}"},
                }
            else:
                if not isinstance(parsed, Mapping):
                    response = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
                    }
                else:
                    try:
                        response = await self.handle_jsonrpc(parsed)
                    except Exception:
                        response = (
                            {
                                "jsonrpc": "2.0",
                                "id": parsed.get("id"),
                                "error": {"code": -32603, "message": "Internal server error"},
                            }
                            if "id" in parsed
                            else None
                        )
            if response is not None:
                writer.write(json.dumps(response) + "\n")
                writer.flush()
