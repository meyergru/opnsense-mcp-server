"""Report evidence and dispatch outcomes without reproducing firewall business logic."""

from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import ToolResult
from mcp.types import CallToolRequestParams


@dataclass
class MutationTrace:
    intent: bool = False
    attempts: list[str] = field(default_factory=list)


trace: ContextVar[MutationTrace | None] = ContextVar("mutation_trace", default=None)


def mark_intent() -> None:
    active = trace.get()
    if active is not None:
        active.intent = True


def response_outcome(result: object) -> str:
    """An affirmative reply acknowledges a request, never proves its effect."""
    if not isinstance(result, dict):
        return "unknown"
    if result.get("error"):
        return "unknown"
    if result.get("status") in ("ok", "success") or result.get("result") in (
        "saved",
        "deleted",
        "changed",
        "ok",
        "success",
    ):
        return "accepted"
    return "unknown"


def mutation_outcome(active: MutationTrace, *, tool_error: bool) -> str:
    if not active.attempts:
        return "blocked" if tool_error else "noop"
    if "unknown" in active.attempts:
        return "unknown"
    if all(value == "blocked" for value in active.attempts):
        return "blocked"
    if tool_error or "blocked" in active.attempts:
        return "unknown"
    return "accepted"


def read_completeness(result: dict[str, Any], name: str, *, is_error: bool = False) -> dict[str, Any]:
    """Mark known omissions and unverified collection coverage."""
    reasons: list[dict[str, str]] = []

    def add(code: str, scope: str) -> None:
        reason = {"code": code, "scope": scope}
        if reason not in reasons and len(reasons) < 20:
            reasons.append(reason)

    def visit(value: object, scope: str) -> None:
        if isinstance(value, dict):
            if value.get("partial") is True or value.get("complete") is False:
                add("partial_result", scope)
            if value.get("available") is False or value.get("state") in ("unavailable", "not_available"):
                add("section_unavailable", scope)
            rows = value.get("rows", value.get("items"))
            if isinstance(rows, list):
                total = value.get("total")
                if type(total) is int and total > len(rows):
                    add("truncated", scope)
                if value.get("has_more") is True or value.get("hasMore") is True:
                    add("truncated", scope)
                if name != "opn_list_targets":
                    add("visibility_unverified", "upstream_acl")
            for key, child in value.items():
                if (key == "truncated" or key.endswith("_truncated") or key == "truncated_fields") and child:
                    add("truncated", scope)
                elif isinstance(child, (dict, list)):
                    visit(child, scope)
        elif isinstance(value, list):
            for item in value:
                visit(item, scope)

    visit(result, "result")
    if is_error or result.get("ok") is False or result.get("error"):
        error = result.get("error")
        code = (
            "permission_denied"
            if isinstance(error, dict) and error.get("type") == "permission_denied"
            else "read_failed"
        )
        add(code, "result")
    if name == "opn_system_status":
        product = result.get("product")
        version = product.get("product_version") if isinstance(product, dict) else result.get("product_version")
        if not isinstance(version, str) or not version.strip():
            add("required_field_unavailable", "product_version")
    return {**result, "complete": not reasons, "incomplete_reasons": reasons}


class ResultIntegrityMiddleware(Middleware):
    """One independent trace per MCP call; reads never imply a write from HTTP verb alone."""

    async def on_call_tool(
        self,
        context: MiddlewareContext[CallToolRequestParams],
        call_next: CallNext[CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        active = MutationTrace()
        token = trace.set(active)
        try:
            result = await call_next(context)
        finally:
            trace.reset(token)
        data = result.structured_content
        if not isinstance(data, dict):
            return result
        name = context.message.name
        if name == "opn_monitor_firmware_update":
            # The global firmware log cannot be correlated to a specific job.
            state = "running" if data.get("state") == "running" else "unknown"
            data = {**data, "mutation_status": state, "retry_safe": False}
        if active.intent or active.attempts:
            outcome = mutation_outcome(active, tool_error=bool(result.is_error or data.get("error")))
            data = {**data, "mutation_status": outcome, "retry_safe": False}
        else:
            data = read_completeness(data, name, is_error=result.is_error)
        return ToolResult(structured_content=data, is_error=result.is_error)
