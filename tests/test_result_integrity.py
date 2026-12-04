"""Evidence metadata and conservative mutation dispatch classification."""

from __future__ import annotations

import pytest
from fastmcp import FastMCP

from opnsense_mcp.error_results import ErrorResultMiddleware
from opnsense_mcp.result_integrity import (
    MutationTrace,
    ResultIntegrityMiddleware,
    mark_intent,
    mutation_outcome,
    read_completeness,
    response_outcome,
    trace,
)


def test_list_truncation_and_visibility():
    data = read_completeness({"rows": [{"id": 1}], "total": 2}, "opn_list_services")
    assert not data["complete"]
    assert {row["code"] for row in data["incomplete_reasons"]} == {"truncated", "visibility_unverified"}
    assert read_completeness({"sites": ["one"]}, "opn_list_targets")["complete"]


def test_missing_firmware_version_is_not_a_state():
    result = read_completeness({"product": {}}, "opn_system_status")
    assert result["complete"] is False
    assert result["incomplete_reasons"] == [{"code": "required_field_unavailable", "scope": "product_version"}]


def test_mutation_outcomes_are_not_completion():
    assert response_outcome({"status": "ok"}) == "accepted"
    assert response_outcome({"unexpected": 1}) == "unknown"
    assert mutation_outcome(MutationTrace(True, ["accepted", "blocked"]), tool_error=True) == "unknown"
    assert mutation_outcome(MutationTrace(True), tool_error=True) == "blocked"
    assert mutation_outcome(MutationTrace(True, ["unknown"]), tool_error=False) == "unknown"


@pytest.mark.asyncio
async def test_middleware_isolates_calls_and_preserves_legacy_fields():
    mcp = FastMCP("result-integrity")
    mcp.add_middleware(ResultIntegrityMiddleware())
    mcp.add_middleware(ErrorResultMiddleware())

    @mcp.tool()
    async def write() -> dict:
        mark_intent()
        active = trace.get()
        assert active is not None
        active.attempts.append("accepted")
        return {"job": {"status": "ok"}}

    @mcp.tool()
    async def read() -> dict:
        return {"rows": [], "total": 0}

    result = await mcp.call_tool("write", {})
    assert result.structured_content["mutation_status"] == "accepted"
    assert result.structured_content["job"]["status"] == "ok"
    result = await mcp.call_tool("read", {})
    assert "mutation_status" not in result.structured_content
    assert result.structured_content["complete"] is False
