"""Unit tests for individual ZFS boot-environment MCP tools."""

from __future__ import annotations

from dataclasses import replace
from unittest.mock import AsyncMock, call

import httpx
import pytest

from opnsense_mcp.api_client import OPNsenseAPIError, WriteDisabledError
from opnsense_mcp.result_integrity import MutationTrace, trace
from opnsense_mcp.tools.snapshots import (
    opn_create_snapshot,
    opn_delete_snapshot,
    opn_get_snapshot,
    opn_list_snapshots,
    opn_snapshot_supported,
)

UUID = "123e4567-e89b-32d3-a456-426614174000"
INACTIVE = {"uuid": UUID, "name": "before-update", "active": "-"}


async def test_snapshot_support_is_read_only(mock_api, mock_ctx):
    mock_api.get = AsyncMock(return_value={"supported": True})
    result = await opn_snapshot_supported(mock_ctx)
    assert result == {"supported": True}
    mock_api.get.assert_awaited_once_with("snapshots.is_supported")


async def test_list_snapshots_is_read_only(mock_api, mock_ctx):
    mock_api.get = AsyncMock(return_value={"rows": [{"name": "26.7.8_2"}]})
    result = await opn_list_snapshots(mock_ctx)
    assert result["rows"][0]["name"] == "26.7.8_2"
    mock_api.get.assert_awaited_once_with("snapshots.search")


async def test_get_snapshot_validates_uuid(mock_api, mock_ctx):
    mock_api.get = AsyncMock(return_value={"name": "26.7.8_2"})
    assert await opn_get_snapshot(mock_ctx, "bad-id") == {"error": "Invalid snapshot UUID"}
    mock_api.get.assert_not_awaited()
    result = await opn_get_snapshot(mock_ctx, "123e4567-e89b-12d3-a456-426614174000")
    assert result["name"] == "26.7.8_2"
    mock_api.get.assert_awaited_once_with("snapshots.get", path_suffix="123e4567-e89b-12d3-a456-426614174000")


async def test_snapshot_creation_is_denied_in_read_only_mode(mock_api, mock_ctx):
    mock_api.get = AsyncMock()
    mock_api.post = AsyncMock()
    with pytest.raises(WriteDisabledError):
        await opn_create_snapshot(mock_ctx, name="26.7.8_2")
    mock_api.get.assert_not_awaited()
    mock_api.post.assert_not_awaited()


async def test_snapshot_creation_requires_zfs(mock_api_writes, mock_ctx_writes):
    mock_api_writes.get = AsyncMock(return_value={"supported": False})
    mock_api_writes.post = AsyncMock()
    result = await opn_create_snapshot(mock_ctx_writes, name="26.7.8_2")
    assert "error" in result
    mock_api_writes.post.assert_not_awaited()


async def test_snapshot_creation_is_primitive_without_activation(mock_api_writes, mock_ctx_writes):
    mock_api_writes.get = AsyncMock(return_value={"supported": True})
    mock_api_writes.post = AsyncMock(return_value={"status": "ok"})
    result = await opn_create_snapshot(mock_ctx_writes, name="26.7.8_2")
    assert result == {"status": "ok"}
    mock_api_writes.get.assert_awaited_once_with("snapshots.is_supported")
    mock_api_writes.post.assert_awaited_once_with("snapshots.add", {"name": "26.7.8_2", "note": ""})


@pytest.mark.parametrize("name", [".", "..", "name with spaces", "../tmp", "a" * 81])
async def test_snapshot_name_rejected_before_network(mock_api_writes, mock_ctx_writes, name):
    mock_api_writes.get = AsyncMock()
    mock_api_writes.post = AsyncMock()
    result = await opn_create_snapshot(mock_ctx_writes, name=name)
    assert "error" in result
    mock_api_writes.get.assert_not_awaited()
    mock_api_writes.post.assert_not_awaited()


async def test_snapshot_creation_allowed_by_narrow_maintenance_policy(mock_api, mock_ctx):
    mock_api._config = replace(mock_api._config, maintenance_enabled=True)
    mock_api.get = AsyncMock(return_value={"supported": True})
    mock_api.post = AsyncMock(return_value={"status": "ok"})
    result = await opn_create_snapshot(mock_ctx, name="26.7.8_2")
    assert result["status"] == "ok"
    mock_api.post.assert_awaited_once_with("snapshots.add", {"name": "26.7.8_2", "note": ""})


async def test_delete_blocked_before_preflight_on_read_only_site(mock_api, mock_ctx):
    with pytest.raises(WriteDisabledError):
        await opn_delete_snapshot(mock_ctx, UUID, confirm=True)
    mock_api._client.get.assert_not_awaited()
    mock_api._client.post.assert_not_awaited()


@pytest.mark.parametrize("uuid", ["", "before-update", "deadbeef", "../" + UUID, UUID + "/other", UUID + "\n"])
async def test_delete_requires_one_snapshot_uuid(mock_api_writes, mock_ctx_writes, uuid):
    result = await opn_delete_snapshot(mock_ctx_writes, uuid, confirm=True)
    assert "error" in result
    mock_api_writes._client.get.assert_not_awaited()
    mock_api_writes._client.post.assert_not_awaited()


async def test_delete_requires_explicit_confirmation(mock_api_writes, mock_ctx_writes):
    result = await opn_delete_snapshot(mock_ctx_writes, UUID)
    assert "confirm=true" in result["error"]
    mock_api_writes._client.get.assert_not_awaited()
    mock_api_writes._client.post.assert_not_awaited()


@pytest.mark.parametrize("support", [None, {}, {"supported": False}, {"supported": "true"}])
async def test_delete_requires_zfs(mock_api_writes, mock_ctx_writes, support):
    mock_api_writes.get = AsyncMock(return_value=support)
    result = await opn_delete_snapshot(mock_ctx_writes, UUID, confirm=True)
    assert "error" in result
    mock_api_writes.get.assert_awaited_once_with("snapshots.is_supported")
    mock_api_writes._client.post.assert_not_awaited()


@pytest.mark.parametrize(
    "listing",
    [
        None,
        {"total": 0, "rows": []},
        {"total": 1, "rows": [{"uuid": UUID}]},
        {"total": 1, "rows": [dict(INACTIVE, uuid="unrelated")]},
        {"total": 2, "rows": [INACTIVE]},
        {"total": 2, "rows": [INACTIVE, dict(INACTIVE, name="same-second")]},
        {"total": 2, "rows": [INACTIVE, None]},
        {"total": 1, "rows": [INACTIVE], "partial": True},
        {"total": 1, "rows": [INACTIVE], "error": "failed"},
        *[{"total": 1, "rows": [dict(INACTIVE, active=flag)]} for flag in ("N", "R", "NR", "T", "", None)],
    ],
)
async def test_delete_rejects_unsafe_or_ambiguous_snapshot(mock_api_writes, mock_ctx_writes, listing):
    mock_api_writes.get = AsyncMock(side_effect=[{"supported": True}, listing])
    result = await opn_delete_snapshot(mock_ctx_writes, UUID, confirm=True)
    assert "error" in result
    mock_api_writes._client.post.assert_not_awaited()


@pytest.mark.parametrize("maintenance", [False, True])
@pytest.mark.parametrize("snake_case", [False, True])
async def test_delete_resolves_one_exact_uuid_and_tracks_write(mock_api, mock_ctx, maintenance, snake_case):
    mock_api._config = replace(mock_api._config, allow_writes=not maintenance, maintenance_enabled=maintenance)
    mock_api._use_snake_case = snake_case
    rows = [{"uuid": "124e4567-e89b-32d3-a456-426614174000", "active": "NR"}, INACTIVE]
    mock_api._client.get.side_effect = [
        httpx.Response(200, json={"supported": True}),
        httpx.Response(200, json={"total": 2, "rows": rows}),
    ]
    mock_api._client.post.return_value = httpx.Response(200, json={"status": "ok"})
    active = MutationTrace()
    token = trace.set(active)
    try:
        result = await opn_delete_snapshot(mock_ctx, UUID, confirm=True)
    finally:
        trace.reset(token)
    assert result == {"status": "ok", "uuid": UUID}
    assert active.intent and active.attempts == ["accepted"]
    assert mock_api._client.get.await_args_list == [
        call("/core/snapshots/is_supported"),
        call("/core/snapshots/search"),
    ]
    mock_api._client.post.assert_awaited_once_with(f"/core/snapshots/del/{UUID}", json=None)


@pytest.mark.parametrize("reply", [None, {}, {"status": "failed"}, {"status": "ok", "error": "failure"}])
async def test_delete_does_not_claim_success_on_bad_reply(mock_api_writes, mock_ctx_writes, reply):
    mock_api_writes.get = AsyncMock(side_effect=[{"supported": True}, {"total": 1, "rows": [INACTIVE]}])
    mock_api_writes.post = AsyncMock(return_value=reply)
    result = await opn_delete_snapshot(mock_ctx_writes, UUID, confirm=True)
    assert "error" in result
    mock_api_writes.post.assert_awaited_once_with("snapshots.del", path_suffix=UUID)


async def test_delete_timeout_is_not_retried(mock_api_writes, mock_ctx_writes):
    mock_api_writes.get = AsyncMock(side_effect=[{"supported": True}, {"total": 1, "rows": [INACTIVE]}])
    mock_api_writes._client.post.side_effect = httpx.ReadTimeout("timeout")
    with pytest.raises(OPNsenseAPIError):
        await opn_delete_snapshot(mock_ctx_writes, UUID, confirm=True)
    mock_api_writes._client.post.assert_awaited_once()
