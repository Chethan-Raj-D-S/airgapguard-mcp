"""Integration tests for AirgapGuard JSON-RPC stdio MCP Server."""
import json
from pathlib import Path
import pytest
from airgapguard.mcp.server import AirgapGuardMCPServer


@pytest.mark.asyncio
async def test_mcp_initialize():
    server = AirgapGuardMCPServer()
    req = {
        "jsonrpc": "2.0",
        "id": "init-1",
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test-client", "version": "1.0"},
        },
    }
    resp = await server.handle_message(req)
    assert resp["id"] == "init-1"
    assert resp["result"]["serverInfo"]["name"] == "airgapguard-mcp-server"
    assert "tools" in resp["result"]["capabilities"]


@pytest.mark.asyncio
async def test_mcp_tools_list():
    server = AirgapGuardMCPServer()
    req = {"jsonrpc": "2.0", "id": "list-1", "method": "tools/list"}
    resp = await server.handle_message(req)
    assert resp["id"] == "list-1"
    tools = resp["result"]["tools"]
    tool_names = [t["name"] for t in tools]

    assert "airgap_sanitize_text" in tool_names
    assert "airgap_desanitize_patch" in tool_names
    assert "airgap_audit_workspace" in tool_names
    assert "airgap_scan_entropy" in tool_names
    assert "airgap_generate_canary_env" in tool_names


@pytest.mark.asyncio
async def test_mcp_call_sanitize_and_desanitize():
    server = AirgapGuardMCPServer()
    sensitive_line = "CONNECT_TO=postgres://admin:secretPass123@db.prod:5432/main"

    # 1. Sanitize
    req_san = {
        "jsonrpc": "2.0",
        "id": "san-1",
        "method": "tools/call",
        "params": {
            "name": "airgap_sanitize_text",
            "arguments": {"text": sensitive_line},
        },
    }
    resp_san = await server.handle_message(req_san)
    assert resp_san["result"]["isError"] is False
    san_data = json.loads(resp_san["result"]["content"][0]["text"])
    assert "secretPass123" not in san_data["sanitized_text"]
    assert "<AIRGAP_DATABASE_URI_" in san_data["sanitized_text"]
    sid = san_data["mapping_session_id"]

    # 2. Desanitize
    req_desan = {
        "jsonrpc": "2.0",
        "id": "desan-1",
        "method": "tools/call",
        "params": {
            "name": "airgap_desanitize_patch",
            "arguments": {
                "sanitized_text": f"# Updated script\n{san_data['sanitized_text']}",
                "session_id": sid,
            },
        },
    }
    resp_desan = await server.handle_message(req_desan)
    assert resp_desan["result"]["isError"] is False
    desan_data = json.loads(resp_desan["result"]["content"][0]["text"])
    assert "secretPass123" in desan_data["restored_text"]


@pytest.mark.asyncio
async def test_mcp_call_scan_entropy():
    server = AirgapGuardMCPServer()
    req = {
        "jsonrpc": "2.0",
        "id": "ent-1",
        "method": "tools/call",
        "params": {
            "name": "airgap_scan_entropy",
            "arguments": {"text": "9xQ2$mL8#zP4!wK7@bN0&vC5*"},
        },
    }
    resp = await server.handle_message(req)
    assert resp["result"]["isError"] is False
    ent_data = json.loads(resp["result"]["content"][0]["text"])
    assert ent_data["shannon_entropy"] >= 4.3
    assert ent_data["is_high_entropy_secret"] is True


@pytest.mark.asyncio
async def test_mcp_call_canary():
    server = AirgapGuardMCPServer()
    req = {
        "jsonrpc": "2.0",
        "id": "canary-1",
        "method": "tools/call",
        "params": {"name": "airgap_generate_canary_env", "arguments": {}},
    }
    resp = await server.handle_message(req)
    assert resp["result"]["isError"] is False
    canary_data = json.loads(resp["result"]["content"][0]["text"])
    assert "DATABASE_URL" in canary_data["canary_env_vars"]
