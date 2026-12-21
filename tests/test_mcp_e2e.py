"""Real MCP stdio client-server end-to-end tests for workflow-gate-mcp."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from conftest import BAD, GOOD, SECRETS, codes, write

TOOLS = ["workflow_audit_permissions", "workflow_audit_security", "workflow_check_pinning", "workflow_diff_risk", "workflow_validate_dag"]


def _payload(result) -> dict:
    if getattr(result, "structuredContent", None):
        sc = result.structuredContent
        if isinstance(sc, dict) and "result" in sc and isinstance(sc["result"], str):
            return json.loads(sc["result"])
    return json.loads(result.content[0].text)


def test_mcp_stdio_all_5_tools_e2e(ws: Path) -> None:
    async def _run() -> None:
        env = dict(os.environ)
        env["WORKFLOWGATE_ALLOWED_DIRS"] = str(ws)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        params = StdioServerParameters(command=sys.executable, args=["-m", "workflow_gate_mcp"], env=env, cwd=str(ws))
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert sorted(t.name for t in tools.tools) == TOOLS
                for t in tools.tools:
                    assert t.description and t.inputSchema

                res = _payload(await session.call_tool("workflow_audit_security", {"workflow_path": "good.yml"}))
                assert res["status"] == "PASS", res
                res = _payload(await session.call_tool("workflow_audit_security", {"workflow_path": "bad.yml", "verbose": True}))
                assert res["status"] == "FAIL" and "WFS_UNTRUSTED_CHECKOUT" in codes(res)
                for v in SECRETS:
                    assert v not in json.dumps(res)
                res = _payload(await session.call_tool("workflow_check_pinning", {"workflow_path": "bad.yml"}))
                assert "WFP_UNPINNED_REUSABLE_WORKFLOW" in codes(res)
                res = _payload(await session.call_tool("workflow_check_pinning", {"workflow_content": GOOD}))
                assert res["status"] == "PASS"
                res = _payload(await session.call_tool("workflow_audit_permissions", {"workflow_path": "bad.yml"}))
                assert "WFPM_WRITE_ALL" in codes(res)
                res = _payload(await session.call_tool("workflow_validate_dag", {"workflow_content": "on: push\njobs:\n  a:\n    needs: b\n    runs-on: x\n    steps: [{run: e}]\n  b:\n    needs: a\n    runs-on: x\n    steps: [{run: e}]\n"}))
                assert "WFD_CYCLE" in codes(res)
                res = _payload(await session.call_tool("workflow_diff_risk", {"base_path": "good.yml", "head_path": "bad.yml"}))
                assert res["summary"]["verdict"] == "INCREASED" and res["status"] == "FAIL"
                res = _payload(await session.call_tool("workflow_audit_security", {"workflow_path": "../good.yml"}))
                assert res["ok"] is False and codes(res) == ["WFG_PATH_DENIED"]
                res = _payload(await session.call_tool("workflow_check_pinning", {"workflow_content": "a: !custom x\n"}))
                assert res["ok"] is False

    asyncio.run(_run())


def _cli(ws: Path, *args):
    env = dict(os.environ)
    env["WORKFLOWGATE_ALLOWED_DIRS"] = str(ws)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    return subprocess.run([sys.executable, "-m", "workflow_gate_mcp.cli", *args], cwd=ws, env=env, capture_output=True, text=True)


def test_cli_exit_codes_and_json(ws: Path) -> None:
    p = _cli(ws, "security", "good.yml", "--json")
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["status"] == "PASS"
    p = _cli(ws, "security", "bad.yml", "--json")
    assert p.returncode == 1 and json.loads(p.stdout)["status"] == "FAIL"
    for cmd in ("pinning", "permissions", "dag"):
        p = _cli(ws, cmd, "good.yml", "--json")
        assert p.returncode == 0, (cmd, p.stdout, p.stderr)
    p = _cli(ws, "diff", "good.yml", "bad.yml", "--json")
    assert p.returncode == 1 and json.loads(p.stdout)["summary"]["verdict"] == "INCREASED"
    p = _cli(ws, "security", "../good.yml", "--json")
    assert p.returncode == 3
    p = _cli(ws, "security", "good.yml")
    assert p.returncode == 0 and "[PASS]" in p.stdout
    p = _cli(ws, "--version")
    assert "0.1.0" in p.stdout
    p = _cli(ws, "--help")
    assert "pinning" in p.stdout and "diff" in p.stdout
