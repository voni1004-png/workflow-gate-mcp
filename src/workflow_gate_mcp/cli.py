"""CLI for workflow-gate-mcp."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from . import service as svc


def _common(p: argparse.ArgumentParser, strict: bool = True) -> None:
    p.add_argument("--json", action="store_true", help="print the machine-readable JSON envelope")
    p.add_argument("--verbose", action="store_true", help="return more issues (up to 200)")
    p.add_argument("--max-issues", type=int, default=None, help="limit the number of returned issues (1-200)")
    p.add_argument("--allowed-dir", action="append", default=None, help="allowed directory (repeatable; sets WORKFLOWGATE_ALLOWED_DIRS)")
    if strict:
        p.add_argument("--strict", action="store_true", help="treat MEDIUM/LOW findings as failures")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="workflow-gate", description="Offline GitHub Actions workflow security, pinning, permissions, DAG and risk-diff gate for AI agents.")
    ap.add_argument("--version", action="version", version=f"workflow-gate {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, hlp in (("security", "audit a workflow for injection, pwn-request, secrets and remote scripts"),
                      ("pinning", "check that actions are pinned to full commit SHAs"),
                      ("permissions", "audit GITHUB_TOKEN permissions"),
                      ("dag", "validate the job dependency graph and timeouts")):
        p = sub.add_parser(name, help=hlp)
        p.add_argument("workflow", nargs="?", default=None, help="workflow file or directory (default: .github/workflows)")
        _common(p)
    p = sub.add_parser("diff", help="compare risk between base and head workflow files")
    p.add_argument("base")
    p.add_argument("head")
    _common(p, strict=False)
    sub.add_parser("serve", help="run the MCP stdio server")
    return ap


def _print_human(res: dict) -> None:
    print(f"[{res['status']}] {res['tool']}: {res['summary'].get('headline', '')}")
    for i in res.get("issues", []):
        tag = f"({i['change']}) " if i.get("change") else ""
        print(f"  - {i['severity']:8} {i['code']} {tag}{i.get('location') or ''} {i['message']}")
    if res.get("next_action"):
        print(f"  next: {res['next_action']}")
    if res.get("truncated"):
        print("  (output truncated; use --verbose or --json)")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass
    a = build_parser().parse_args(argv)
    if a.cmd == "serve":
        from .server import main as serve

        serve()
        return 0
    if a.allowed_dir:
        os.environ["WORKFLOWGATE_ALLOWED_DIRS"] = os.pathsep.join(a.allowed_dir)
    common = {"verbose": a.verbose, "max_issues": a.max_issues}
    strict = getattr(a, "strict", False)
    if a.cmd == "security":
        res = svc.run_guarded(svc.T_SEC, svc.workflow_audit_security, workflow_path=a.workflow, strict=strict, **common)
    elif a.cmd == "pinning":
        res = svc.run_guarded(svc.T_PIN, svc.workflow_check_pinning, workflow_path=a.workflow, strict=strict, **common)
    elif a.cmd == "permissions":
        res = svc.run_guarded(svc.T_PERM, svc.workflow_audit_permissions, workflow_path=a.workflow, strict=strict, **common)
    elif a.cmd == "dag":
        res = svc.run_guarded(svc.T_DAG, svc.workflow_validate_dag, workflow_path=a.workflow, strict=strict, **common)
    else:
        res = svc.run_guarded(svc.T_DIFF, svc.workflow_diff_risk, base_path=a.base, head_path=a.head, **common)
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        _print_human(res)
    if res.get("error"):
        return 3
    if res["status"] == "FAIL":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
