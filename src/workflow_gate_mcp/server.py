"""MCP stdio server for workflow-gate-mcp."""

from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

from . import service as svc

mcp = FastMCP("workflow-gate-mcp")


def _dump(res: dict) -> str:
    return json.dumps(res, ensure_ascii=False)


@mcp.tool()
def workflow_audit_security(workflow_path: str | None = None, workflow_content: str | None = None, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Audit GitHub Actions workflow YAML offline for security risks: expression injection (untrusted github.event.* contexts interpolated into run/script, including bracket notation, case variants and env-then-eval/GITHUB_ENV sinks), pull_request_target/workflow_run/issue_comment checking out untrusted PR code or artifacts, local actions after untrusted checkout, hardcoded tokens/webhook URLs/literal secrets (values never returned), toJSON(secrets), secrets: inherit, curl|sh remote scripts, self-hosted runners on externally triggerable events. workflow_path may be a file or a directory such as .github/workflows (inside WORKFLOWGATE_ALLOWED_DIRS); or pass workflow_content. Returns a PASS/WARN/FAIL envelope with a 0-100 score."""
    return _dump(svc.run_guarded(svc.T_SEC, svc.workflow_audit_security, workflow_path=workflow_path, workflow_content=workflow_content, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def workflow_check_pinning(workflow_path: str | None = None, workflow_content: str | None = None, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Check that every 'uses:' action is pinned to a full 40-character commit SHA. Classifies local (./), docker:// (needs @sha256 digest), reusable workflows (owner/repo/.github/workflows/..), first-party (actions/, github/) and third-party actions; third-party and reusable refs on tags/branches are HIGH, first-party LOW. Also checks job container and service images for digest pinning. Give workflow_path (file or directory) or workflow_content."""
    return _dump(svc.run_guarded(svc.T_PIN, svc.workflow_check_pinning, workflow_path=workflow_path, workflow_content=workflow_content, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def workflow_audit_permissions(workflow_path: str | None = None, workflow_content: str | None = None, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Audit GITHUB_TOKEN permissions: missing top-level permissions (implicit defaults), write-all, job permissions overriding workflow permissions (effective per-job model), possibly unused contents/id-token/packages write scopes (heuristic), write permissions under pull_request_target/workflow_run/issue_comment, and actions/checkout without persist-credentials: false. Give workflow_path (file or directory) or workflow_content."""
    return _dump(svc.run_guarded(svc.T_PERM, svc.workflow_audit_permissions, workflow_path=workflow_path, workflow_content=workflow_content, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def workflow_validate_dag(workflow_path: str | None = None, workflow_content: str | None = None, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Validate the job dependency graph and operational stability: needs cycles, needs referencing unknown jobs, self/duplicate/invalid needs, unreachable jobs (if: false and propagation), the quoted if: 'false' truthy trap, missing timeout-minutes, missing concurrency, missing runs-on/steps, reusable-workflow caller jobs that also define steps/runs-on, invalid or case-conflicting job ids. Returns a topological order. Give workflow_path (file or directory) or workflow_content."""
    return _dump(svc.run_guarded(svc.T_DAG, svc.workflow_validate_dag, workflow_path=workflow_path, workflow_content=workflow_content, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def workflow_diff_risk(base_path: str | None = None, head_path: str | None = None, base_content: str | None = None, head_content: str | None = None, verbose: bool = False, max_issues: int | None = None) -> str:
    """Compare an old (base) and new (head) workflow file and report whether risk INCREASED, UNCHANGED or DECREASED: score change, new and resolved findings across security, pinning, permissions and DAG checks (multiset comparison, line shifts ignored), new CRITICAL/HIGH findings, and escalations such as added privileged triggers, increased write permissions, new third-party actions, self-hosted runners or secrets: inherit."""
    return _dump(svc.run_guarded(svc.T_DIFF, svc.workflow_diff_risk, base_path=base_path, head_path=head_path, base_content=base_content, head_content=head_content, verbose=verbose, max_issues=max_issues))


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
