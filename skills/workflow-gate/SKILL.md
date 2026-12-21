---
name: workflow-gate
description: Audit GitHub Actions workflows offline for expression injection, pwn-request patterns, hardcoded secrets, unpinned actions, token permissions and job DAG problems, and diff workflow risk between versions, using the workflow-gate-mcp MCP server or CLI.
---

# workflow-gate skill

Use this skill when a repository contains GitHub Actions workflows (`.github/workflows/*.yml` / `*.yaml`) and you need to check them after generating or editing them, or before merging a PR that changes them.

## Start the server
```
uvx --from git+https://github.com/voni1004-png/workflow-gate-mcp.git workflow-gate-mcp
```
Set `WORKFLOWGATE_ALLOWED_DIRS` to the project directory if it is not the working directory.

## Tools
| Tool | Use when |
|---|---|
| `workflow_audit_security` | A workflow was created or changed: expression injection, pull_request_target/workflow_run checkout of PR code, hardcoded tokens/webhooks/secrets, curl\|sh |
| `workflow_check_pinning` | Check that `uses:` actions and reusable workflows are pinned to full commit SHAs |
| `workflow_audit_permissions` | Check missing permissions, write-all, unnecessary write scopes, persist-credentials |
| `workflow_validate_dag` | Check needs cycles, unknown jobs, unreachable jobs, missing timeouts/concurrency |
| `workflow_diff_risk` | Before merging: compare old vs new workflow, verdict INCREASED / UNCHANGED / DECREASED |

## Workflow
1. Call `workflow_audit_security` (file, directory such as `.github/workflows`, or inline content).
2. Call `workflow_check_pinning` on the same input.
3. Call `workflow_audit_permissions`.
4. Call `workflow_validate_dag`.
5. Fix CRITICAL/HIGH issues using each issue's `fix_hint`, then re-run.
6. Call `workflow_diff_risk` with base and head to confirm risk did not increase.

## Reading results
- `status`: PASS / WARN / FAIL. `ok=false` with `error` means an input or security error.
- `issues[]` sorted by severity; default max 20, use `verbose=true` for up to 200.
- Secret values are never included in results.
- `next_action` suggests the next step.

## CLI
```
uvx --from git+https://github.com/voni1004-png/workflow-gate-mcp.git workflow-gate security .github/workflows --json
uvx --from git+https://github.com/voni1004-png/workflow-gate-mcp.git workflow-gate diff base.yml head.yml --json
```
