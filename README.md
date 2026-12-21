# workflow-gate-mcp

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-workflow-gate-mcp-7bfb9d79/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-workflow-gate-mcp-7bfb9d79)

[![smithery badge](https://smithery.ai/badge/workflow-gate-mcp)](https://smithery.ai/server/workflow-gate-mcp)
[![Glama](https://glama.ai/mcp/servers/voni1004-png/workflow-gate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/voni1004-png/workflow-gate-mcp)

Offline MCP server and CLI that audits **GitHub Actions workflow files** (`.github/workflows/*.yml`) for expression injection, pwn-request patterns (`pull_request_target`, `workflow_run`, `issue_comment`), hardcoded tokens, webhook URLs and secrets, unpinned actions, excessive `GITHUB_TOKEN` permissions and job-graph problems, and compares workflow risk between two versions. It never calls the GitHub API, never runs a shell, and never uses the network.

mcp-name: io.github.voni1004-png/workflow-gate-mcp

## For AI Agents

- **Discovery files**: [`llms.txt`](llms.txt), [`skills/workflow-gate/SKILL.md`](skills/workflow-gate/SKILL.md), [`server.json`](server.json), [`smithery.yaml`](smithery.yaml), [`mcp.json`](mcp.json), [`.mcp.json`](.mcp.json).
- **Run from GitHub (works now, before PyPI publication)**:
  ```bash
  uvx --from git+https://github.com/voni1004-png/workflow-gate-mcp.git workflow-gate-mcp
  ```
- **Run from PyPI (after publication)**: `uvx workflow-gate-mcp`
- **Machine-friendly output**: every tool returns a JSON envelope with `schema_version`, `ok`, `status` (PASS/WARN/FAIL), `summary`, `issues[]` (`code`, `severity`, `location`, `message`, `fix_hint`), `next_action`, `truncated`; structured error codes (`WFG_*`, `WFY_*`) tell the agent what to fix next. Use `max_issues` / `verbose` to control token usage.
- **Inputs**: pass a workflow file or a directory such as `.github/workflows` inside `WORKFLOWGATE_ALLOWED_DIRS` (default: current directory; in GUI MCP clients whose working directory is the app folder, set it to the absolute project path), or inline `workflow_content`. With no input, `./.github/workflows` is scanned.

### MCP client configuration
```json
{
  "mcpServers": {
    "workflow-gate": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/voni1004-png/workflow-gate-mcp.git", "workflow-gate-mcp"],
      "env": { "WORKFLOWGATE_ALLOWED_DIRS": "." }
    }
  }
}
```

## Tools

| Tool | Purpose |
|---|---|
| `workflow_audit_security` | Expression injection (untrusted `github.event.*` contexts in `run:`/scripts, bracket and case variants, `env` then `eval`/`sh -c`/`GITHUB_ENV`/cmd `%VAR%` sinks), `pull_request_target`/`workflow_run`/`issue_comment` checking out untrusted PR code, local actions after untrusted checkout, `workflow_run` artifact downloads, hardcoded tokens/webhook URLs/literal secrets (values withheld), `toJSON(secrets)`, `secrets: inherit`, `curl \| sh`, self-hosted runners on externally triggerable events. 0-100 score. |
| `workflow_check_pinning` | `uses:` pinned to a full 40-character commit SHA? Classifies local, `docker://`, reusable workflows, first-party (`actions/`, `github/`) and third-party actions; also checks job `container` and `services` images for digest pinning. |
| `workflow_audit_permissions` | Missing top-level `permissions` (implicit defaults), `write-all`, effective per-job permissions (job permissions replace workflow permissions), possibly unused `contents`/`id-token`/`packages: write` (heuristic), write permissions under privileged triggers, `actions/checkout` without `persist-credentials: false`. |
| `workflow_validate_dag` | `needs` cycles, unknown/self/duplicate needs, unreachable jobs (`if: false` and propagation), the quoted `if: 'false'` truthy trap, missing `timeout-minutes`, missing `concurrency`, missing `runs-on`/`steps`, reusable-workflow caller conflicts, invalid job ids; returns a topological order. |
| `workflow_diff_risk` | Compare old vs new workflow: verdict `INCREASED` / `UNCHANGED` / `DECREASED`, score change, new and resolved findings across the four checks (multiset comparison, line shifts ignored), new CRITICAL/HIGH findings, escalations (privileged triggers, write permissions, new third-party actions, self-hosted runners, `secrets: inherit`). |

## CLI

```bash
uvx --from git+https://github.com/voni1004-png/workflow-gate-mcp.git workflow-gate security .github/workflows/ci.yml --json
uvx --from git+https://github.com/voni1004-png/workflow-gate-mcp.git workflow-gate pinning .github/workflows --json
uvx --from git+https://github.com/voni1004-png/workflow-gate-mcp.git workflow-gate permissions .github/workflows/ci.yml --json
uvx --from git+https://github.com/voni1004-png/workflow-gate-mcp.git workflow-gate dag .github/workflows/ci.yml --json
uvx --from git+https://github.com/voni1004-png/workflow-gate-mcp.git workflow-gate diff ci.base.yml ci.yml --json
```

Exit codes: `0` PASS/WARN, `1` FAIL, `3` input or security error.

## Response format

```json
{
  "schema_version": "1.0.0",
  "ok": false,
  "tool": "workflow_audit_security",
  "status": "FAIL",
  "summary": { "headline": "...", "score": 40, "counts": { "high_count": 3 } },
  "issues": [
    { "code": "WFS_EXPRESSION_INJECTION", "severity": "HIGH", "location": ".github/workflows/ci.yml:21", "message": "...", "fix_hint": "..." }
  ],
  "data": {},
  "next_action": "...",
  "truncated": false
}
```

Status: FAIL if any CRITICAL/HIGH issue (or any MEDIUM/LOW with `strict=true`; INFO never fails); WARN if only MEDIUM/LOW; otherwise PASS. Issues are sorted by severity before truncation, and counts/status use the full list. `workflow_diff_risk` returns FAIL when risk INCREASED with new CRITICAL/HIGH findings, a higher maximum severity, or an escalation.

## Security defaults

- Fully offline static analysis; the GitHub API is never called and workflow scripts are never executed.
- Paths are confined to `WORKFLOWGATE_ALLOWED_DIRS`; `..`, symbolic links/junctions, UNC paths, URLs, `~`, reserved names and control characters are rejected.
- Limits: 2 MiB per file (`WORKFLOWGATE_MAX_FILE_BYTES` can lower it), 20,000 lines; YAML depth 32, 20,000 nodes, 100 aliases, expanded node and character budgets, duplicate keys, custom tags and multi-document streams rejected. YAML 1.2 scalar rules keep `on:` and `no`/`yes`/`off` as written.
- Zero-leak: secret, token and webhook values are never returned; only variable names, locations and pattern kinds. YAML parse errors report line/column only, never the source snippet. The output sanitizer masks host absolute paths and known token patterns.

## Limitations

Heuristic static rules, not a full GitHub Actions semantic checker. A 40-character SHA cannot be verified offline to belong to the claimed repository (impostor commits). Composite actions, reusable workflows in other files and scripts invoked from `run:` are not followed. Cross-job taint through `needs.*.outputs` is not tracked.

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

## License

MIT
