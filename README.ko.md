# workflow-gate-mcp

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-workflow-gate-mcp-7bfb9d79/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-workflow-gate-mcp-7bfb9d79)

[![Glama](https://glama.ai/mcp/servers/voni1004-png/workflow-gate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/voni1004-png/workflow-gate-mcp)

**GitHub Actions 워크플로우**(`.github/workflows/*.yml`)를 GitHub API·셸 실행·네트워크 없이 오프라인으로 감사하는 MCP 서버 겸 CLI입니다. 표현식 인젝션, pwn-request 패턴(`pull_request_target`, `workflow_run`, `issue_comment`), 하드코딩 토큰·웹훅 URL·시크릿, SHA 미고정 액션, 과도한 `GITHUB_TOKEN` 권한, Job 의존 그래프 문제를 점검하고 두 버전 간 워크플로우 리스크 변화를 비교합니다.

mcp-name: io.github.voni1004-png/workflow-gate-mcp

## AI 에이전트용

- 탐색 파일: [`llms.txt`](llms.txt), [`skills/workflow-gate/SKILL.md`](skills/workflow-gate/SKILL.md), [`server.json`](server.json), [`smithery.yaml`](smithery.yaml), [`mcp.json`](mcp.json), [`.mcp.json`](.mcp.json)
- GitHub에서 바로 실행(PyPI 등록 전에도 동작):
  ```bash
  uvx --from git+https://github.com/voni1004-png/workflow-gate-mcp.git workflow-gate-mcp
  ```
- PyPI 등록 후: `uvx workflow-gate-mcp`
- 모든 툴은 `schema_version`, `ok`, `status`(PASS/WARN/FAIL), `summary`, `issues[]`(`code`, `severity`, `location`, `message`, `fix_hint`), `next_action`, `truncated`를 담은 JSON을 반환합니다.
- 입력: `WORKFLOWGATE_ALLOWED_DIRS`(기본 현재 디렉터리) 안의 워크플로우 파일 또는 `.github/workflows` 같은 디렉터리, 또는 `workflow_content` 인라인 텍스트.

## 툴

| 툴 | 용도 |
|---|---|
| `workflow_audit_security` | 표현식 인젝션, 권한 있는 트리거에서의 신뢰할 수 없는 PR 코드 체크아웃, 하드코딩 토큰·웹훅·시크릿(값은 반환하지 않음), `toJSON(secrets)`, `curl \| sh` 등을 감사합니다. |
| `workflow_check_pinning` | `uses:` 액션이 40자 커밋 SHA로 고정됐는지 확인하고 로컬·docker·재사용 워크플로우·1st-party·3rd-party를 구분합니다. |
| `workflow_audit_permissions` | 최상위 `permissions` 누락, `write-all`, Job별 실효 권한, 불필요해 보이는 write 권한, `persist-credentials: false` 누락을 점검합니다. |
| `workflow_validate_dag` | `needs` 순환·존재하지 않는 Job 참조, 도달 불가 Job, `timeout-minutes`·`concurrency` 누락 등을 검증합니다. |
| `workflow_diff_risk` | 기준선 대비 변경분의 리스크 증감(INCREASED/UNCHANGED/DECREASED)을 비교합니다. |

## CLI

```bash
uvx --from git+https://github.com/voni1004-png/workflow-gate-mcp.git workflow-gate security .github/workflows/ci.yml --json
uvx --from git+https://github.com/voni1004-png/workflow-gate-mcp.git workflow-gate diff ci.base.yml ci.yml --json
```

종료 코드: `0` PASS/WARN, `1` FAIL, `3` 입력·보안 오류.

## 보안 기본값

- 완전 오프라인 정적 분석이며 GitHub API 호출과 스크립트 실행을 하지 않습니다.
- 경로는 `WORKFLOWGATE_ALLOWED_DIRS`로 제한되고 `..`, 심볼릭 링크/정션, UNC, URL, `~` 등은 거부됩니다.
- 파일 2 MiB, 20,000줄 상한, YAML 깊이·노드·별칭·전개 크기 상한, 중복 키·커스텀 태그·멀티문서 거부.
- Zero-Leak: 시크릿·토큰·웹훅 값은 절대 반환하지 않고 변수명·위치·패턴 종류만 보고합니다.

## 한계

휴리스틱 정적 규칙이며, 40자 SHA가 해당 저장소의 공식 커밋인지(impostor commit)는 오프라인에서 검증할 수 없습니다. 다른 파일의 컴포지트 액션·재사용 워크플로우는 따라가지 않습니다.

## 라이선스

MIT
