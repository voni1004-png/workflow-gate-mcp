from __future__ import annotations

import json
from pathlib import Path

from workflow_gate_mcp import service as s

from conftest import BAD, GOOD, SECRETS, codes, write


def sec(text, **kw):
    return s.run_guarded(s.T_SEC, s.workflow_audit_security, workflow_content=text, **kw)


def pin(text, **kw):
    return s.run_guarded(s.T_PIN, s.workflow_check_pinning, workflow_content=text, **kw)


def perm(text, **kw):
    return s.run_guarded(s.T_PERM, s.workflow_audit_permissions, workflow_content=text, **kw)


def dag(text, **kw):
    return s.run_guarded(s.T_DAG, s.workflow_validate_dag, workflow_content=text, **kw)


def diff(b, h, **kw):
    return s.run_guarded(s.T_DIFF, s.workflow_diff_risk, base_content=b, head_content=h, **kw)


def wf(steps: str, on: str = "push", extra_top: str = "permissions:\n  contents: read\n") -> str:
    return f"on: {on}\n{extra_top}jobs:\n  j:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n{steps}"


# ------------------------------------------------------------ envelope

def test_good_all_pass(ws: Path):
    for fn in (s.workflow_audit_security, s.workflow_check_pinning, s.workflow_audit_permissions, s.workflow_validate_dag):
        r = fn(workflow_path="good.yml")
        assert r["status"] == "PASS", (fn.__name__, r)
        for k in ("schema_version", "ok", "status", "summary", "issues", "next_action", "truncated"):
            assert k in r


def test_bad_security(ws: Path):
    r = s.workflow_audit_security(workflow_path="bad.yml", verbose=True)
    c = codes(r)
    assert r["status"] == "FAIL"
    for code in ("WFS_UNTRUSTED_CHECKOUT", "WFS_LOCAL_ACTION_AFTER_UNTRUSTED_CHECKOUT", "WFS_EXPRESSION_INJECTION",
                 "WFS_HARDCODED_TOKEN", "WFS_HARDCODED_WEBHOOK", "WFS_LITERAL_SECRET_VALUE", "WFS_REMOTE_SCRIPT_PIPE",
                 "WFS_SECRETS_DUMP", "WFS_SECRETS_INHERIT", "WFS_TAINTED_ENV_EVAL", "WFS_TAINTED_ENV_FILE_WRITE",
                 "WFS_SELF_HOSTED_UNTRUSTED_TRIGGER", "WFS_UNTRUSTED_SUBMODULES"):
        assert code in c, code
    blob = json.dumps(r)
    for v in SECRETS:
        assert v not in blob


# ------------------------------------------------------------ security rules

def test_injection_variants():
    for expr in ("${{ GITHUB.EVENT.ISSUE.TITLE }}", "${{ github.event['issue']['title'] }}", "${{ github.event.pull_request.title || 'x' }}",
                 "${{ toJSON(github.event.comment.body) }}", "${{ join(github.event.commits.*.message, ' ') }}"):
        r = sec(wf(f'      - run: echo "{expr}"\n', on="issues"))
        assert "WFS_EXPRESSION_INJECTION" in codes(r), expr


def test_injection_in_comment_still_detected():
    r = sec(wf("      - run: |\n          # title ${{ github.event.issue.title }}\n          echo hi\n", on="issues"))
    assert "WFS_EXPRESSION_INJECTION" in codes(r)


def test_boolean_functions_and_safe_contexts_not_flagged():
    r = sec(wf("      - run: echo \"${{ contains(github.event.issue.title, 'x') }} ${{ github.sha }} ${{ github.event.pull_request.number }}\"\n", on="issues"))
    assert "WFS_EXPRESSION_INJECTION" not in codes(r)


def test_env_indirection_is_info_only():
    r = sec(wf("      - env:\n          TITLE: ${{ github.event.issue.title }}\n        run: echo \"$TITLE\"\n", on="issues"))
    assert "WFS_EXPRESSION_INJECTION" not in codes(r)
    assert "WFS_UNTRUSTED_VIA_ENV" in codes(r)
    assert r["status"] == "PASS"


def test_cmd_shell_percent_expansion():
    r = sec(wf("      - shell: cmd\n        env:\n          T: ${{ github.head_ref }}\n        run: echo %T%\n", on="pull_request"))
    assert "WFS_CMD_ENV_EXPANSION" in codes(r)


def test_github_script_injection():
    r = sec(wf("      - uses: actions/github-script@v7\n        with:\n          script: console.log('${{ github.event.issue.title }}')\n", on="issues"))
    assert "WFS_EXPRESSION_INJECTION" in codes(r)
    r = sec(wf("      - uses: actions/github-script@v7\n        with:\n          script: console.log(context.payload.issue.title)\n", on="issues"))
    assert "WFS_EXPRESSION_INJECTION" not in codes(r)


def test_dispatch_inputs_medium():
    t = "on:\n  workflow_dispatch:\n    inputs:\n      name:\n        type: string\npermissions:\n  contents: read\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${{ inputs.name }}\n"
    r = sec(t)
    inj = [i for i in r["issues"] if i["code"] == "WFS_EXPRESSION_INJECTION"]
    assert inj and inj[0]["severity"] == "MEDIUM"


def test_prt_without_head_checkout_not_critical():
    r = sec(wf("      - uses: actions/checkout@v4\n      - run: echo hi\n", on="pull_request_target"))
    assert "WFS_UNTRUSTED_CHECKOUT" not in codes(r)


def test_prt_repository_param():
    r = sec(wf("      - uses: actions/checkout@v4\n        with:\n          repository: ${{ github.event.pull_request.head.repo.full_name }}\n", on="pull_request_target"))
    assert "WFS_UNTRUSTED_CHECKOUT" in codes(r)


def test_workflow_run_artifact():
    r = sec(wf("      - uses: actions/download-artifact@v4\n", on="workflow_run"))
    assert "WFS_WORKFLOW_RUN_ARTIFACT" in codes(r)


def test_https_curl_pipe_is_medium():
    r = sec(wf("      - run: curl -sSf https://example.com/install.sh | sh\n"))
    hits = [i for i in r["issues"] if i["code"] == "WFS_REMOTE_SCRIPT_PIPE"]
    assert hits and hits[0]["severity"] == "MEDIUM"


def test_sudo_apt_not_flagged():
    r = sec(wf("      - run: sudo apt-get update && sudo apt-get install -y jq\n"))
    assert r["status"] == "PASS"


def test_secret_reference_ok_and_service_password_ok():
    r = sec(wf("      - env:\n          TOKEN: ${{ secrets.MY_TOKEN }}\n        run: echo ok\n"))
    assert not [c for c in codes(r) if "SECRET" in c or "TOKEN" in c]


def test_discord_webhook():
    r = sec(wf("      - run: curl -X POST https://discord.com/api/webhooks/123456789/abcdefghijklmnop -d hi\n"))
    assert "WFS_HARDCODED_WEBHOOK" in codes(r)
    assert "abcdefghijklmnop" not in json.dumps(r)


# ------------------------------------------------------------ pinning

def test_pinning_classes():
    steps = ("      - uses: actions/checkout@v4\n"
             "      - uses: third/party@v1\n"
             "      - uses: third/party@8f4b7f84864484a7bf31766abe9204da3cbe65b3\n"
             "      - uses: ./local\n"
             "      - uses: docker://alpine:3.19\n"
             "      - uses: docker://alpine@sha256:" + "a" * 64 + "\n"
             "      - uses: third/party@8f4b7f8\n")
    r = pin(wf(steps), verbose=True)
    c = codes(r)
    assert c.count("WFP_UNPINNED_ACTION") == 3
    assert "WFP_DOCKER_ACTION_NOT_DIGEST_PINNED" in c
    sevs = {i["severity"] for i in r["issues"] if i["code"] == "WFP_UNPINNED_ACTION"}
    assert sevs == {"LOW", "HIGH"}
    kinds = {a["kind"] for a in r["data"]["files"][0]["actions"]}
    assert kinds == {"first_party", "third_party", "local", "docker"}


def test_pinning_reusable_and_images():
    t = ("on: push\njobs:\n  call:\n    uses: org/repo/.github/workflows/ci.yml@v2\n"
         "  j:\n    runs-on: ubuntu-latest\n    container: node:20\n    services:\n      db:\n        image: postgres@sha256:" + "b" * 64 + "\n    steps:\n      - run: echo\n")
    r = pin(t, verbose=True)
    c = codes(r)
    assert "WFP_UNPINNED_REUSABLE_WORKFLOW" in c
    assert c.count("WFP_CONTAINER_IMAGE_NOT_DIGEST_PINNED") == 1


def test_pinning_uppercase_sha_ok():
    r = pin(wf("      - uses: third/party@" + "A1" * 20 + " # v1\n"))
    assert r["status"] == "PASS"


# ------------------------------------------------------------ permissions

def test_permissions_empty_mapping_is_not_missing():
    r = perm(wf("      - run: echo\n", extra_top="permissions: {}\n"), verbose=True)
    assert "WFPM_TOP_PERMISSIONS_MISSING" not in codes(r)


def test_permissions_missing_top():
    r = perm(wf("      - run: echo\n", extra_top=""))
    assert "WFPM_TOP_PERMISSIONS_MISSING" in codes(r)


def test_permissions_missing_but_all_jobs_declare():
    t = "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n    steps:\n      - run: echo\n"
    r = perm(t, verbose=True)
    hits = [i for i in r["issues"] if i["code"] == "WFPM_TOP_PERMISSIONS_MISSING"]
    assert hits and hits[0]["severity"] == "INFO"


def test_job_permissions_override_top():
    t = ("on: push\npermissions: write-all\njobs:\n  j:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n    steps:\n      - run: echo\n")
    r = perm(t, verbose=True)
    assert r["data"]["files"][0]["jobs"][0]["effective"] == "contents: read"


def test_unused_write_heuristic_low():
    r = perm(wf("      - run: echo\n", extra_top="permissions:\n  contents: write\n"), verbose=True)
    hits = [i for i in r["issues"] if i["code"] == "WFPM_POSSIBLY_UNUSED_WRITE"]
    assert hits and hits[0]["severity"] in ("LOW", "INFO")
    r2 = perm(wf("      - run: git push origin main\n", extra_top="permissions:\n  contents: write\n"), verbose=True)
    assert "WFPM_POSSIBLY_UNUSED_WRITE" not in codes(r2)


def test_persist_credentials():
    r = perm(wf("      - uses: actions/checkout@v4\n      - run: echo\n"), verbose=True)
    assert "WFPM_PERSIST_CREDENTIALS" in codes(r)
    r = perm(wf("      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n      - run: echo\n"), verbose=True)
    assert "WFPM_PERSIST_CREDENTIALS" not in codes(r)


# ------------------------------------------------------------ dag

def test_cycle_and_unknown():
    t = ("on: push\njobs:\n  a:\n    needs: b\n    runs-on: x\n    steps: [{run: e}]\n"
         "  b:\n    needs: [a, ghost]\n    runs-on: x\n    steps: [{run: e}]\n")
    r = dag(t, verbose=True)
    c = codes(r)
    assert "WFD_CYCLE" in c and "WFD_UNKNOWN_NEEDS" in c
    assert r["status"] == "FAIL"


def test_self_dependency():
    t = "on: push\njobs:\n  a:\n    needs: a\n    runs-on: x\n    steps: [{run: e}]\n"
    assert "WFD_SELF_DEPENDENCY" in codes(dag(t))


def test_unreachable_and_string_false():
    t = ("on: push\njobs:\n  a:\n    if: false\n    runs-on: x\n    steps: [{run: e}]\n"
         "  b:\n    needs: a\n    runs-on: x\n    steps: [{run: e}]\n"
         "  c:\n    needs: a\n    if: always()\n    runs-on: x\n    steps: [{run: e}]\n"
         "  d:\n    if: 'false'\n    runs-on: x\n    steps: [{run: e}]\n")
    r = dag(t, verbose=True)
    unreach = [i for i in r["issues"] if i["code"] == "WFD_UNREACHABLE_JOB"]
    assert len(unreach) == 2
    assert "WFD_IF_STRING_FALSE" in codes(r)


def test_reusable_job_no_runs_on_required():
    t = "on: push\njobs:\n  call:\n    uses: ./.github/workflows/x.yml\n"
    r = dag(t, verbose=True)
    c = codes(r)
    assert "WFD_RUNS_ON_MISSING" not in c and "WFD_STEPS_MISSING" not in c and "WFD_TIMEOUT_MISSING" not in c
    t2 = "on: push\njobs:\n  call:\n    uses: ./.github/workflows/x.yml\n    runs-on: x\n"
    assert "WFD_REUSABLE_JOB_CONFLICT" in codes(dag(t2))


def test_missing_runs_on_and_timeout():
    t = "on: push\njobs:\n  a:\n    steps: [{run: e}]\n"
    r = dag(t, verbose=True)
    assert "WFD_RUNS_ON_MISSING" in codes(r) and "WFD_TIMEOUT_MISSING" in codes(r)


def test_topo_order():
    r = dag(GOOD)
    assert r["data"]["files"][0]["topological_order"] == ["test", "build"]


def test_yaml_on_key_and_no_values():
    t = "on:\n  push:\n    branches: [no, off]\njobs:\n  no:\n    runs-on: x\n    steps: [{run: e}]\n"
    r = dag(t, verbose=True)
    assert "WFD_NO_TRIGGER" not in codes(r)
    assert r["data"]["files"][0]["triggers"] == ["push"]
    assert r["data"]["files"][0]["jobs"] == 1


# ------------------------------------------------------------ diff

def test_diff_increase_and_decrease():
    r = diff(GOOD, BAD, verbose=True)
    assert r["summary"]["verdict"] == "INCREASED" and r["status"] == "FAIL"
    assert r["data"]["escalations"]
    r = diff(BAD, GOOD, verbose=True)
    assert r["summary"]["verdict"] == "DECREASED" and r["status"] == "PASS"


def test_diff_identical_unchanged():
    r = diff(GOOD, GOOD)
    assert r["summary"]["verdict"] == "UNCHANGED" and r["status"] == "PASS"


def test_diff_line_shift_not_change():
    r = diff(GOOD, "# comment\n\n" + GOOD)
    assert r["summary"]["verdict"] == "UNCHANGED"


def test_diff_multiset_duplicate_increase():
    one = wf("      - uses: third/a@v1\n")
    two = wf("      - uses: third/a@v1\n      - uses: third/a@v1\n")
    r = diff(one, two, verbose=True)
    assert r["summary"]["new_findings"] >= 1


def test_diff_severity_gate_over_score():
    base = wf("      - run: echo\n", extra_top="")
    head = wf("      - run: echo ${{ github.event.issue.title }}\n", on="issues")
    r = diff(base, head)
    assert r["summary"]["verdict"] == "INCREASED"


def test_diff_parse_error_is_error():
    r = diff(GOOD, "a: [\n")
    assert r["ok"] is False and "error" in r


# ------------------------------------------------------------ inputs

def test_directory_default_and_explicit(ws: Path):
    write(ws, ".github/workflows/a.yml", GOOD)
    write(ws, ".github/workflows/b.yaml", BAD)
    r = s.workflow_check_pinning()
    assert sorted(r["summary"]["files"]) == [".github/workflows/a.yml", ".github/workflows/b.yaml"]
    r = s.workflow_check_pinning(workflow_path=".github/workflows")
    assert len(r["summary"]["files"]) == 2


def test_both_inputs_rejected():
    r = s.run_guarded(s.T_SEC, s.workflow_audit_security, workflow_path="a", workflow_content="b")
    assert codes(r) == ["WFG_INPUT_INVALID"]


def test_strict_and_limits(ws: Path):
    r = s.workflow_validate_dag(workflow_path="bad.yml", strict=True)
    assert r["status"] == "FAIL"
    r = s.workflow_audit_security(workflow_path="bad.yml", max_issues=2)
    assert len(r["issues"]) == 2 and r["truncated"] is True and r["status"] == "FAIL"
    assert r["issues"][0]["severity"] == "CRITICAL"
    assert s.run_guarded(s.T_SEC, s.workflow_audit_security, workflow_content=GOOD, max_issues=0)["error"]["code"] == "WFG_INPUT_INVALID"
    assert s.run_guarded(s.T_SEC, s.workflow_audit_security, workflow_content=GOOD, strict="yes")["error"]["code"] == "WFG_INPUT_INVALID"
