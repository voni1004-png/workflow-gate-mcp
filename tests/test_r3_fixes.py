"""Regression tests for the Gemini R3 review findings."""
from __future__ import annotations

from workflow_gate_mcp import service as s

from conftest import codes

SLACK_HOST = "hooks.slack." + "com"

J = "jobs:\n  b:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n"
SHA = "a" * 40


def test_webhook_and_with_secrets_reported_once():
    t = ("on: push\npermissions: {contents: read}\n" + J + "    steps:\n      - uses: third/notify@" + SHA + "\n        with:\n"
         "          webhook_url: https://" + SLACK_HOST + "/services/T11111111/B11111111/SecretToken999999999\n"
         "          token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n")
    r = s.workflow_audit_security(workflow_content=t, verbose=True)
    c = codes(r)
    assert c.count("WFS_HARDCODED_WEBHOOK") == 1
    assert c.count("WFS_HARDCODED_TOKEN") == 1
    assert r["summary"]["secret_findings"] == 2
    r = s.workflow_audit_security(workflow_content="on: push\n" + J + "    steps:\n      - run: curl https://" + SLACK_HOST + "/services/T11111111/B11111111/SecretToken999999999\n", verbose=True)
    c = codes(r)
    assert c.count("WFS_HARDCODED_WEBHOOK") == 1 and "WFS_HARDCODED_TOKEN" not in c


def test_read_all_not_flagged_as_privileged_write():
    r = s.workflow_audit_permissions(workflow_content="on: pull_request_target\npermissions: read-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: [{run: echo hi}]\n", verbose=True)
    assert "WFPM_PRIVILEGED_TRIGGER_WRITE" not in codes(r)
    r = s.workflow_audit_permissions(workflow_content="on: pull_request_target\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: [{run: echo hi}]\n", verbose=True)
    assert "WFPM_PRIVILEGED_TRIGGER_WRITE" in codes(r)


def test_github_script_tojson_inside_string_with_prefix_stays_high():
    t = ("on: issues\npermissions: {contents: read}\n" + J + "    steps:\n      - uses: actions/github-script@v7\n        with:\n"
         "          script: 'const msg = \"Title: ${{ toJSON(github.event.issue.title) }}\";'\n")
    r = s.workflow_audit_security(workflow_content=t, verbose=True)
    hits = [i for i in r["issues"] if i["code"] == "WFS_EXPRESSION_INJECTION"]
    assert hits and hits[0]["severity"] == "HIGH"
