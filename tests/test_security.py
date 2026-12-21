from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from conftest import BAD, GOOD, SECRETS, codes, write
from workflow_gate_mcp import security as sec
from workflow_gate_mcp import service as svc

A = lambda **kw: svc.run_guarded(svc.T_SEC, svc.workflow_audit_security, **kw)


@pytest.mark.parametrize(
    "path,code",
    [
        ("../good.yml", "WFG_PATH_DENIED"),
        ("a/../../good.yml", "WFG_PATH_DENIED"),
        ("~/good.yml", "WFG_PATH_INVALID"),
        ("https://example.test/good.yml", "WFG_PATH_INVALID"),
        ("file:///etc/passwd", "WFG_PATH_INVALID"),
        ("//server/share/good.yml", "WFG_PATH_INVALID"),
        ("good.yml:stream", "WFG_PATH_INVALID"),
        ("CON", "WFG_PATH_INVALID"),
        ("nul.txt", "WFG_PATH_INVALID"),
        ("bad\x00", "WFG_PATH_INVALID"),
        (" good.yml", "WFG_PATH_INVALID"),
        ("a/./good.yml", "WFG_PATH_INVALID"),
        ("x\u202ey", "WFG_PATH_INVALID"),
        ("", "WFG_PATH_INVALID"),
    ],
)
def test_path_attacks_blocked(ws: Path, path: str, code: str):
    r = A(workflow_path=path)
    assert r["ok"] is False and codes(r) == [code], r
    assert str(ws) not in json.dumps(r)


def test_absolute_outside_blocked(ws: Path, tmp_path_factory):
    other = tmp_path_factory.mktemp("outside")
    (other / "good.yml").write_text(GOOD)
    r = A(workflow_path=str(other / "good.yml"))
    assert codes(r) == ["WFG_PATH_DENIED"]
    assert str(other) not in json.dumps(r)


def test_symlink_blocked(ws: Path):
    os.symlink(ws / "good.yml", ws / "link.yml")
    assert codes(A(workflow_path="link.yml")) == ["WFG_SYMLINK_BLOCKED"]
    (ws / "sub").mkdir()
    os.symlink(ws / "sub", ws / "dlink")
    write(ws, "sub/good.yml", GOOD)
    assert codes(A(workflow_path="dlink/good.yml")) == ["WFG_SYMLINK_BLOCKED"]


def test_symlink_escape_outside(ws: Path, tmp_path_factory):
    other = tmp_path_factory.mktemp("outside2")
    (other / "good.yml").write_text(GOOD)
    os.symlink(other / "good.yml", ws / "esc.yml")
    assert codes(A(workflow_path="esc.yml")) == ["WFG_SYMLINK_BLOCKED"]


def test_directory_scan_rejects_symlink_entry(ws: Path, tmp_path_factory):
    other = tmp_path_factory.mktemp("outside3")
    (other / "x.yml").write_text(BAD)
    d = ws / "wfdir"
    d.mkdir()
    write(ws, "wfdir/a.yml", GOOD)
    os.symlink(other / "x.yml", d / "linked.yml")
    assert codes(A(workflow_path="wfdir")) == ["WFG_SYMLINK_BLOCKED"]


def test_missing(ws: Path):
    assert codes(A(workflow_path="nope.yml")) == ["WFG_FILE_NOT_FOUND"]


def test_size_binary_and_encoding_limits(ws: Path, monkeypatch):
    write(ws, "big.yml", GOOD + "# pad\n" * 60)
    monkeypatch.setenv("WORKFLOWGATE_MAX_FILE_BYTES", "30")
    assert codes(A(workflow_path="big.yml")) == ["WFG_SIZE_LIMIT"]
    monkeypatch.delenv("WORKFLOWGATE_MAX_FILE_BYTES")
    write(ws, "bin.yml", b"on: push\x00\x01")
    assert codes(A(workflow_path="bin.yml")) == ["WFG_PARSE_ERROR"]
    write(ws, "latin.yml", b"on: push\n# \xff\xfe\n")
    assert codes(A(workflow_path="latin.yml")) == ["WFG_PARSE_ERROR"]
    assert A(workflow_content=GOOD + "# x\n" * 20001)["error"]["code"] == "WFG_SIZE_LIMIT"
    assert A(workflow_content="on: push\n# " + "x" * 20000)["error"]["code"] == "WFG_SIZE_LIMIT"
    assert A(workflow_content=123)["error"]["code"] == "WFG_INPUT_INVALID"


def test_allowed_dirs_fail_closed(monkeypatch):
    monkeypatch.setenv("WORKFLOWGATE_ALLOWED_DIRS", "/definitely/not/here")
    assert codes(A(workflow_path="good.yml")) == ["WFG_PATH_DENIED"]


def test_yaml_bombs_and_unsafe_constructs():
    bomb = "a: &a [" + ",".join(["x"] * 9) + "]\n"
    prev = "a"
    for name in "bcdef":
        bomb += f"{name}: &{name} [" + ",".join(["*" + prev] * 9) + "]\n"
        prev = name
    t0 = time.time()
    assert codes(A(workflow_content=bomb)) == ["WFY_YAML_SAFETY_VIOLATION"]
    big = 'a: &a "' + "x" * 16000 + '"\nb: &b [' + ",".join(["*a"] * 9) + "]\nc: &c [" + ",".join(["*b"] * 9) + "]\nd: &d [" + ",".join(["*c"] * 9) + "]\n"
    assert codes(A(workflow_content=big)) == ["WFY_YAML_SAFETY_VIOLATION"]
    assert time.time() - t0 < 10
    assert codes(A(workflow_content="a: 1\na: 2\n")) == ["WFY_YAML_SAFETY_VIOLATION"]
    assert codes(A(workflow_content="on: push\non: pull_request\n")) == ["WFY_YAML_SAFETY_VIOLATION"]
    assert codes(A(workflow_content="---\na: 1\n---\nb: 2\n")) == ["WFY_YAML_SAFETY_VIOLATION"]
    assert codes(A(workflow_content="a: !custom 1\n")) == ["WFY_YAML_SAFETY_VIOLATION"]
    assert codes(A(workflow_content="a: !!python/object/apply:os.system ['id']\n")) == ["WFY_YAML_SAFETY_VIOLATION"]
    deep = "a: " + "[" * 60 + "]" * 60 + "\n"
    assert codes(A(workflow_content=deep)) == ["WFY_YAML_SAFETY_VIOLATION"]
    assert codes(A(workflow_content="- 1\n- 2\n")) == ["WFG_PARSE_ERROR"]
    assert codes(A(workflow_content="   \n")) == ["WFG_PARSE_ERROR"]


def test_merge_key_override_allowed():
    t = ("x-base: &base\n  runs-on: ubuntu-latest\n  timeout-minutes: 5\non: push\njobs:\n  j:\n    <<: *base\n    timeout-minutes: 9\n    steps:\n      - run: echo\n")
    r = svc.workflow_validate_dag(workflow_content=t, verbose=True)
    assert "error" not in r
    assert "WFD_TIMEOUT_MISSING" not in codes(r)


def test_parse_error_does_not_echo_source():
    tok = "ghp_" + "Z" * 36
    r = A(workflow_content=f"env:\n  TOKEN: {tok}\n  bad: [1, 2\n")
    assert r["ok"] is False
    assert tok not in json.dumps(r)


def test_zero_leak_all_tools():
    for fn, tool in ((svc.workflow_audit_security, svc.T_SEC), (svc.workflow_check_pinning, svc.T_PIN),
                     (svc.workflow_audit_permissions, svc.T_PERM), (svc.workflow_validate_dag, svc.T_DAG)):
        blob = json.dumps(svc.run_guarded(tool, fn, workflow_content=BAD, verbose=True))
        for v in SECRETS:
            assert v not in blob
    blob = json.dumps(svc.workflow_diff_risk(base_content=GOOD, head_content=BAD, verbose=True))
    for v in SECRETS:
        assert v not in blob


def test_sanitizer_masks_host_paths_and_tokens():
    tok = "AKIA" + "ABCDEFGHIJKLMNOP"
    w, h = "/" + "workspace", "/" + "home/" + "box"
    out = sec.sanitize_text(f"see {w}/x/y and {h}/z and C:/Users/alice/x and {tok} and postgres://u:p4ssword@db/x and actions/checkout")
    assert w not in out and h not in out and "alice" not in out
    assert tok not in out and "p4ssword" not in out
    assert "actions/checkout" in out


def test_output_never_contains_allowed_dir(ws: Path):
    r = A(workflow_path=str(ws / "bad.yml"))
    assert str(ws) not in json.dumps(r)


def test_no_shell_network_or_github_api_calls():
    src = Path(svc.__file__).parent
    for f in src.glob("*.py"):
        text = f.read_text()
        for bad in ("subprocess", "import socket", "urllib.request", "http.client", "import requests", "from requests", "os.system", "api.github.com"):
            assert bad not in text, (f.name, bad)
