"""workflow-gate tools: GitHub Actions workflow security, pinning, permissions, DAG and risk-diff audits.

100% offline static analysis: no GitHub API, no shell execution, no network.
"""

from __future__ import annotations

import math
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any

from . import __version__  # noqa: F401
from .security import (
    GateError,
    check_text_limits,
    detect_token_kinds,
    is_link_or_junction,
    is_placeholder_value,
    is_secret_name,
    looks_high_entropy_secret,
    relative_display,
    resolve_dir,
    resolve_input_file,
    safe_read_text,
    sanitize_output,
)
from .yaml_loader import LineMap, load_workflow_yaml_safe

SCHEMA_VERSION = "1.0.0"
DEFAULT_LIMIT = 20
VERBOSE_LIMIT = 200
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
_WEIGHT = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 8, "LOW": 3, "INFO": 0}
FAIL_SEVERITIES = frozenset({"CRITICAL", "HIGH"})
MAX_DIR_FILES = 200

T_SEC = "workflow_audit_security"
T_PIN = "workflow_check_pinning"
T_PERM = "workflow_audit_permissions"
T_DAG = "workflow_validate_dag"
T_DIFF = "workflow_diff_risk"


class InputError(GateError):
    pass


# ---------------------------------------------------------------- envelope & inputs

def issue(code: str, severity: str, location: str | None, message: str, hint: str, **extra) -> dict:
    d = {"code": code, "severity": severity, "location": location, "message": message, "fix_hint": hint}
    d.update(extra)
    return d


def error_envelope(tool: str, code: str, message: str, hint: str = "") -> dict:
    return sanitize_output({
        "schema_version": SCHEMA_VERSION,
        "ok": False,
        "tool": tool,
        "status": "FAIL",
        "summary": {"headline": message, "counts": {"critical_count": 0, "high_count": 1, "medium_count": 0, "low_count": 0, "info_count": 0, "issue_count_total": 1}},
        "issues": [issue(code, "HIGH", None, message, hint or "Check the path, allowed directories and input options.")],
        "data": {},
        "error": {"code": code, "message": message, "hint": hint},
        "next_action": hint or "Fix the reported input problem and call the tool again.",
        "truncated": False,
    })


def run_guarded(tool: str, fn, **kw) -> dict:
    try:
        return fn(**kw)
    except GateError as e:
        return error_envelope(tool, e.code, e.message, e.hint)
    except RecursionError:
        return error_envelope(tool, "WFG_SIZE_LIMIT", "Input nesting is too deep to process safely.")
    except Exception:
        return error_envelope(tool, "WFG_INTERNAL_ERROR", "Internal error while processing the request.")


def _check_bool(v: object, name: str) -> bool:
    if not isinstance(v, bool):
        raise InputError("WFG_INPUT_INVALID", f"{name} must be a boolean.")
    return v


def _check_choice(v: object, name: str, choices: tuple[str, ...]) -> str:
    if not isinstance(v, str) or v not in choices:
        raise InputError("WFG_INPUT_INVALID", f"{name} must be one of: {', '.join(choices)}.")
    return v


def _limit(verbose: bool, max_issues: int | None) -> int:
    verbose = _check_bool(verbose, "verbose")
    lim = VERBOSE_LIMIT if verbose else DEFAULT_LIMIT
    if max_issues is not None:
        if isinstance(max_issues, bool) or not isinstance(max_issues, int) or not (1 <= max_issues <= VERBOSE_LIMIT):
            raise InputError("WFG_INPUT_INVALID", f"max_issues must be an integer between 1 and {VERBOSE_LIMIT}.")
        lim = max_issues
    return lim


def envelope(tool: str, issues: list[dict], summary: dict, data: dict, next_action: str, verbose: bool = False,
             max_issues: int | None = None, strict: bool = False, status_override: str | None = None) -> dict:
    lim = _limit(verbose, max_issues)
    strict = _check_bool(strict, "strict")
    # sort by severity BEFORE truncation; counts/status use the full list
    issues = sorted(issues, key=lambda i: (_SEV_RANK.get(i["severity"], 9), i["code"], str(i.get("location") or ""), i["message"]))
    has_fail = any(i["severity"] in FAIL_SEVERITIES for i in issues)
    has_other = any(i["severity"] in ("MEDIUM", "LOW") for i in issues)
    status = "FAIL" if has_fail or (strict and has_other) else ("WARN" if has_other else "PASS")
    if status_override:
        status = status_override
    truncated = len(issues) > lim
    counts = summary.setdefault("counts", {})
    for sev in SEVERITIES:
        counts.setdefault(sev.lower() + "_count", sum(1 for i in issues if i["severity"] == sev))
    counts.setdefault("issue_count_total", len(issues))
    return sanitize_output({
        "schema_version": SCHEMA_VERSION,
        "ok": status != "FAIL",
        "tool": tool,
        "status": status,
        "summary": summary,
        "issues": issues[:lim],
        "data": data,
        "next_action": next_action,
        "truncated": truncated,
    })


def _risk_score(issues: list[dict]) -> int:
    seen: dict[str, int] = {}
    total = 0
    for i in issues:
        n = seen.get(i["code"], 0)
        seen[i["code"]] = n + 1
        if n < 3:  # cap repeated identical findings
            total += _WEIGHT.get(i["severity"], 0)
    return max(0, 100 - total)


def _headline(kind: str, issues: list[dict], score: int) -> str:
    c = sum(1 for i in issues if i["severity"] == "CRITICAL")
    h = sum(1 for i in issues if i["severity"] == "HIGH")
    return f"{kind}: {len(issues)} finding(s) ({c} critical, {h} high); score {score}/100."


_WF_EXT = (".yml", ".yaml")


def _read_dir_entry(p: Path) -> str:
    """Read a file enumerated from an already-resolved allowed directory (links rejected at listing)."""
    if is_link_or_junction(p):
        raise GateError("WFG_SYMLINK_BLOCKED", "Symbolic links and directory junctions are not permitted.")
    try:
        st = p.stat()
    except OSError:
        raise GateError("WFG_FILE_NOT_FOUND", "Workflow file could not be inspected.") from None
    from .security import get_max_file_bytes
    import stat as _stat
    if not _stat.S_ISREG(st.st_mode):
        raise GateError("WFG_FILE_NOT_FOUND", "Workflow entry is not a regular file.")
    if st.st_size > get_max_file_bytes():
        raise GateError("WFG_SIZE_LIMIT", f"Workflow '{relative_display(p)}' exceeds the size limit ({get_max_file_bytes()} bytes).")
    return safe_read_text(p, "workflow")


def _dir_workflow_files(d: Path) -> list[Path]:
    out: list[Path] = []
    try:
        entries = sorted(os.scandir(d), key=lambda e: e.name)
    except OSError:
        raise GateError("WFG_FILE_NOT_FOUND", "Directory could not be listed.") from None
    for e in entries:
        if not e.name.lower().endswith(_WF_EXT):
            continue
        p = Path(e.path)
        if is_link_or_junction(p):
            raise GateError("WFG_SYMLINK_BLOCKED", "Symbolic links and directory junctions are not permitted.")
        if e.is_file(follow_symlinks=False):
            out.append(p)
    if not out:
        raise GateError("WFG_FILE_NOT_FOUND", f"No .yml/.yaml workflow files found in directory '{relative_display(d)}'.",
                        "Pass a workflow file path or a directory such as .github/workflows.")
    if len(out) > MAX_DIR_FILES:
        raise GateError("WFG_SIZE_LIMIT", f"Directory contains more than {MAX_DIR_FILES} workflow files.")
    return out


def _load_inputs(path: object, content: object, label: str = "workflow", allow_dir: bool = True) -> list[tuple[str, str]]:
    """Return [(display name, text)]. Exactly one of path/content. If neither, look for .github/workflows."""
    if path is not None and content is not None:
        raise InputError("WFG_INPUT_INVALID", f"Provide either {label}_path or {label}_content, not both.")
    if content is not None:
        if not isinstance(content, str):
            raise InputError("WFG_INPUT_INVALID", f"{label}_content must be a string.")
        check_text_limits(content, f"{label} content")
        return [(f"<{label}-inline>", content)]
    if path is None:
        if label != "workflow":
            raise InputError("WFG_INPUT_INVALID", f"Provide {label}_path or {label}_content.")
        try:
            d = resolve_dir(".github/workflows")
        except GateError:
            raise InputError("WFG_INPUT_INVALID", "Provide workflow_path or workflow_content.",
                             "Pass a workflow file or directory inside WORKFLOWGATE_ALLOWED_DIRS, or inline workflow text.") from None
        path = ".github/workflows"
        files = _dir_workflow_files(d)
        return [(relative_display(p), _read_dir_entry(p)) for p in files]
    if not isinstance(path, str):
        raise InputError("WFG_INPUT_INVALID", f"{label}_path must be a string.")
    # directory?
    from .security import check_raw_path
    check_raw_path(path)
    try:
        d = resolve_dir(path)
        is_dir = True
    except GateError as e:
        if e.code in ("WFG_PATH_DENIED", "WFG_SYMLINK_BLOCKED", "WFG_PATH_INVALID"):
            raise
        is_dir = False
    if is_dir:
        if not allow_dir:
            raise InputError("WFG_INPUT_INVALID", f"{label}_path must be a file, not a directory.")
        files = _dir_workflow_files(d)
        return [(relative_display(p), _read_dir_entry(p)) for p in files]
    p = resolve_input_file(path, label)
    return [(relative_display(p), safe_read_text(p, label))]


# ---------------------------------------------------------------- workflow model

def _s(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


class WF:
    def __init__(self, name: str, text: str) -> None:
        self.name = name
        self.text = text
        self.doc, self.lm = load_workflow_yaml_safe(text, name)
        jobs = self.doc.get("jobs")
        self.jobs: dict[str, Any] = jobs if isinstance(jobs, dict) else {}
        self.triggers = self._triggers()

    def _triggers(self) -> list[str]:
        on = self.doc.get("on")
        if isinstance(on, str):
            return [on]
        if isinstance(on, list):
            return [_s(x) for x in on]
        if isinstance(on, dict):
            return [str(k) for k in on]
        return []

    def loc(self, *path: Any) -> str:
        ln = self.lm.line(*path)
        return f"{self.name}:{ln}" if ln else self.name

    def job_items(self):
        for jid, job in self.jobs.items():
            yield str(jid), (job if isinstance(job, dict) else {})

    def steps(self, job: dict):
        st = job.get("steps")
        if isinstance(st, list):
            for i, s in enumerate(st):
                if isinstance(s, dict):
                    yield i, s


def _load_wfs(path: object, content: object) -> list[WF]:
    return [WF(n, t) for n, t in _load_inputs(path, content)]


def _privileged_triggers(wf: WF) -> set[str]:
    return set(wf.triggers) & {"pull_request_target", "workflow_run", "issue_comment"}


# ---------------------------------------------------------------- expressions

_EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.S)
_BRACKET_RE = re.compile(r"\[\s*(?:'([^']*)'|\"([^\"]*)\"|([0-9]+)|\*)\s*\]")

_UNTRUSTED: list[tuple[str, re.Pattern[str]]] = [
    ("github.event.issue.title/body", re.compile(r"github\.event\.issue\.(?:title|body)\b")),
    ("github.event.pull_request.title/body", re.compile(r"github\.event\.pull_request\.(?:title|body)\b")),
    ("github.event.comment.body", re.compile(r"github\.event\.comment\.body\b")),
    ("github.event.review.body", re.compile(r"github\.event\.review\.body\b")),
    ("github.event.review_comment.body", re.compile(r"github\.event\.review_comment\.body\b")),
    ("github.event.discussion.title/body", re.compile(r"github\.event\.discussion\.(?:title|body)\b")),
    ("github.event.discussion_comment.body", re.compile(r"github\.event\.discussion_comment\.body\b")),
    ("commit message/author", re.compile(r"github\.event\.(?:commits\.\*\.|head_commit\.)(?:message|(?:author|committer)\.(?:name|email))\b")),
    ("pull_request head ref/label", re.compile(r"github\.event\.pull_request\.head\.(?:ref|label)\b")),
    ("pull_request head repo metadata", re.compile(r"github\.event\.pull_request\.head\.repo\.(?:default_branch|description|homepage|full_name)\b")),
    ("github.head_ref", re.compile(r"github\.head_ref\b")),
    ("github.event.pages", re.compile(r"github\.event\.pages\.\*\.(?:page_name|title)\b")),
    ("workflow_run head metadata", re.compile(r"github\.event\.workflow_run\.(?:head_branch|display_title|head_commit\.(?:message|(?:author|committer)\.(?:name|email))|pull_requests\.\*\.head\.ref)\b")),
    ("release name/body", re.compile(r"github\.event\.release\.(?:name|body)\b")),
]
_REF_NAME_RE = re.compile(r"github\.ref_name\b")
_CLIENT_PAYLOAD_RE = re.compile(r"github\.event\.client_payload\b")
_INPUTS_RE = re.compile(r"(?:github\.event\.inputs|inputs)\.([a-z0-9_\-]+)")
_BOOL_FUNCS = ("contains", "startswith", "endswith", "success", "failure", "cancelled", "always")


def _normalize_expr(e: str) -> str:
    e = e.lower()

    def rep(m: re.Match[str]) -> str:
        if m.group(3) is not None or m.group(0).strip("[] \t") == "*":
            return ".*"
        key = m.group(1) if m.group(1) is not None else m.group(2)
        return "." + (key or "")
    e = _BRACKET_RE.sub(rep, e)
    e = re.sub(r"\s*\.\s*", ".", e)
    return e


def _expressions(text: str) -> list[str]:
    return [_normalize_expr(m.group(1)) for m in _EXPR_RE.finditer(text)]


def _strip_bool_calls(e: str) -> str:
    """Remove boolean-returning function calls (their result is 'true'/'false', not attacker text)."""
    out = e
    for _ in range(10):
        changed = False
        for fn in _BOOL_FUNCS:
            i = out.find(fn + "(")
            while i > 0 and (out[i - 1].isalnum() or out[i - 1] in "_."):
                i = out.find(fn + "(", i + 1)
            while i != -1:
                depth = 0
                j = i + len(fn)
                instr: str | None = None
                while j < len(out):
                    ch = out[j]
                    if instr:
                        if ch == instr:
                            instr = None
                    elif ch in "'\"":
                        instr = ch
                    elif ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                if j >= len(out):
                    break
                out = out[:i] + " BOOL " + out[j + 1:]
                changed = True
                i = out.find(fn + "(", i + len(fn))
                while i > 0 and (out[i - 1].isalnum() or out[i - 1] in "_."):
                    i = out.find(fn + "(", i + 1)
        if not changed:
            break
    return out


def _dispatch_input_types(wf: WF) -> dict[str, str]:
    on = wf.doc.get("on")
    res: dict[str, str] = {}
    if isinstance(on, dict):
        for trig in ("workflow_dispatch",):
            t = on.get(trig)
            if isinstance(t, dict) and isinstance(t.get("inputs"), dict):
                for k, v in t["inputs"].items():
                    res[str(k).lower()] = _s(v.get("type")).lower() if isinstance(v, dict) else ""
    return res


def untrusted_refs(expr: str, wf: WF) -> list[tuple[str, str]]:
    """Return [(label, severity)] of untrusted contexts referenced by a normalized expression."""
    body = _strip_bool_calls(expr)
    found: list[tuple[str, str]] = []
    for label, rx in _UNTRUSTED:
        if rx.search(body):
            found.append((label, "HIGH"))
    if _CLIENT_PAYLOAD_RE.search(body) and "repository_dispatch" in wf.triggers:
        found.append(("github.event.client_payload", "MEDIUM"))
    types, has_dispatch = _dispatch_input_types(wf), "workflow_dispatch" in wf.triggers
    if _REF_NAME_RE.search(body):
        found.append(("github.ref_name", "MEDIUM" if set(wf.triggers) & {"pull_request", "pull_request_target", "workflow_run", "issue_comment"} else "LOW"))
    for m in _INPUTS_RE.finditer(body):
        nm = m.group(1)
        if not has_dispatch:
            continue  # workflow_call inputs are set by the calling workflow; without dispatch, inputs.* is not attacker-controlled here
        t = types.get(nm, "")
        if t in ("boolean", "choice", "environment", "number"):
            found.append((f"workflow input '{nm}' ({t})", "LOW"))
        else:
            found.append((f"workflow input '{nm}'", "MEDIUM"))
    # dedupe
    out: list[tuple[str, str]] = []
    for f in found:
        if f not in out:
            out.append(f)
    return out


def _iter_strings(obj: Any, path: tuple = ()):
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _iter_strings(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _iter_strings(v, path + (i,))


def _env_map(v: Any) -> dict[str, Any]:
    return {str(k): val for k, val in v.items()} if isinstance(v, dict) else {}


# ---------------------------------------------------------------- 1. workflow_audit_security

_PIPE_SHELL_RE = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:(?:/usr)?/bin/)?(?:env\s+)?(?:ba|z|da|k)?sh\b", re.I)
_PROC_SUB_RE = re.compile(r"\b(?:ba|z)?sh\s*<\(\s*(?:curl|wget)\b|\b(?:iex|invoke-expression)\b[^\n]*\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]*\|\s*(?:iex|invoke-expression)\b", re.I)
_TOJSON_SECRETS_RE = re.compile(r"\btojson\s*\(\s*secrets\s*\)|\bsecrets\.\*")
_ENV_ASSIGN_SINK_RE = re.compile(r">>?\s*\"?\$?\{?(?:GITHUB_ENV|GITHUB_OUTPUT|GITHUB_PATH)\b", re.I)
_HEREDOC_RE = re.compile(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")
_EVAL_SINK_RE = re.compile(r"\beval\b|\b(?:ba|z|da)?sh\s+-c\b|\bpython[0-9.]*\s+-c\b|\bnode\s+-e\b|\b(?:iex|invoke-expression)\b", re.I)
_PRIV_CONTAINER_RE = re.compile(r"docker\s+run\b[^\n]*--privileged|-v\s+/:/host\b|\bchmod\s+[ugoa]*\+s\b", re.I)
_LOCAL_ACTION_RE = re.compile(r"^\./")
_ARTIFACT_DL_RE = re.compile(r"actions/download-artifact@|^dawidd6/action-download-artifact@", re.I)
_HEAD_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)\b|github\.head_ref\b|refs/pull/|github\.event\.workflow_run\.head_(?:sha|branch)\b|"
    r"github\.event\.pull_request\.head\.repo\b|github\.event\.number\b|"
    r"github\.event\.workflow_run\.pull_requests\.\*\.head\.(?:sha|ref)\b|github\.event\.workflow_run\.head_repository\b|"
    r"github\.event\.pull_request\.merge_commit_sha\b",
)


_GIT_PR_FETCH_RE = re.compile(r"\bgh\s+pr\s+checkout\b|git\s+(?:fetch|checkout|pull)[^\n]*(?:refs/pull/|pull/(?:\d+|\$\{\{[^}]+\}\}|\$[A-Za-z_]\w*)/(?:head|merge))")
_DANGEROUS_ENV_NAMES = ("LD_PRELOAD", "NODE_OPTIONS", "PYTHONPATH", "BASH_ENV", "GIT_SSH_COMMAND", "JAVA_TOOL_OPTIONS", "LD_LIBRARY_PATH", "PERL5OPT", "RUBYOPT", "ENV", "IFS")
_ENV_FILE_REF_RE = re.compile(r"\bGITHUB_(?:ENV|OUTPUT|PATH)\b")


def _check_dangerous_env(issues: list[dict], env: dict, path: tuple, wf: WF, where: str) -> None:
    for k, v in env.items():
        if str(k).upper() in _DANGEROUS_ENV_NAMES:
            refs = _untrusted_in(_s(v), wf)
            if refs:
                issues.append(issue("WFS_DANGEROUS_ENV_BINDING", "HIGH", wf.loc(*(path + (k,))),
                                    f"Code-loading environment variable {_safe_name(k)} in {where} is set from untrusted context ({_labels(refs)}).",
                                    "Never bind untrusted values to loader/interpreter option variables."))


def _check_expr_sink(issues: list[dict], value: Any, wf: WF, loc: str, what: str, stats: dict) -> None:
    refs = _untrusted_in(_s(value), wf)
    if refs:
        stats["injection"] += 1
        issues.append(issue("WFS_EXPRESSION_INJECTION", _worst(refs), loc,
                            f"Untrusted context ({_labels(refs)}) is interpolated into {what}.",
                            "Avoid interpolating untrusted values here; compare them through trusted identifiers."))


def ro_text_of(job: dict) -> str:
    ro = job.get("runs-on")
    if isinstance(ro, list):
        return " ".join(_s(x) for x in ro)
    if isinstance(ro, dict):
        lab = ro.get("labels")
        return _s(ro.get("group")) + " " + (" ".join(_s(x) for x in lab) if isinstance(lab, list) else _s(lab))
    return _s(ro)


def _shell_of(step: dict, job: dict, wf: WF) -> str:
    def sh(d: Any) -> Any:
        dd = d.get("defaults") if isinstance(d, dict) else None
        rr = dd.get("run") if isinstance(dd, dict) else None
        return rr.get("shell") if isinstance(rr, dict) else None
    for src in (step.get("shell"), sh(job), sh(wf.doc)):
        if isinstance(src, str) and src.strip():
            return src.strip().lower()
    return "bash"


def _untrusted_in(text: str, wf: WF) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for e in _expressions(text):
        for r in untrusted_refs(e, wf):
            if r not in out:
                out.append(r)
    return out


def _worst(refs: list[tuple[str, str]]) -> str:
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    return sorted((s for _, s in refs), key=lambda s: order.get(s, 3))[0]


def _labels(refs: list[tuple[str, str]]) -> str:
    return ", ".join(sorted({l for l, _ in refs}))


def _scan_secret_text(issues: list[dict], text: str, loc: str, where: str, stats: dict) -> None:
    for k in detect_token_kinds(text):
        stats["secrets_found"] += 1
        if k.endswith("_webhook"):
            issues.append(issue("WFS_HARDCODED_WEBHOOK", "HIGH", loc, f"Hardcoded {k.replace('_', ' ')} URL in {where} (value withheld).",
                                "Move the webhook URL into a repository/organization secret."))
        else:
            issues.append(issue("WFS_HARDCODED_TOKEN", "HIGH", loc, f"Hardcoded {k.replace('_', ' ')} pattern in {where} (value withheld).",
                                "Remove the literal token and reference it via secrets."))


_NAME_OK_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


def _safe_name(k: Any) -> str:
    s = str(k)
    return s if _NAME_OK_RE.match(s) else "<name>"


def _scan_secret_env(issues: list[dict], env: dict, path: tuple, wf: WF, where: str, stats: dict, service: bool = False) -> None:
    for k, v in env.items():
        text = _s(v)
        loc = wf.loc(*(path + (k,)))
        _scan_secret_text(issues, text, loc, f"{where} '{_safe_name(k)}'", stats)
        if service or not is_secret_name(str(k)):
            continue
        if "${{" in text or text.strip().startswith("$") or is_placeholder_value(text):
            continue
        if detect_token_kinds(text):
            continue
        t = text.strip()
        if len(t) >= 12 or (len(t) >= 8 and looks_high_entropy_secret(t)):
            stats["secrets_found"] += 1
            issues.append(issue("WFS_LITERAL_SECRET_VALUE", "MEDIUM", loc, f"Secret-like variable '{_safe_name(k)}' in {where} has a literal value (value withheld).",
                                "Store the value in GitHub secrets and reference it via ${{ secrets.NAME }}."))


def _collect_tainted_env(env: dict, wf: WF, into: dict[str, list[tuple[str, str]]]) -> None:
    for k, v in env.items():
        refs = _untrusted_in(_s(v), wf)
        if refs:
            into[str(k).upper()] = refs


def _expr_inside_quotes(script: str) -> bool:
    """True if any ${{ ... }} on a line is preceded by an unclosed quote on that line."""
    for line in script.splitlines():
        for m in re.finditer(r"\$\{\{", line):
            prefix = line[:m.start()]
            if any(prefix.count(q) % 2 == 1 for q in ("'", '"', "`")):
                return True
    return False


def _audit_run_script(issues: list[dict], script: str, step: dict, job: dict, wf: WF, loc: str, tainted: dict, stats: dict, sink_label: str = "run") -> None:
    refs = _untrusted_in(script, wf)
    if refs:
        sev = _worst(refs)
        stats["injection"] += 1
        issues.append(issue("WFS_EXPRESSION_INJECTION", sev, loc,
                            f"Untrusted context ({_labels(refs)}) is interpolated directly into a '{sink_label}' script.",
                            "Pass the value through an intermediate env: variable and reference it quoted as \"$VAR\" in the script."))
    shell = _shell_of(step, job, wf)
    if tainted:
        names = "|".join(re.escape(n) for n in tainted)
        if re.match(r"^cmd(?:\.exe)?(?:\s|$)", shell):
            used = {m.group(1).upper() for m in re.finditer(r"%(" + names + r")%", script, re.I)}
            if used:
                issues.append(issue("WFS_CMD_ENV_EXPANSION", "HIGH", loc,
                                    f"cmd.exe expands %VAR% ({', '.join(sorted(used))}) at parse time, so untrusted env values can inject commands.",
                                    "Use shell: pwsh or bash and reference the variable as \"$VAR\"."))
        var_re = re.compile(r"\$\{?(?:env:)?(" + names + r")\b", re.I)
        env_used = {m.group(1).upper() for m in var_re.finditer(script)}
        seen_eval = seen_file = False
        joined = re.sub(r"\\\r?\n", " ", script)
        for line in joined.splitlines():
            hit = {m.group(1).upper() for m in var_re.finditer(line)}
            if not hit:
                continue
            if not seen_eval and _EVAL_SINK_RE.search(line):
                seen_eval = True
                issues.append(issue("WFS_TAINTED_ENV_EVAL", "HIGH", loc,
                                    f"Untrusted env variable(s) {', '.join(sorted(hit))} reach an eval/shell -c style sink.",
                                    "Do not pass untrusted values to eval, sh -c, python -c or similar evaluators."))
            if not seen_file and _ENV_ASSIGN_SINK_RE.search(line):
                seen_file = True
                issues.append(issue("WFS_TAINTED_ENV_FILE_WRITE", "HIGH", loc,
                                    f"Untrusted env variable(s) {', '.join(sorted(hit))} are written to GITHUB_ENV/GITHUB_OUTPUT/GITHUB_PATH; embedded newlines can inject variables.",
                                    "Use a heredoc with a random delimiter, or avoid writing untrusted values to environment files."))
        if not seen_file and env_used and _ENV_FILE_REF_RE.search(script) and re.search(r">>?|\btee\b", script):
            seen_file = True
            issues.append(issue("WFS_TAINTED_ENV_FILE_WRITE", "HIGH", loc,
                                f"Untrusted env variable(s) {', '.join(sorted(env_used))} are used in a script that writes to GITHUB_ENV/GITHUB_OUTPUT/GITHUB_PATH (possibly across lines); embedded newlines can inject variables.",
                                "Use a heredoc with a random delimiter, or avoid writing untrusted values to environment files."))
        if _HEREDOC_RE.search(script) and env_used and _ENV_FILE_REF_RE.search(script):
            issues.append(issue("WFS_FIXED_HEREDOC_DELIMITER", "MEDIUM", loc,
                                "Untrusted env values are written to an environment file using a fixed heredoc delimiter, which the value can terminate.",
                                "Generate a random heredoc delimiter per run."))
        for n in sorted(env_used):
            stats["env_mitigated"] += 1
            issues.append(issue("WFS_UNTRUSTED_VIA_ENV", "INFO", loc,
                                f"Env variable {n} carries untrusted context ({_labels(tainted[n])}); safe if only expanded as a quoted \"$VAR\".",
                                "Keep the reference quoted and never pass it to eval/sh -c or GITHUB_ENV writes."))
    script_joined = re.sub(r"\\\r?\n[ \t]*", " ", script)
    if _PIPE_SHELL_RE.search(script_joined) or _PROC_SUB_RE.search(script_joined):
        insecure = bool(re.search(r"http://", script, re.I)) or bool(_untrusted_in(script, wf))
        issues.append(issue("WFS_REMOTE_SCRIPT_PIPE", "HIGH" if insecure else "MEDIUM", loc,
                            "A remote script is downloaded and piped straight into a shell" + (" over plain HTTP or with untrusted input." if insecure else "."),
                            "Download the script, verify a pinned checksum or signature, then execute it."))
    if _PRIV_CONTAINER_RE.search(script):
        issues.append(issue("WFS_PRIVILEGED_COMMAND", "MEDIUM", loc, "Privileged container or setuid command detected in a script.",
                            "Avoid --privileged, host root mounts and setuid bits in CI scripts."))


def _audit_security_wf(wf: WF) -> tuple[list[dict], dict]:
    issues: list[dict] = []
    stats = {"file": wf.name, "jobs": len(wf.jobs), "triggers": wf.triggers, "injection": 0, "secrets_found": 0, "env_mitigated": 0}
    priv = _privileged_triggers(wf)
    top_env = _env_map(wf.doc.get("env"))
    _scan_secret_env(issues, top_env, ("env",), wf, "workflow env", stats)
    _check_dangerous_env(issues, top_env, ("env",), wf, "workflow env")

    for path, text in _iter_strings(wf.doc):
        if any(_TOJSON_SECRETS_RE.search(e) for e in _expressions(text)):
            issues.append(issue("WFS_SECRETS_DUMP", "HIGH", wf.loc(*path), "The whole secrets context is serialized (toJSON(secrets) or secrets.*), which can leak every secret to logs or outputs.",
                                "Reference individual secrets by name only where needed."))

    for jid, job in wf.job_items():
        jpath = ("jobs", jid)
        jn = _safe_name(jid)
        job_env = _env_map(job.get("env"))
        _scan_secret_env(issues, job_env, jpath + ("env",), wf, f"job '{jn}' env", stats)
        _check_dangerous_env(issues, job_env, jpath + ("env",), wf, f"job '{jn}' env")
        if "if" in job:
            _check_expr_sink(issues, job.get("if"), wf, wf.loc(*(jpath + ("if",))), f"the 'if' condition of job '{jn}'", stats)
        for img, ipath, iwhere in _image_entries(wf):
            if ipath[:2] == jpath and "${{" in img:
                _check_expr_sink(issues, img, wf, wf.loc(*ipath), f"the image of {iwhere}", stats)
        if "${{" in ro_text_of(job):
            _check_expr_sink(issues, ro_text_of(job), wf, wf.loc(*(jpath + ("runs-on",))), f"'runs-on' of job '{jn}'", stats)
        tainted: dict[str, list[tuple[str, str]]] = {}
        _collect_tainted_env(top_env, wf, tainted)
        _collect_tainted_env(job_env, wf, tainted)

        if "uses" in job and _s(job.get("secrets")).strip().lower() == "inherit":
            uses = _s(job.get("uses"))
            third = not uses.startswith("./")
            issues.append(issue("WFS_SECRETS_INHERIT", "HIGH" if third else "LOW", wf.loc(*(jpath + ("secrets",))),
                                f"Job '{jn}' passes all caller secrets to a reusable workflow (secrets: inherit).",
                                "Pass only the secrets the called workflow needs, explicitly."))

        services = job.get("services")
        if isinstance(services, dict):
            for sid, svc in services.items():
                if isinstance(svc, dict):
                    _scan_secret_env(issues, _env_map(svc.get("env")), jpath + ("services", sid, "env"), wf, "service env", stats, service=True)

        steps = list(wf.steps(job))
        risky_checkout_idx: list[int] = []
        for i, st in steps:
            spath = jpath + ("steps", i)
            uses = _s(st.get("uses")).strip()
            run = st.get("run")
            with_ = st.get("with") if isinstance(st.get("with"), dict) else {}
            step_env = _env_map(st.get("env"))
            _scan_secret_env(issues, step_env, spath + ("env",), wf, "step env", stats)
            _scan_secret_env(issues, dict(with_), spath + ("with",), wf, "step input", stats)
            _check_dangerous_env(issues, step_env, spath + ("env",), wf, "step env")
            if "if" in st:
                _check_expr_sink(issues, st.get("if"), wf, wf.loc(*(spath + ("if",))), f"the 'if' condition of step {i + 1} in job '{jn}'", stats)
            if isinstance(run, str):
                _scan_secret_text(issues, run, wf.loc(*(spath + ("run",))), "'run' script", stats)

            if priv:
                checked_out = False
                if uses.lower().startswith("actions/checkout@"):
                    ref = _normalize_expr(_s(with_.get("ref")))
                    repo = _normalize_expr(_s(with_.get("repository")))
                    if _HEAD_REF_RE.search(ref) or _HEAD_REF_RE.search(repo):
                        checked_out = True
                    if "issue_comment" in priv and "github.event.issue.number" in ref:
                        checked_out = True
                if isinstance(run, str) and _GIT_PR_FETCH_RE.search(run):
                    checked_out = True
                if checked_out:
                    risky_checkout_idx.append(i)
                    trig = "/".join(sorted(priv))
                    issues.append(issue("WFS_UNTRUSTED_CHECKOUT", "CRITICAL", wf.loc(*spath),
                                        f"Workflow triggered by {trig} checks out untrusted pull request code while running with base-repository privileges and secrets.",
                                        "Do not check out PR head code in privileged triggers; use workflow_run with validated artifacts, or split into an unprivileged pull_request workflow."))
                    sub = _s(with_.get("submodules")).lower()
                    if sub in ("true", "recursive"):
                        issues.append(issue("WFS_UNTRUSTED_SUBMODULES", "HIGH", wf.loc(*(spath + ("with", "submodules"))),
                                            "Untrusted checkout also fetches submodules, which can pull additional attacker-controlled code.",
                                            "Disable submodule checkout for untrusted refs."))
                if "workflow_run" in priv and (_ARTIFACT_DL_RE.search(uses) or (isinstance(run, str) and re.search(r"\bgh\s+run\s+download\b", run))):
                    risky_checkout_idx.append(i)
                    issues.append(issue("WFS_WORKFLOW_RUN_ARTIFACT", "HIGH", wf.loc(*spath),
                                        "workflow_run downloads artifacts produced by another (possibly untrusted) run; artifact contents are attacker-controlled.",
                                        "Treat downloaded artifacts as data only: never execute, source or write them into GITHUB_ENV/GITHUB_PATH without validation."))

            step_tainted = dict(tainted)
            _collect_tainted_env(step_env, wf, step_tainted)
            if isinstance(run, str):
                _audit_run_script(issues, run, st, job, wf, wf.loc(*(spath + ("run",))), step_tainted, stats)
            elif uses.lower().startswith("actions/github-script@"):
                sc = _s(with_.get("script"))
                refs = _untrusted_in(sc, wf)
                if refs:
                    sev = _worst(refs)
                    exprs = [e for e in _expressions(sc) if untrusted_refs(e, wf)]
                    if exprs and all(re.fullmatch(r"\s*tojson\s*\([^()]*\)\s*", e) for e in exprs) and sev == "HIGH" \
                            and not _expr_inside_quotes(sc):
                        sev = "MEDIUM"
                    stats["injection"] += 1
                    issues.append(issue("WFS_EXPRESSION_INJECTION", sev, wf.loc(*(spath + ("with", "script"))),
                                        f"Untrusted context ({_labels(refs)}) is interpolated into a github-script 'script' body.",
                                        "Read the value from context.payload or process.env instead of interpolating expressions into JavaScript."))
            elif with_:
                for k, v in with_.items():
                    kl = str(k).lower()
                    if kl in ("script", "command", "run", "inline", "exec", "args") or "script" in kl:
                        refs = _untrusted_in(_s(v), wf)
                        if refs:
                            stats["injection"] += 1
                            issues.append(issue("WFS_EXPRESSION_INJECTION", _worst(refs), wf.loc(*(spath + ("with", k))),
                                                f"Untrusted context ({_labels(refs)}) is interpolated into step input '{_safe_name(k)}', which an action may execute as a script.",
                                                "Pass the value via env: and let the action read the environment variable."))
        if risky_checkout_idx:
            first = min(risky_checkout_idx)
            for i, st in steps:
                if i <= first:
                    continue
                uses = _s(st.get("uses")).strip()
                if _LOCAL_ACTION_RE.match(uses):
                    issues.append(issue("WFS_LOCAL_ACTION_AFTER_UNTRUSTED_CHECKOUT", "CRITICAL", wf.loc(*("jobs", jid, "steps", i)),
                                        "A local action (uses: ./...) from the untrusted checkout runs in a privileged trigger context.",
                                        "Do not run local/composite actions from untrusted PR code in privileged workflows."))

        ro_text = ro_text_of(job)
        untrusted_trig = set(wf.triggers) & {"pull_request", "pull_request_target", "issue_comment", "discussion", "discussion_comment", "workflow_run"}
        if "self-hosted" in ro_text.lower() and untrusted_trig:
            issues.append(issue("WFS_SELF_HOSTED_UNTRUSTED_TRIGGER", "HIGH", wf.loc(*(jpath + ("runs-on",))),
                                f"Job '{jn}' runs on a self-hosted runner for externally triggerable event(s) {', '.join(sorted(untrusted_trig))}.",
                                "Use GitHub-hosted ephemeral runners for workflows that untrusted contributors can trigger."))
    return issues, stats


def workflow_audit_security(workflow_path: str | None = None, workflow_content: str | None = None, strict: bool = False,
                            verbose: bool = False, max_issues: int | None = None) -> dict:
    _limit(verbose, max_issues)
    _check_bool(strict, "strict")
    wfs = _load_wfs(workflow_path, workflow_content)
    issues: list[dict] = []
    files = []
    for wf in wfs:
        iss, st = _audit_security_wf(wf)
        issues += iss
        files.append(st)
    score = _risk_score(issues)
    summary = {"headline": _headline("Security audit", issues, score), "score": score, "files": [f["file"] for f in files],
               "injection_findings": sum(f["injection"] for f in files), "secret_findings": sum(f["secrets_found"] for f in files)}
    na = "Fix CRITICAL/HIGH findings using each issue's fix_hint, then re-run workflow_audit_security." if any(i["severity"] in FAIL_SEVERITIES for i in issues) else "No blocking security findings; review WARN items if any."
    return envelope(T_SEC, issues, summary, {"files": files}, na, verbose, max_issues, strict)


# ---------------------------------------------------------------- 2. workflow_check_pinning

_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-fA-F]{64}$")
_FIRST_PARTY_OWNERS = {"actions", "github"}
_REUSABLE_RE = re.compile(r"^[^/]+/[^/]+/\.github/workflows/[^/]+\.ya?ml$", re.I)


def classify_uses(uses: str) -> tuple[str, str, str | None]:
    """Return (kind, target, ref). kind: local, docker, reusable, first_party, third_party, expression, invalid."""
    u = uses.strip()
    if "${{" in u and not u.startswith("docker://"):
        return "expression", u, None
    if u.startswith("./") or u.startswith(".\\") or u == ".":
        return "local", u, None
    if u.startswith("docker://"):
        img = u[len("docker://"):]
        if "@" in img:
            target, ref = img.rsplit("@", 1)
        else:
            target, ref = img, None
            if ":" in img.rsplit("/", 1)[-1]:
                target, ref = img.rsplit(":", 1)
        return "docker", target, ref
    if "@" in u:
        target, ref = u.rsplit("@", 1)
    else:
        target, ref = u, None
    parts = target.split("/")
    if len(parts) < 2 or not parts[0] or not parts[1]:
        return "invalid", target, ref
    if _REUSABLE_RE.match(target):
        return "reusable", target, ref
    if parts[0].lower() in _FIRST_PARTY_OWNERS:
        return "first_party", target, ref
    return "third_party", target, ref


def _uses_entries(wf: WF):
    """Yield (uses, path, where)."""
    for jid, job in wf.job_items():
        if isinstance(job.get("uses"), str):
            yield job["uses"], ("jobs", jid, "uses"), f"job '{_safe_name(jid)}'"
        for i, st in wf.steps(job):
            if isinstance(st.get("uses"), str):
                yield st["uses"], ("jobs", jid, "steps", i, "uses"), f"job '{_safe_name(jid)}' step {i + 1}"


def _image_entries(wf: WF):
    for jid, job in wf.job_items():
        c = job.get("container")
        img = c.get("image") if isinstance(c, dict) else c
        if isinstance(img, str):
            yield img, ("jobs", jid, "container"), f"job '{_safe_name(jid)}' container"
        svcs = job.get("services")
        if isinstance(svcs, dict):
            for sid, sv in svcs.items():
                if isinstance(sv, dict):
                    im = sv.get("image")
                else:
                    im = sv
                if isinstance(im, str):
                    yield im, ("jobs", jid, "services", sid), f"job '{_safe_name(jid)}' service '{_safe_name(sid)}'"


def _image_pinned(img: str) -> bool:
    if "@" not in img:
        return False
    return bool(_DIGEST_RE.match(img.rsplit("@", 1)[1]))


def _short_action(target: str) -> str:
    t = target.strip()
    return t if re.match(r"^[A-Za-z0-9_./\-]{1,120}$", t) else "<action>"


def _audit_pinning_wf(wf: WF) -> tuple[list[dict], dict]:
    issues: list[dict] = []
    actions: list[dict] = []
    lines = wf.text.splitlines()
    for uses, path, where in _uses_entries(wf):
        kind, target, ref = classify_uses(uses)
        loc = wf.loc(*path)
        pinned = ref is not None and bool(_SHA40_RE.match(ref))
        entry = {"where": where, "kind": kind, "action": _short_action(target), "pinned": pinned if kind not in ("local", "expression") else None, "location": loc}
        if kind == "docker":
            entry["pinned"] = ref is not None and bool(_DIGEST_RE.match(ref))
        actions.append(entry)
        if kind == "local":
            continue
        if kind == "expression":
            issues.append(issue("WFP_DYNAMIC_USES", "LOW", loc, f"Action reference in {where} is built from an expression and cannot be checked statically.",
                                "Use a literal action reference pinned to a full commit SHA."))
            continue
        if kind == "invalid":
            issues.append(issue("WFP_INVALID_USES", "MEDIUM", loc, f"Action reference in {where} is not a valid 'owner/repo', local or docker reference.",
                                "Use owner/repo[/path]@ref, ./local/path or docker://image."))
            continue
        if kind == "docker":
            if not entry["pinned"]:
                issues.append(issue("WFP_DOCKER_ACTION_NOT_DIGEST_PINNED", "HIGH", loc, f"Docker action '{_short_action(target)}' in {where} is not pinned to a sha256 digest.",
                                    "Pin the image as docker://image@sha256:<64 hex digits>."))
            continue
        if not ref:
            issues.append(issue("WFP_MISSING_REF", "HIGH" if kind != "first_party" else "MEDIUM", loc,
                                f"Action '{_short_action(target)}' ({kind.replace('_', '-')}) in {where} has no version ref.",
                                "Pin the action to a full 40-character commit SHA."))
            continue
        if pinned:
            ln = wf.lm.line(*path)
            if ln and 1 <= ln <= len(lines) and not re.search(r"#\s*\S", lines[ln - 1].split("uses:", 1)[-1]):
                issues.append(issue("WFP_SHA_WITHOUT_VERSION_COMMENT", "INFO", loc, f"SHA-pinned action '{_short_action(target)}' in {where} has no version comment.",
                                    "Add a trailing comment such as '# v4.1.0' so humans can see which release the SHA corresponds to."))
            continue
        label = {"third_party": "Third-party action", "reusable": "Reusable workflow", "first_party": "First-party action"}[kind]
        sev = "LOW" if kind == "first_party" else "HIGH"
        refkind = "short commit SHA" if re.fullmatch(r"[0-9a-fA-F]{7,39}", ref) else "tag or branch"
        safe_ref = ref if re.match(r"^[A-Za-z0-9_./\-]{1,80}$", ref) else "<ref>"
        issues.append(issue("WFP_UNPINNED_REUSABLE_WORKFLOW" if kind == "reusable" else "WFP_UNPINNED_ACTION", sev, loc,
                            f"{label} '{_short_action(target)}' in {where} uses a mutable {refkind} ref '@{safe_ref}' instead of a full 40-character commit SHA.",
                            "Replace the tag/branch with the full commit SHA of the reviewed release (keep the version as a comment)."))
    for img, path, where in _image_entries(wf):
        if "${{" in img:
            continue
        if not _image_pinned(img):
            issues.append(issue("WFP_CONTAINER_IMAGE_NOT_DIGEST_PINNED", "MEDIUM", wf.loc(*path),
                                f"Image for {where} is not pinned to a sha256 digest.",
                                "Pin container and service images as image@sha256:<64 hex digits>."))
    kinds = Counter(a["kind"] for a in actions)
    stats = {"file": wf.name, "uses_total": len(actions), "by_kind": dict(kinds),
             "unpinned": sum(1 for a in actions if a["pinned"] is False), "actions": actions}
    return issues, stats


def workflow_check_pinning(workflow_path: str | None = None, workflow_content: str | None = None, strict: bool = False,
                           verbose: bool = False, max_issues: int | None = None) -> dict:
    _limit(verbose, max_issues)
    _check_bool(strict, "strict")
    wfs = _load_wfs(workflow_path, workflow_content)
    issues: list[dict] = []
    files = []
    for wf in wfs:
        iss, st = _audit_pinning_wf(wf)
        issues += iss
        files.append(st)
    score = _risk_score(issues)
    total = sum(f["uses_total"] for f in files)
    unp = sum(f["unpinned"] for f in files)
    summary = {"headline": _headline("Pinning check", issues, score), "score": score, "files": [f["file"] for f in files],
               "uses_total": total, "unpinned": unp}
    na = "Pin third-party actions and reusable workflows to full commit SHAs." if any(i["severity"] in FAIL_SEVERITIES for i in issues) else "Pinning looks acceptable; consider pinning first-party actions too."
    return envelope(T_PIN, issues, summary, {"files": files}, na, verbose, max_issues, strict)


# ---------------------------------------------------------------- 3. workflow_audit_permissions

_SCOPE_RE = re.compile(r"^[a-z\-]{1,40}$")
_WRITE_NEEDS: dict[str, re.Pattern[str]] = {
    "contents": re.compile(r"git\s+push|gh\s+release|action-gh-release|ncipollo/release-action|semantic-release|changesets/action|git\s+tag|create-pull-request|git-auto-commit|actions/deploy-pages|peaceiris/actions-gh-pages|softprops|release-drafter|upload-pages-artifact|EndBug|stefanzweifel/git-auto-commit", re.I),
    "id-token": re.compile(r"configure-aws-credentials|azure/login|google-github-actions/auth|vault-action|pypi-publish|gh-action-pypi-publish|sigstore|cosign|slsa-|docker/login-action|npm.*provenance|hashicorp/vault", re.I),
    "packages": re.compile(r"docker/build-push-action|docker\s+push|npm\s+publish|ghcr\.io|packages:|twine\s+upload|mvn\s+deploy|gradle.*publish|oras\s+push|helm\s+push", re.I),
    "pull-requests": re.compile(r"create-pull-request|pull-request|gh\s+pr\s+|labeler|danger|reviewdog|changeset|dependabot|comment", re.I),
    "issues": re.compile(r"gh\s+issue|issues|labeler|stale|comment", re.I),
    "deployments": re.compile(r"deploy", re.I),
    "security-events": re.compile(r"codeql|upload-sarif|trivy|snyk", re.I),
    "attestations": re.compile(r"attest", re.I),
}
_PUSH_AFTER_CHECKOUT_RE = re.compile(r"git\s+push", re.I)


def _parse_permissions(v: Any) -> tuple[str, dict[str, str]]:
    """Return (mode, scopes). mode: missing, none, read-all, write-all, scoped, invalid."""
    if v is None:
        return "missing", {}
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("read-all", "write-all"):
            return s, {}
        if s in ("{}", "none"):
            return "none", {}
        return "invalid", {}
    if isinstance(v, dict):
        if not v:
            return "none", {}
        scopes = {str(k): _s(val).strip().lower() for k, val in v.items()}
        if any(val not in ("read", "write", "none") for val in scopes.values()):
            return "invalid", scopes
        return "scoped", scopes
    return "invalid", {}


def _perm_desc(mode: str, scopes: dict[str, str]) -> str:
    if mode == "scoped":
        return ", ".join(f"{k}: {v}" for k, v in sorted(scopes.items()) if _SCOPE_RE.match(k))
    return mode


def _writes(mode: str, scopes: dict[str, str]) -> set[str]:
    if mode == "write-all":
        return {"*"}
    if mode == "scoped":
        return {k for k, v in scopes.items() if v == "write"}
    return set()


def _job_text(job: dict) -> str:
    parts: list[str] = []
    for _, t in _iter_strings(job):
        parts.append(t)
    return "\n".join(parts)


def _audit_permissions_wf(wf: WF) -> tuple[list[dict], dict]:
    issues: list[dict] = []
    top_present = "permissions" in wf.doc
    top_mode, top_scopes = _parse_permissions(wf.doc.get("permissions")) if top_present else ("missing", {})
    priv = _privileged_triggers(wf)
    jobs_info: list[dict] = []
    job_list = list(wf.job_items())
    all_jobs_declare = bool(job_list) and all("permissions" in job for _, job in job_list)

    if top_mode == "invalid":
        issues.append(issue("WFPM_INVALID_PERMISSIONS", "MEDIUM", wf.loc("permissions"), "Top-level permissions value is not valid.",
                            "Use read-all, write-all, {} or a mapping of scopes to read/write/none."))
    if top_mode == "write-all":
        issues.append(issue("WFPM_WRITE_ALL", "HIGH", wf.loc("permissions"), "Top-level 'permissions: write-all' grants the GITHUB_TOKEN write access to every scope.",
                            "Declare the minimal scopes explicitly, e.g. 'permissions: {contents: read}'."))
    if top_mode == "missing":
        if all_jobs_declare:
            issues.append(issue("WFPM_TOP_PERMISSIONS_MISSING", "INFO", wf.name, "Top-level permissions are not declared, but every job declares its own permissions.",
                                "Optionally add 'permissions: {}' or 'contents: read' at the top level as a safe default."))
        else:
            issues.append(issue("WFPM_TOP_PERMISSIONS_MISSING", "MEDIUM", wf.name, "Top-level permissions are not declared, so jobs without their own permissions inherit the repository default GITHUB_TOKEN permissions (possibly broad).",
                                "Add top-level 'permissions: contents: read' (or '{}') and grant writes per job."))

    for jid, job in job_list:
        jn = _safe_name(jid)
        jpath = ("jobs", jid)
        has_job_perms = "permissions" in job
        if has_job_perms:
            mode, scopes = _parse_permissions(job.get("permissions"))
            src = "job"
        else:
            mode, scopes = top_mode, top_scopes
            src = "top-level" if top_mode != "missing" else "default"
        if mode == "invalid":
            issues.append(issue("WFPM_INVALID_PERMISSIONS", "MEDIUM", wf.loc(*(jpath + ("permissions",))), f"Permissions of job '{jn}' are not valid.",
                                "Use read-all, write-all, {} or a mapping of scopes to read/write/none."))
        if mode == "write-all" and has_job_perms:
            issues.append(issue("WFPM_WRITE_ALL", "HIGH", wf.loc(*(jpath + ("permissions",))), f"Job '{jn}' sets 'permissions: write-all'.",
                                "Declare only the scopes the job needs."))
        if mode == "missing" and not has_job_perms and not all_jobs_declare:
            issues.append(issue("WFPM_JOB_PERMISSIONS_IMPLICIT", "LOW", wf.loc(*jpath), f"Job '{jn}' has no permissions and the workflow has no top-level permissions (implicit default token permissions).",
                                "Declare explicit minimal permissions for this job."))

        writes = _writes(mode, scopes)
        text = _job_text(job)
        uses_third_or_local = any(
            classify_uses(_s(st.get("uses")))[0] in ("third_party", "local", "reusable") for _, st in wf.steps(job)) or "uses" in job
        if writes and "*" not in writes:
            for scope in sorted(writes):
                if scope not in ("contents", "id-token", "packages"):
                    continue
                if _WRITE_NEEDS[scope].search(text):
                    continue
                if uses_third_or_local and scope != "id-token":
                    sev = "INFO"
                else:
                    sev = "LOW"
                issues.append(issue("WFPM_POSSIBLY_UNUSED_WRITE", sev, wf.loc(*(jpath + (("permissions",) if has_job_perms else ()))), 
                                    f"Job '{jn}' has '{scope}: write' ({src} permissions) but no obvious step needs it (heuristic).",
                                    f"Confirm '{scope}: write' is required; otherwise downgrade to read or remove it."))
        ploc = wf.loc(*(jpath + (("permissions",) if has_job_perms else ())))
        if priv and writes:
            issues.append(issue("WFPM_PRIVILEGED_TRIGGER_WRITE", "HIGH" if "*" in writes or "contents" in writes else "MEDIUM", ploc,
                                f"Job '{jn}' has write permissions ({_perm_desc(mode, scopes)}) in a workflow triggered by {'/'.join(sorted(priv))}.",
                                "Keep privileged-trigger workflows read-only unless the write is strictly necessary and guarded."))
        elif priv and mode == "missing":
            issues.append(issue("WFPM_PRIVILEGED_TRIGGER_WRITE", "MEDIUM", ploc,
                                f"Job '{jn}' runs in a workflow triggered by {'/'.join(sorted(priv))} with implicit default token permissions, which may include write scopes on older repositories.",
                                "Declare explicit minimal permissions such as 'permissions: contents: read' or 'permissions: {}'."))

        # persist-credentials
        steps = list(wf.steps(job))
        for idx, (i, st) in enumerate(steps):
            uses = _s(st.get("uses")).strip().lower()
            if not uses.startswith("actions/checkout@"):
                continue
            with_ = st.get("with") if isinstance(st.get("with"), dict) else {}
            pc = _s(with_.get("persist-credentials")).strip().lower()
            if pc == "false":
                continue
            later = steps[idx + 1:]
            later_text = "\n".join(_job_text(s) for _, s in later)
            needs_push = bool(_PUSH_AFTER_CHECKOUT_RE.search(later_text))
            if needs_push:
                sev = "INFO"
            elif not later:
                sev = "INFO"
            elif mode in ("none",) or (mode == "scoped" and scopes.get("contents", "none") in ("read", "none") and not writes):
                sev = "LOW"
            else:
                sev = "MEDIUM"
            issues.append(issue("WFPM_PERSIST_CREDENTIALS", sev, wf.loc(*(jpath + ("steps", i))),
                                f"actions/checkout in job '{jn}' leaves the GITHUB_TOKEN in the local git config (persist-credentials defaults to true).",
                                "Set 'persist-credentials: false' unless a later step must push with the checked-out credentials."))
        jobs_info.append({"job": jn, "permissions_source": src, "effective": _perm_desc(mode, scopes), "write_scopes": sorted(writes)})
    stats = {"file": wf.name, "top_level": _perm_desc(top_mode, top_scopes), "jobs": jobs_info}
    return issues, stats


def workflow_audit_permissions(workflow_path: str | None = None, workflow_content: str | None = None, strict: bool = False,
                               verbose: bool = False, max_issues: int | None = None) -> dict:
    _limit(verbose, max_issues)
    _check_bool(strict, "strict")
    wfs = _load_wfs(workflow_path, workflow_content)
    issues: list[dict] = []
    files = []
    for wf in wfs:
        iss, st = _audit_permissions_wf(wf)
        issues += iss
        files.append(st)
    score = _risk_score(issues)
    summary = {"headline": _headline("Permissions audit", issues, score), "score": score, "files": [f["file"] for f in files]}
    na = "Reduce token permissions (remove write-all, declare minimal scopes)." if any(i["severity"] in FAIL_SEVERITIES for i in issues) else "Permissions look acceptable; review WARN/INFO items if any."
    return envelope(T_PERM, issues, summary, {"files": files}, na, verbose, max_issues, strict)


# ---------------------------------------------------------------- 4. workflow_validate_dag

_JOB_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-]*$")
_STATUS_FN_RE = re.compile(r"\b(?:always|failure|cancelled)\s*\(\s*\)", re.I)


def _needs_list(job: dict) -> tuple[list[str], str | None]:
    n = job.get("needs")
    if n is None:
        return [], None
    if isinstance(n, str):
        return ([n] if n.strip() else []), ("empty" if not n.strip() else None)
    if isinstance(n, list):
        return [_s(x) for x in n], None
    return [], "invalid"


def _if_state(job: dict) -> str:
    """never | string_false | status_override | normal"""
    if "if" not in job:
        return "normal"
    v = job.get("if")
    if v is False:
        return "never"
    if isinstance(v, str):
        s = v.strip()
        inner = s[3:-2].strip() if s.startswith("${{") and s.endswith("}}") else s
        if inner.lower() == "false":
            return "never" if s.startswith("${{") else "string_false"
        if _STATUS_FN_RE.search(inner):
            return "status_override"
    return "normal"


def _find_cycles(graph: dict[str, list[str]]) -> list[list[str]]:
    cycles: list[list[str]] = []
    color: dict[str, int] = {}
    stack: list[str] = []
    seen_sets: set[frozenset] = set()

    def dfs(u: str) -> None:
        color[u] = 1
        stack.append(u)
        for v in graph.get(u, []):
            if v not in graph:
                continue
            c = color.get(v, 0)
            if c == 0:
                dfs(v)
            elif c == 1:
                cyc = stack[stack.index(v):]
                key = frozenset(cyc)
                if key not in seen_sets:
                    seen_sets.add(key)
                    cycles.append(cyc)
        stack.pop()
        color[u] = 2

    for n in graph:
        if color.get(n, 0) == 0:
            dfs(n)
    return cycles


def _audit_dag_wf(wf: WF) -> tuple[list[dict], dict]:
    issues: list[dict] = []
    if "jobs" not in wf.doc:
        issues.append(issue("WFD_NO_JOBS", "HIGH", wf.name, "Workflow has no 'jobs' mapping.", "Define at least one job under 'jobs:'."))
        return issues, {"file": wf.name, "jobs": 0}
    if not isinstance(wf.doc.get("jobs"), dict) or not wf.jobs:
        issues.append(issue("WFD_NO_JOBS", "HIGH", wf.loc("jobs"), "'jobs' must be a non-empty mapping of job ids.", "Define at least one job under 'jobs:'."))
        return issues, {"file": wf.name, "jobs": 0}
    if "on" not in wf.doc:
        issues.append(issue("WFD_NO_TRIGGER", "MEDIUM", wf.name, "Workflow has no 'on' trigger.", "Declare the events that trigger the workflow under 'on:'."))

    ids = [str(j) for j in wf.jobs]
    lower: dict[str, list[str]] = {}
    for j in ids:
        lower.setdefault(j.lower(), []).append(j)
        if not _JOB_ID_RE.match(j):
            issues.append(issue("WFD_INVALID_JOB_ID", "MEDIUM", wf.loc("jobs", j), f"Job id '{_safe_name(j)}' is invalid (must start with a letter or '_' and contain only alphanumerics, '-' or '_').",
                                "Rename the job id."))
    for k, v in lower.items():
        if len(v) > 1:
            issues.append(issue("WFD_JOB_ID_CASE_CONFLICT", "MEDIUM", wf.loc("jobs"), f"Job ids differ only by case: {', '.join(_safe_name(x) for x in v)}.",
                                "Use unique job ids regardless of case."))

    graph: dict[str, list[str]] = {j: [] for j in ids}
    idset = set(ids)
    never: set[str] = set()
    reusable_jobs: set[str] = set()
    for jid, job in wf.job_items():
        jn = _safe_name(jid)
        needs, err = _needs_list(job)
        if err == "empty":
            issues.append(issue("WFD_EMPTY_NEEDS", "LOW", wf.loc("jobs", jid, "needs"), f"Job '{jn}' has an empty 'needs' value.", "Remove 'needs' or list job ids."))
        if err == "invalid":
            issues.append(issue("WFD_INVALID_NEEDS", "MEDIUM", wf.loc("jobs", jid, "needs"), f"'needs' of job '{jn}' must be a job id or a list of job ids.", "Use 'needs: job' or 'needs: [a, b]'."))
        dup = [x for x, c in Counter(needs).items() if c > 1]
        if dup:
            issues.append(issue("WFD_DUPLICATE_NEEDS", "LOW", wf.loc("jobs", jid, "needs"), f"Job '{jn}' lists duplicate 'needs' entries.", "Remove duplicate entries."))
        for dep in dict.fromkeys(needs):
            if dep == jid:
                issues.append(issue("WFD_SELF_DEPENDENCY", "HIGH", wf.loc("jobs", jid, "needs"), f"Job '{jn}' depends on itself.", "Remove the self reference from 'needs'."))
            elif dep not in idset:
                issues.append(issue("WFD_UNKNOWN_NEEDS", "HIGH", wf.loc("jobs", jid, "needs"), f"Job '{jn}' needs '{_safe_name(dep)}', which is not defined in this workflow.",
                                    "Fix the job id in 'needs' or define the missing job."))
            else:
                graph[jid].append(dep)
        is_reusable = isinstance(job.get("uses"), str) and bool(job["uses"].strip())
        if "uses" in job and not is_reusable:
            issues.append(issue("WFD_EMPTY_USES", "MEDIUM", wf.loc("jobs", jid, "uses"), f"Job '{jn}' has an empty or non-string 'uses'.", "Reference a reusable workflow or remove 'uses'."))
        if is_reusable:
            reusable_jobs.add(jid)
            if "steps" in job or "runs-on" in job:
                issues.append(issue("WFD_REUSABLE_JOB_CONFLICT", "HIGH", wf.loc("jobs", jid), f"Job '{jn}' calls a reusable workflow ('uses') but also defines 'steps' or 'runs-on'.",
                                    "A reusable-workflow caller job cannot have steps or runs-on."))
        else:
            if "runs-on" not in job:
                issues.append(issue("WFD_RUNS_ON_MISSING", "HIGH", wf.loc("jobs", jid), f"Job '{jn}' has no 'runs-on'.", "Add 'runs-on: ubuntu-latest' (or the intended runner)."))
            st = job.get("steps")
            if not isinstance(st, list) or not st:
                issues.append(issue("WFD_STEPS_MISSING", "MEDIUM", wf.loc("jobs", jid), f"Job '{jn}' has no steps.", "Add steps or call a reusable workflow with 'uses'."))
            else:
                for i, s in enumerate(st):
                    if not isinstance(s, dict):
                        issues.append(issue("WFD_STEP_INVALID", "MEDIUM", wf.loc("jobs", jid, "steps", i), f"Step {i + 1} of job '{jn}' is not a mapping.", "Each step must be a mapping with 'uses' or 'run'."))
                for i, s in wf.steps(job):
                    if ("uses" in s) == ("run" in s):
                        issues.append(issue("WFD_STEP_USES_RUN", "MEDIUM", wf.loc("jobs", jid, "steps", i), f"Step {i + 1} of job '{jn}' must have exactly one of 'uses' or 'run'.",
                                            "Give each step either 'uses' or 'run'."))
            tm = job.get("timeout-minutes")
            if tm is None:
                issues.append(issue("WFD_TIMEOUT_MISSING", "LOW", wf.loc("jobs", jid), f"Job '{jn}' has no 'timeout-minutes' (defaults to 360 minutes).",
                                    "Set 'timeout-minutes' to bound runaway jobs."))
            else:
                try:
                    tv = float(_s(tm))
                    if not math.isfinite(tv):
                        issues.append(issue("WFD_TIMEOUT_INVALID", "LOW", wf.loc("jobs", jid, "timeout-minutes"), f"Job '{jn}' has a non-finite 'timeout-minutes'.", "Use a positive finite number of minutes."))
                    elif tv <= 0:
                        issues.append(issue("WFD_TIMEOUT_INVALID", "LOW", wf.loc("jobs", jid, "timeout-minutes"), f"Job '{jn}' has a non-positive 'timeout-minutes'.", "Use a positive timeout."))
                    elif tv > 360:
                        issues.append(issue("WFD_TIMEOUT_INVALID", "LOW", wf.loc("jobs", jid, "timeout-minutes"), f"Job '{jn}' sets 'timeout-minutes' above the 360 minute GitHub-hosted limit.", "Use 360 or less."))
                except ValueError:
                    if "${{" not in _s(tm):
                        issues.append(issue("WFD_TIMEOUT_INVALID", "LOW", wf.loc("jobs", jid, "timeout-minutes"), f"Job '{jn}' has a non-numeric 'timeout-minutes'.", "Use a number of minutes."))
        st_if = _if_state(job)
        if st_if == "never":
            never.add(jid)
            issues.append(issue("WFD_UNREACHABLE_JOB", "LOW", wf.loc("jobs", jid, "if"), f"Job '{jn}' has 'if: false' and will never run.", "Remove the job or fix the condition."))
        elif st_if == "string_false":
            issues.append(issue("WFD_IF_STRING_FALSE", "MEDIUM", wf.loc("jobs", jid, "if"), f"Job '{jn}' uses if: 'false' as a quoted string, which is truthy, so the job always runs.",
                                "Use the boolean 'if: false' or '${{ false }}' to disable the job."))

    cycles = _find_cycles(graph)
    in_cycle: set[str] = set()
    for cyc in cycles:
        in_cycle.update(cyc)
        chain = " -> ".join(_safe_name(x) for x in cyc + [cyc[0]])
        issues.append(issue("WFD_CYCLE", "HIGH", wf.loc("jobs", cyc[0]), f"Cyclic 'needs' dependency: {chain}.", "Break the cycle so the job graph is a DAG."))

    # unreachable propagation: a job whose dependency never runs is skipped unless it overrides with always()/failure()/cancelled()
    changed = True
    skipped = set(never)
    while changed:
        changed = False
        for jid, job in wf.job_items():
            if jid in skipped or jid in in_cycle:
                continue
            if _if_state(job) == "status_override":
                continue
            if any(d in skipped for d in graph.get(jid, [])):
                skipped.add(jid)
                changed = True
                issues.append(issue("WFD_UNREACHABLE_JOB", "LOW", wf.loc("jobs", jid), f"Job '{_safe_name(jid)}' depends on a job that never runs, so it is skipped.",
                                    "Fix the upstream condition or add 'if: always()' if the job should still run."))

    # orphan: jobs that nothing needs and that need nothing, in a multi-job workflow (informational)
    dependents: Counter = Counter()
    for j, deps in graph.items():
        for d in deps:
            dependents[d] += 1
    conc_top = "concurrency" in wf.doc
    jobs_with_conc = sum(1 for _, job in wf.job_items() if "concurrency" in job)
    if not conc_top and jobs_with_conc < len(ids) and "workflow_call" not in wf.triggers:
        issues.append(issue("WFD_CONCURRENCY_MISSING", "INFO", wf.name, "No 'concurrency' group is defined, so repeated runs (e.g. rapid pushes) are not de-duplicated or cancelled.",
                            "Consider a 'concurrency' group keyed by workflow and ref; avoid cancel-in-progress for deployments."))
    order = _topo(graph)
    stats = {"file": wf.name, "jobs": len(ids), "edges": sum(len(v) for v in graph.values()), "cycles": len(cycles),
             "topological_order": order, "reusable_jobs": sorted(_safe_name(x) for x in reusable_jobs),
             "triggers": wf.triggers, "concurrency": conc_top or jobs_with_conc == len(ids)}
    return issues, stats


def _topo(graph: dict[str, list[str]]) -> list[str]:
    """Kahn order (dependencies first); jobs in cycles are omitted."""
    indeg = {j: 0 for j in graph}
    rev: dict[str, list[str]] = {j: [] for j in graph}
    for j, deps in graph.items():
        for d in deps:
            if d in graph:
                indeg[j] += 1
                rev[d].append(j)
    q = sorted(j for j, d in indeg.items() if d == 0)
    out: list[str] = []
    while q:
        n = q.pop(0)
        out.append(_safe_name(n))
        for m in rev[n]:
            indeg[m] -= 1
            if indeg[m] == 0:
                q.append(m)
        q.sort()
    return out


def workflow_validate_dag(workflow_path: str | None = None, workflow_content: str | None = None, strict: bool = False,
                          verbose: bool = False, max_issues: int | None = None) -> dict:
    _limit(verbose, max_issues)
    _check_bool(strict, "strict")
    wfs = _load_wfs(workflow_path, workflow_content)
    issues: list[dict] = []
    files = []
    for wf in wfs:
        iss, st = _audit_dag_wf(wf)
        issues += iss
        files.append(st)
    score = _risk_score(issues)
    summary = {"headline": _headline("DAG validation", issues, score), "score": score, "files": [f["file"] for f in files],
               "jobs": sum(f.get("jobs", 0) for f in files), "cycles": sum(f.get("cycles", 0) for f in files)}
    na = "Fix job graph errors (cycles, unknown needs, missing runs-on)." if any(i["severity"] in FAIL_SEVERITIES for i in issues) else "Job graph is valid; review WARN/INFO items if any."
    return envelope(T_DAG, issues, summary, {"files": files}, na, verbose, max_issues, strict)


# ---------------------------------------------------------------- 5. workflow_diff_risk

_SEV_LEVEL = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
_RISKY_TRIGGERS = {"pull_request_target", "workflow_run", "issue_comment"}


def _fingerprint(i: dict) -> tuple:
    msg = re.sub(r"step \d+", "step", i["message"])
    job = ""
    m = re.search(r"job '([^']*)'", msg)
    if m:
        job = m.group(1)
    return (i["code"], job, msg)


def _all_findings(wf: WF) -> list[dict]:
    out: list[dict] = []
    for fn in (_audit_security_wf, _audit_pinning_wf, _audit_permissions_wf, _audit_dag_wf):
        out += fn(wf)[0]
    return out


def _third_party_actions(wf: WF) -> set[str]:
    res = set()
    for uses, _, _ in _uses_entries(wf):
        kind, target, _ = classify_uses(uses)
        if kind in ("third_party", "reusable", "docker"):
            res.add(_short_action(target).lower())
    return res


def _effective_permissions(wf: WF) -> dict[str, tuple[str, frozenset]]:
    """Per job: (mode, write scopes) using the override model (job permissions replace workflow permissions)."""
    top_present = "permissions" in wf.doc
    tm, ts = _parse_permissions(wf.doc.get("permissions")) if top_present else ("missing", {})
    out: dict[str, tuple[str, frozenset]] = {}
    for jid, job in wf.job_items():
        if "permissions" in job:
            m, sc = _parse_permissions(job.get("permissions"))
        else:
            m, sc = tm, ts
        out[jid] = (m, frozenset(_writes(m, sc)))
    return out


def _permission_escalations(bw: WF, hw: WF) -> list[str]:
    b, h = _effective_permissions(bw), _effective_permissions(hw)
    res: list[str] = []
    b_all_explicit_min = bool(b) and all(m in ("none", "read-all", "scoped") and "*" not in w for m, w in b.values())
    for jid, (hm, hw_) in h.items():
        name = _safe_name(jid)
        if jid in b:
            bm, bw_ = b[jid]
        else:
            # new job: compare with the least-privileged base job
            if not b:
                continue
            bm, bw_ = ("write-all", frozenset({"*"})) if any("*" in w for _, w in b.values()) else ("scoped", frozenset().union(*(w for _, w in b.values())))
        if "*" in hw_ and "*" not in bw_:
            res.append(f"job '{name}' gained write-all permissions")
            continue
        if "*" in bw_:
            continue
        added = sorted(hw_ - bw_)
        if added:
            res.append(f"job '{name}' gained write scope(s): " + ", ".join(added[:8]))
        if hm == "missing" and bm in ("none", "read-all", "scoped") and jid in b:
            res.append(f"job '{name}' lost its explicit permissions (now implicit defaults)")
        elif hm == "missing" and jid not in b and b_all_explicit_min:
            res.append(f"new job '{name}' uses implicit default permissions")
    return res


def _self_hosted(wf: WF) -> bool:
    for _, job in wf.job_items():
        ro = job.get("runs-on")
        txt = " ".join(_s(x) for x in ro) if isinstance(ro, list) else (_s(ro) if not isinstance(ro, dict) else _s(ro.get("labels")) + _s(ro.get("group")))
        if "self-hosted" in txt.lower():
            return True
    return False


def _inherit(wf: WF) -> bool:
    return any(_s(job.get("secrets")).strip().lower() == "inherit" for _, job in wf.job_items())


def workflow_diff_risk(base_path: str | None = None, head_path: str | None = None, base_content: str | None = None, head_content: str | None = None,
                       verbose: bool = False, max_issues: int | None = None) -> dict:
    _limit(verbose, max_issues)
    if base_path is None and base_content is None:
        raise InputError("WFG_INPUT_INVALID", "Provide base_path or base_content (the old version).")
    if head_path is None and head_content is None:
        raise InputError("WFG_INPUT_INVALID", "Provide head_path or head_content (the new version).")
    b_items = _load_inputs(base_path, base_content, "base", allow_dir=False)
    h_items = _load_inputs(head_path, head_content, "head", allow_dir=False)
    b_name, b_text = b_items[0]
    h_name, h_text = h_items[0]
    bw = WF("base:" + b_name, b_text)
    hw = WF("head:" + h_name, h_text)
    b_issues, h_issues = _all_findings(bw), _all_findings(hw)
    b_score, h_score = _risk_score(b_issues), _risk_score(h_issues)

    b_cnt = Counter(_fingerprint(i) for i in b_issues)
    new_issues: list[dict] = []
    for i in h_issues:
        k = _fingerprint(i)
        if b_cnt.get(k, 0) > 0:
            b_cnt[k] -= 1
        else:
            new_issues.append(i)
    h_cnt = Counter(_fingerprint(i) for i in h_issues)
    resolved: list[dict] = []
    for i in b_issues:
        k = _fingerprint(i)
        if h_cnt.get(k, 0) > 0:
            h_cnt[k] -= 1
        else:
            resolved.append(i)

    escalations: list[str] = []
    added_trig = sorted((set(hw.triggers) & _RISKY_TRIGGERS) - (set(bw.triggers) & _RISKY_TRIGGERS))
    if added_trig:
        escalations.append("privileged trigger(s) added: " + ", ".join(added_trig))
    escalations += ["effective permissions increased: " + e for e in _permission_escalations(bw, hw)]
    new_actions = sorted(_third_party_actions(hw) - _third_party_actions(bw))
    notices: list[str] = []
    if new_actions:
        notices.append("new third-party action(s)/reusable workflow(s): " + ", ".join(new_actions[:10]))
    if _self_hosted(hw) and not _self_hosted(bw):
        escalations.append("self-hosted runner added")
    if _inherit(hw) and not _inherit(bw):
        escalations.append("'secrets: inherit' added")

    new_serious = [i for i in new_issues if i["severity"] in FAIL_SEVERITIES]
    b_max = max((_SEV_LEVEL[i["severity"]] for i in b_issues), default=0)
    h_max = max((_SEV_LEVEL[i["severity"]] for i in h_issues), default=0)
    new_weight = sum(_WEIGHT.get(i["severity"], 0) for i in new_issues)
    res_weight = sum(_WEIGHT.get(i["severity"], 0) for i in resolved)
    delta = h_score - b_score
    hard = bool(new_serious) or bool(escalations) or h_max > b_max
    if hard or notices or new_weight > res_weight or delta < 0:
        verdict = "INCREASED"
    elif res_weight > new_weight or delta > 0:
        verdict = "DECREASED"
    else:
        verdict = "UNCHANGED"

    out_issues: list[dict] = [dict(i, change="new") for i in new_issues]
    out_issues += [dict(i, change="resolved", previous_severity=i["severity"], severity="INFO") for i in resolved]
    for e in escalations:
        out_issues.append(issue("WFR_RISK_ESCALATION", "HIGH", None, "Risk escalation: " + e + ".", "Confirm the change is intended and reviewed.", change="new"))
    for e in notices:
        out_issues.append(issue("WFR_NEW_THIRD_PARTY_ACTION", "MEDIUM", None, "Supply-chain change: " + e + ".", "Review the new action's source and pin it to a full commit SHA.", change="new"))

    status = "FAIL" if verdict == "INCREASED" and hard else ("WARN" if verdict == "INCREASED" else "PASS")
    summary = {
        "headline": f"Risk {verdict}: score {b_score} -> {h_score} ({'+' if delta > 0 else ''}{delta}); {len(new_issues)} new, {len(resolved)} resolved finding(s).",
        "verdict": verdict, "base_score": b_score, "head_score": h_score, "score_delta": delta,
        "new_findings": len(new_issues), "resolved_findings": len(resolved), "new_critical_or_high": len(new_serious),
        "base_file": b_name, "head_file": h_name,
    }
    lim = _limit(verbose, max_issues)
    data = {"new_findings": new_issues[:lim], "resolved_findings": resolved[:lim],
            "data_truncated": len(new_issues) > lim or len(resolved) > lim,
            "escalations": escalations, "supply_chain_notices": notices,
            "new_third_party_actions": new_actions, "base_triggers": bw.triggers, "head_triggers": hw.triggers}
    na = {"INCREASED": "Review new findings and escalations before merging the workflow change.",
          "DECREASED": "Risk decreased; no action required.",
          "UNCHANGED": "No risk change detected."}[verdict]
    return envelope(T_DIFF, out_issues, summary, data, na, verbose, max_issues, False, status_override=status)


TOOLS = {
    T_SEC: workflow_audit_security,
    T_PIN: workflow_check_pinning,
    T_PERM: workflow_audit_permissions,
    T_DAG: workflow_validate_dag,
    T_DIFF: workflow_diff_risk,
}
