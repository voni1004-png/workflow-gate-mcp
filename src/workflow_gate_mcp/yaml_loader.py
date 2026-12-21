"""Safe YAML loader for GitHub Actions workflow files.

Defences: alias/anchor bombs (alias count, node count, expanded node and character
budgets checked while constructing), duplicate keys, custom tags, multi-document
streams and deep nesting. Uses YAML 1.2 core scalar rules (only true/false are
booleans, mapping keys stay strings) so that the 'on:' key, 'no', 'off', 'yes'
and version-like scalars are not silently re-typed. Records a path -> line map.
Fully offline.
"""

from __future__ import annotations

import re
from typing import Any

import yaml

from workflow_gate_mcp.security import GateError

MAX_YAML_DEPTH = 32
MAX_YAML_NODES = 20_000
MAX_YAML_ALIASES = 100
MAX_YAML_EXPANDED_NODES = 40_000
MAX_YAML_EXPANDED_CHARS = 4 * 1024 * 1024

_MULTI_DOC_RE = re.compile(r"^(?:---|\.\.\.)\s*(?:#.*)?$", re.MULTILINE)
_DOC_START_RE = re.compile(r"^---(\s|$)", re.MULTILINE)

_STANDARD_YAML_TAGS = frozenset({
    "tag:yaml.org,2002:map",
    "tag:yaml.org,2002:seq",
    "tag:yaml.org,2002:str",
    "tag:yaml.org,2002:int",
    "tag:yaml.org,2002:float",
    "tag:yaml.org,2002:bool",
    "tag:yaml.org,2002:null",
    "tag:yaml.org,2002:merge",
})


class _WorkflowSafeLoader(yaml.SafeLoader):
    """Hardened SafeLoader rejecting duplicate keys, custom tags, and alias bombs."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._node_count = 0
        self._alias_count = 0
        self._depth = 0
        self._budget = [MAX_YAML_EXPANDED_NODES]
        self._chars = [MAX_YAML_EXPANDED_CHARS]
        self.lines: dict[tuple, int] = {}
        self._path_stack: list[tuple] = [()]
        self._construct_depth = 0

    # ---- compose-time limits (node/alias/depth/tags)
    def compose_node(self, parent: Any, index: Any) -> Any:
        self._node_count += 1
        if self._node_count > MAX_YAML_NODES:
            raise GateError(
                "WFY_YAML_SAFETY_VIOLATION",
                f"YAML node count exceeds safety limit ({MAX_YAML_NODES}).",
                "Simplify the workflow file or remove repeated anchor/alias expansions.",
            )
        if self.check_event(yaml.AliasEvent):
            self._alias_count += 1
            if self._alias_count > MAX_YAML_ALIASES:
                raise GateError(
                    "WFY_YAML_SAFETY_VIOLATION",
                    f"YAML alias count exceeds safety limit ({MAX_YAML_ALIASES}).",
                    "Reduce YAML anchor/alias usage to prevent alias bomb expansion.",
                )
        self._depth += 1
        if self._depth > MAX_YAML_DEPTH:
            raise GateError(
                "WFY_YAML_SAFETY_VIOLATION",
                f"YAML nesting depth exceeds safety limit ({MAX_YAML_DEPTH}).",
                "Flatten deeply nested YAML structures.",
            )
        try:
            node = super().compose_node(parent, index)
        finally:
            self._depth -= 1
        if node is not None and node.tag and node.tag not in _STANDARD_YAML_TAGS:
            raise GateError(
                "WFY_YAML_SAFETY_VIOLATION",
                "Custom or non-standard YAML tag is blocked.",
                "Use standard YAML types only (strings, numbers, booleans, lists, mappings).",
            )
        return node

    # ---- construct-time expansion budget (real-time, before amplification happens)
    def _charge(self, n: int = 1, chars: int = 0) -> None:
        self._budget[0] -= n
        self._chars[0] -= chars
        if self._budget[0] < 0 or self._chars[0] < 0:
            raise GateError(
                "WFY_YAML_SAFETY_VIOLATION",
                "Expanded YAML exceeds the safety budget (possible alias bomb).",
                "Remove recursive or amplified YAML anchors/aliases.",
            )

    def construct_object(self, node: Any, deep: bool = False) -> Any:
        self._charge(1, len(node.value) if isinstance(node, yaml.ScalarNode) else 0)
        self._construct_depth += 1
        if self._construct_depth > MAX_YAML_DEPTH * 2:
            self._construct_depth -= 1
            raise GateError(
                "WFY_YAML_SAFETY_VIOLATION",
                f"Expanded YAML depth exceeds safety limit ({MAX_YAML_DEPTH}).",
                "Reduce nested anchors/aliases.",
            )
        try:
            return super().construct_object(node, deep)
        finally:
            self._construct_depth -= 1


# YAML 1.2 core schema: booleans are only true/false; no timestamps, no sexagesimals, no octal '010'.
_WorkflowSafeLoader.yaml_implicit_resolvers = {
    ch: [(tag, rx) for tag, rx in lst if tag not in (
        "tag:yaml.org,2002:bool", "tag:yaml.org,2002:timestamp", "tag:yaml.org,2002:int", "tag:yaml.org,2002:float")]
    for ch, lst in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_WorkflowSafeLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF"))
_WorkflowSafeLoader.add_implicit_resolver(
    "tag:yaml.org,2002:int",
    re.compile(r"^(?:[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)$"), list("-+0123456789"))
_WorkflowSafeLoader.add_implicit_resolver(
    "tag:yaml.org,2002:float",
    re.compile(r"^(?:[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$"),
    list("-+0123456789."))


def _key_to_str(loader: _WorkflowSafeLoader, key_node: yaml.Node) -> Any:
    if isinstance(key_node, yaml.ScalarNode):
        # keep keys as written (strings); 'on', 'no', 'yes', numbers stay textual
        return key_node.value
    key = loader.construct_object(key_node, deep=True)
    try:
        hash(key)
    except TypeError as exc:
        raise GateError(
            "WFY_YAML_SAFETY_VIOLATION",
            "Unhashable YAML mapping key is not allowed.",
            "Use scalar string keys in workflow YAML mappings.",
        ) from exc
    return key


def _construct_mapping_no_dupes(loader: _WorkflowSafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    explicit: set[Any] = set()
    merged: dict[Any, Any] = {}
    base_path = loader._path_stack[-1]
    loader.lines.setdefault(base_path, node.start_mark.line + 1)
    for key_node, value_node in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            key: Any = "<<"
        else:
            key = _key_to_str(loader, key_node)
        if key == "<<" and isinstance(value_node, (yaml.MappingNode, yaml.SequenceNode)):
            val = loader.construct_object(value_node, deep=deep)
            sources = [val] if isinstance(val, dict) else (val if isinstance(val, list) else [])
            for src in sources:
                if isinstance(src, dict):
                    for mk, mv in src.items():
                        merged.setdefault(mk, mv)
            continue
        if key in explicit:
            line = getattr(key_node.start_mark, "line", 0) + 1
            raise GateError(
                "WFY_YAML_SAFETY_VIOLATION",
                f"Duplicate YAML key detected at line {line}.",
                "Remove duplicate keys so the workflow is unambiguous.",
            )
        explicit.add(key)
        child_path = base_path + (key,)
        loader.lines.setdefault(child_path, key_node.start_mark.line + 1)
        loader._path_stack.append(child_path)
        try:
            mapping[key] = loader.construct_object(value_node, deep=deep)
        finally:
            loader._path_stack.pop()
    for mk, mv in merged.items():
        if mk not in explicit:
            mapping[mk] = mv
    return mapping


def _construct_sequence(loader: _WorkflowSafeLoader, node: yaml.SequenceNode, deep: bool = False) -> list[Any]:
    out: list[Any] = []
    base_path = loader._path_stack[-1]
    loader.lines.setdefault(base_path, node.start_mark.line + 1)
    for idx, child in enumerate(node.value):
        child_path = base_path + (idx,)
        loader.lines.setdefault(child_path, child.start_mark.line + 1)
        loader._path_stack.append(child_path)
        try:
            out.append(loader.construct_object(child, deep=deep))
        finally:
            loader._path_stack.pop()
    return out


def _construct_int_12(loader: _WorkflowSafeLoader, node: yaml.ScalarNode) -> int:
    v = loader.construct_scalar(node)
    sign = -1 if v.startswith("-") else 1
    if v[:1] in "+-":
        v = v[1:]
    if v.startswith("0x"):
        return sign * int(v[2:], 16)
    if v.startswith("0o"):
        return sign * int(v[2:], 8)
    return sign * int(v, 10)


_WorkflowSafeLoader.add_constructor("tag:yaml.org,2002:int", _construct_int_12)
_WorkflowSafeLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping_no_dupes)
_WorkflowSafeLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_SEQUENCE_TAG, _construct_sequence)


class LineMap:
    """Path -> 1-based line lookup with fallback to the nearest ancestor path."""

    def __init__(self, lines: dict[tuple, int]) -> None:
        self._lines = lines

    def line(self, *path: Any) -> int | None:
        p = tuple(path)
        while True:
            if p in self._lines:
                return self._lines[p]
            if not p:
                return None
            p = p[:-1]


def load_workflow_yaml_safe(text: str, label: str = "<inline>") -> tuple[dict[str, Any], LineMap]:
    """Safely parse a single-document workflow YAML mapping. Returns (data, line map)."""
    if not isinstance(text, str):
        raise GateError("WFG_INPUT_INVALID", "Workflow content must be a string.")
    if not text.strip():
        raise GateError(
            "WFG_PARSE_ERROR",
            f"Workflow '{label}' is empty.",
            "Provide a GitHub Actions workflow YAML file with 'on' and 'jobs'.",
        )
    starts = _DOC_START_RE.findall(text)
    lines = text.splitlines()
    end_idx = [i for i, ln in enumerate(lines) if re.match(r"^\.\.\.\s*(?:#.*)?$", ln)]
    bad_end = False
    for i in end_idx:
        rest = [ln for ln in lines[i + 1:] if ln.strip() and not ln.lstrip().startswith("#")]
        if rest:
            bad_end = True
    if len(starts) > 1 or len(end_idx) > 1 or bad_end:
        raise GateError(
            "WFY_YAML_SAFETY_VIOLATION",
            f"Multi-document YAML stream detected in '{label}'.",
            "Use one workflow per file (single YAML document).",
        )

    loader = _WorkflowSafeLoader(text)
    try:
        data = loader.get_single_data()
    except GateError:
        raise
    except yaml.composer.ComposerError:
        raise GateError(
            "WFY_YAML_SAFETY_VIOLATION",
            f"YAML structure error in '{label}' (multi-document or invalid anchor).",
            "Provide a single valid YAML document without invalid anchors.",
        ) from None
    except yaml.YAMLError as exc:
        # never include the exception text: PyYAML snippets echo the source line (could hold secrets)
        line_info = ""
        mark = getattr(exc, "problem_mark", None)
        if mark is not None:
            line_info = f" at line {mark.line + 1}, column {mark.column + 1}"
        raise GateError(
            "WFG_PARSE_ERROR",
            f"Invalid YAML syntax in '{label}'{line_info}.",
            "Fix the YAML syntax error and retry.",
        ) from None
    except (RecursionError, ValueError) as exc:
        if isinstance(exc, ValueError) and not isinstance(exc, yaml.YAMLError):
            raise GateError("WFG_PARSE_ERROR", f"Invalid YAML value in '{label}'.", "Check numeric/scalar values.") from None
        raise GateError("WFY_YAML_SAFETY_VIOLATION", f"YAML in '{label}' is nested too deeply.") from None
    finally:
        lines = dict(loader.lines)
        loader.dispose()

    if data is None:
        raise GateError(
            "WFG_PARSE_ERROR",
            f"Workflow '{label}' parsed to an empty document.",
            "Define a workflow with top-level 'on' and 'jobs'.",
        )
    if not isinstance(data, dict):
        raise GateError(
            "WFG_PARSE_ERROR",
            f"Workflow root in '{label}' must be a YAML mapping.",
            "Use a top-level YAML mapping with 'on:' and 'jobs:'.",
        )
    _check_expanded_size(data, [MAX_YAML_EXPANDED_NODES], [MAX_YAML_EXPANDED_CHARS])
    return data, LineMap(lines)


def _check_expanded_size(obj: Any, budget: list[int], chars: list[int], depth: int = 0) -> None:
    """Walk the constructed graph counting every alias visit (shared objects are re-counted)."""
    if depth > MAX_YAML_DEPTH * 2:
        raise GateError("WFY_YAML_SAFETY_VIOLATION", f"Expanded YAML depth exceeds safety limit ({MAX_YAML_DEPTH}).",
                        "Reduce nested anchors/aliases.")
    budget[0] -= 1
    if isinstance(obj, str):
        chars[0] -= len(obj)
    if budget[0] < 0 or chars[0] < 0:
        raise GateError("WFY_YAML_SAFETY_VIOLATION", "Expanded YAML exceeds the safety budget (possible alias bomb).",
                        "Remove recursive or amplified YAML anchors/aliases.")
    if isinstance(obj, dict):
        for k, v in obj.items():
            _check_expanded_size(k, budget, chars, depth + 1)
            _check_expanded_size(v, budget, chars, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _check_expanded_size(v, budget, chars, depth + 1)
