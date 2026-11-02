import ast
import re
from pathlib import Path

from ampbomb.checks.base import Finding

_RULE_ID = "yaml-bomb.unbounded-anchor-alias-expansion"

_YAML_CALL_NAMES = {"load", "safe_load", "load_all"}
_ALIAS_GUARD_RE = re.compile(r"(?i)alias|anchor")

_JS_CALL_RE = re.compile(r"(?i)\byaml\.load\s*\(")


def analyze(file_path: Path) -> list[Finding]:
    suffix = file_path.suffix.lower()
    if suffix == ".py":
        return _analyze_python(file_path)
    if suffix in (".js", ".ts"):
        return _analyze_js(file_path)
    return []


def _analyze_python(file_path: Path) -> list[Finding]:
    try:
        source = file_path.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(source)
    except (SyntaxError, OSError):
        return []

    if _has_custom_loader_guard(tree, source):
        return []

    findings = []
    for call_node in _find_yaml_calls(tree):
        findings.append(
            Finding(
                rule_id=_RULE_ID,
                message="yaml.load/safe_load/load_all call with no custom loader "
                "guarding alias/anchor expansion",
                severity="medium",
                file_path=str(file_path),
                line=call_node.lineno,
                confidence="medium",
            )
        )
    return findings


def _analyze_js(file_path: Path) -> list[Finding]:
    try:
        source = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    findings = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        if _JS_CALL_RE.search(line):
            findings.append(
                Finding(
                    rule_id=_RULE_ID,
                    message="yaml.load call (js-yaml) with no alias/anchor expansion guard",
                    severity="medium",
                    file_path=str(file_path),
                    line=lineno,
                    confidence="medium",
                )
            )
    return findings


def _find_yaml_calls(tree: ast.AST) -> list[ast.Call]:
    results = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in _YAML_CALL_NAMES:
            if isinstance(func.value, ast.Name) and func.value.id == "yaml":
                results.append(node)
        elif isinstance(func, ast.Name) and func.id in _YAML_CALL_NAMES:
            results.append(node)
    return results


def _has_custom_loader_guard(tree: ast.AST, source: str) -> bool:
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        if not any(_is_loader_base(base) for base in node.bases):
            continue
        for item in node.body:
            if not isinstance(item, ast.FunctionDef):
                continue
            method_source = ast.get_source_segment(source, item) or ""
            has_alias_hint = bool(_ALIAS_GUARD_RE.search(method_source))
            has_count_guard = any(isinstance(n, ast.Compare) for n in ast.walk(item))
            if has_alias_hint and has_count_guard:
                return True
    return False


def _is_loader_base(base: ast.AST) -> bool:
    name = _name_of(base)
    return name is not None and "loader" in name.lower()


def _name_of(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None
