import ast
import re
from pathlib import Path

from ampbomb.checks.base import Finding

_RULE_ID = "decompression.unbounded-stdlib-decompress"

_STDLIB_MODULES = {"gzip", "bz2", "lzma"}
_GUARD_NAME_RE = re.compile(r"(?i)max|limit|cap")
_READ_HINT_RE = re.compile(
    r"(?i)\.read\(|\.recv\(|\.readline\(|iter_content|urlopen|\.recvfrom\(|chunk|socket|response|stream"
)


def analyze(file_path: Path) -> list[Finding]:
    if file_path.suffix.lower() != ".py":
        return []

    try:
        source = file_path.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(source)
    except (SyntaxError, OSError):
        return []

    findings = []
    for loop in ast.walk(tree):
        if not isinstance(loop, (ast.For, ast.While)):
            continue

        loop_source = ast.get_source_segment(source, loop) or ""
        if not _READ_HINT_RE.search(loop_source):
            continue
        if _loop_has_size_guard(loop):
            continue

        for call_node, description in _find_target_calls(loop):
            findings.append(
                Finding(
                    rule_id=_RULE_ID,
                    message=f"{description} inside a read loop with no size-cap check",
                    severity="high",
                    file_path=str(file_path),
                    line=call_node.lineno,
                    confidence="medium",
                )
            )
    return findings


def _find_target_calls(loop_node: ast.AST) -> list[tuple[ast.Call, str]]:
    results = []
    for node in ast.walk(loop_node):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        attr = node.func.attr
        value = node.func.value
        if (
            attr == "decompress"
            and isinstance(value, ast.Name)
            and value.id in _STDLIB_MODULES
        ):
            results.append((node, f"{value.id}.decompress(...)"))
        elif attr == "extractall":
            results.append((node, "ZipFile(...).extractall(...)"))
    return results


def _loop_has_size_guard(loop_node: ast.AST) -> bool:
    for node in ast.walk(loop_node):
        if not isinstance(node, ast.Compare):
            continue
        names = [_name_of(side) for side in [node.left, *node.comparators]]
        if any(name and _GUARD_NAME_RE.search(name) for name in names):
            return True
    return False


def _name_of(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None
