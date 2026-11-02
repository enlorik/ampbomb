import ast
import re
from pathlib import Path

from ampbomb.checks.base import Finding

_RULE_ID = "decompression.unbounded-window-decompress"

_GUARD_NAME_RE = re.compile(r"(?i)max|limit|cap")
_PY_BROTLI_WINDOW_GUARD = re.compile(r"LARGE_WINDOW")
_PY_ZSTD_WINDOW_GUARD = re.compile(r"(?i)windowlogmax")

_BROTLI_METHOD = "decompress"
_ZSTD_METHOD = "decompressobj"

_JS_BROTLI_HINT = re.compile(r"brotliDecompress")
_JS_ZSTD_HINT = re.compile(r"@mongodb-js/zstd")
_JS_BROTLI_CALL_RE = re.compile(r"brotliDecompress(?:Sync)?\s*\(")
_JS_ZSTD_CALL_RE = re.compile(r"\bdecompress\s*\(")
_JS_BROTLI_WINDOW_GUARD = re.compile(r"LARGE_WINDOW")
_JS_ZSTD_WINDOW_GUARD = re.compile(r"(?i)windowlogmax")
_JS_GUARD_LINE_RE = re.compile(r"(?i)(max|limit|cap)\w*\s*[<>]|[<>]\s*\w*(max|limit|cap)")
_JS_BREAK_RE = re.compile(r"\bbreak\b")


def analyze(file_path: Path) -> list[Finding]:
    suffix = file_path.suffix.lower()
    if suffix == ".py":
        return _analyze_python(file_path)
    if suffix in {".js", ".ts"}:
        return _analyze_js(file_path)
    return []


def _analyze_python(file_path: Path) -> list[Finding]:
    try:
        source = file_path.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(source)
    except (SyntaxError, OSError):
        return []

    uses_brotli = "brotli" in source
    uses_zstd = "zstandard" in source
    if not uses_brotli and not uses_zstd:
        return []

    findings = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue

        if uses_brotli and node.func.attr == _BROTLI_METHOD:
            library = "brotli"
            window_guard = _PY_BROTLI_WINDOW_GUARD
        elif uses_zstd and node.func.attr == _ZSTD_METHOD:
            library = "zstandard"
            window_guard = _PY_ZSTD_WINDOW_GUARD
        else:
            continue

        if window_guard.search(source):
            continue
        if _scope_has_running_size_guard(_enclosing_scope(tree, node)):
            continue

        findings.append(
            Finding(
                rule_id=_RULE_ID,
                message=(
                    f"{library} decompress call with no large-window/size-cap "
                    f"guard and no running-size check"
                ),
                severity="high",
                file_path=str(file_path),
                line=node.lineno,
                confidence="medium",
            )
        )
    return findings


def _enclosing_scope(tree: ast.AST, call_node: ast.Call) -> ast.AST:
    scope = tree
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
            n is call_node for n in ast.walk(node)
        ):
            scope = node
    return scope


def _scope_has_running_size_guard(scope: ast.AST) -> bool:
    for node in ast.walk(scope):
        if not isinstance(node, (ast.For, ast.While)):
            continue
        has_guard_compare = any(
            isinstance(n, ast.Compare)
            and any(
                _name_of(side) and _GUARD_NAME_RE.search(_name_of(side))
                for side in [n.left, *n.comparators]
            )
            for n in ast.walk(node)
        )
        has_break = any(isinstance(n, ast.Break) for n in ast.walk(node))
        if has_guard_compare and has_break:
            return True
    return False


def _name_of(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _analyze_js(file_path: Path) -> list[Finding]:
    try:
        source = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    uses_brotli = bool(_JS_BROTLI_HINT.search(source))
    uses_zstd = bool(_JS_ZSTD_HINT.search(source))
    if not uses_brotli and not uses_zstd:
        return []

    if uses_brotli:
        library, call_re, window_guard = "brotli", _JS_BROTLI_CALL_RE, _JS_BROTLI_WINDOW_GUARD
    else:
        library, call_re, window_guard = "zstd", _JS_ZSTD_CALL_RE, _JS_ZSTD_WINDOW_GUARD

    if window_guard.search(source):
        return []
    if _JS_GUARD_LINE_RE.search(source) and _JS_BREAK_RE.search(source):
        return []

    findings = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        if call_re.search(line):
            findings.append(
                Finding(
                    rule_id=_RULE_ID,
                    message=(
                        f"{library} decompress call with no large-window/size-cap "
                        f"guard and no running-size check"
                    ),
                    severity="high",
                    file_path=str(file_path),
                    line=lineno,
                    confidence="medium",
                )
            )
    return findings
