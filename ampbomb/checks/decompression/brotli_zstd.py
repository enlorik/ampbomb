import ast
import re
from pathlib import Path

from ampbomb.checks.base import Finding

_RULE_ID = "decompression.unbounded-window-decompress"

# brotli's Decompressor() (the `brotli` PyPI package) takes no constructor
# arguments at all, so there is no window/size-cap option to detect for it in
# Python - the only real mitigation is a running-size check that breaks the
# loop. The `brotli` package's streaming method is .process(); the
# `brotlicffi` package also exposes .decompress() as an alias, so both are
# treated as decompress call sites. zstandard.ZstdDecompressor does expose a
# real, working window cap via the max_window_size constructor kwarg, which
# is what we look for.
_GUARD_NAME_RE = re.compile(r"(?i)max|limit|cap")
_ZSTD_WINDOW_CAP_KWARG = "max_window_size"

_BROTLI_METHODS = {"process", "decompress"}
_BROTLI_CTOR_NAMES = {"Decompressor"}
_ZSTD_METHOD = "decompress"
_ZSTD_CTOR_NAMES = {"decompressobj"}

_JS_BROTLI_HINT = re.compile(r"brotliDecompress")
_JS_ZSTD_HINT = re.compile(r"@mongodb-js/zstd")
_JS_BROTLI_CALL_RE = re.compile(r"brotliDecompress(?:Sync)?\s*\(")
_JS_ZSTD_CALL_RE = re.compile(r"\bdecompress\s*\(")
# Node's BROTLI_DECODER_PARAM_LARGE_WINDOW only enables large-window decoding;
# it is not a size cap, so it must never suppress a finding on its own.
# maxOutputLength, by contrast, really does throw once decompressed output
# exceeds it, so it's a genuine cap - but only for the call it's passed to.
_JS_SIZE_ACCUM_RE = re.compile(r"\b(\w+)\s*\+=\s*[^;\n]*\.length\b")
_JS_TERMINATOR_RE = re.compile(r"\b(?:break|return|throw)\b")
_JS_MAX_OUTPUT_LENGTH_RE = re.compile(r"maxOutputLength")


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

    brotli_vars = _decompressor_names(tree, _BROTLI_CTOR_NAMES) if uses_brotli else set()
    zstd_vars = _decompressor_names(tree, _ZSTD_CTOR_NAMES) if uses_zstd else set()

    findings = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue

        receiver_name = _name_of(node.func.value)
        if (
            uses_brotli
            and node.func.attr in _BROTLI_METHODS
            and receiver_name in brotli_vars
        ):
            library = "brotli"
        elif uses_zstd and node.func.attr == _ZSTD_METHOD and receiver_name in zstd_vars:
            library = "zstandard"
        else:
            continue

        loop = _enclosing_loop(tree, node)
        if library == "zstandard" and _zstd_decompressor_has_window_cap(tree, receiver_name):
            continue
        if loop is not None and _loop_has_running_size_guard(loop):
            continue

        if library == "brotli":
            message = (
                "brotli decompress call inside a loop with no running-size "
                "check (brotli's Decompressor has no size-cap constructor option)"
            )
        else:
            message = (
                "zstandard decompress call with no max_window_size cap and "
                "no running-size check"
            )

        findings.append(
            Finding(
                rule_id=_RULE_ID,
                message=message,
                severity="high",
                file_path=str(file_path),
                line=node.lineno,
                confidence="medium",
            )
        )
    return findings


def _decompressor_assignments(tree: ast.AST, ctor_names: set[str]) -> dict[str, ast.Call]:
    """Map local variable name -> the Call it was assigned from, for
    assignments whose call is one of `ctor_names` - either accessed as an
    attribute (`x = y.Decompressor()`) or bound directly by a `from ...
    import Decompressor` style import (`x = Decompressor()`)."""
    assignments: dict[str, ast.Call] = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1):
            continue
        target = node.targets[0]
        value = node.value
        if not (isinstance(target, ast.Name) and isinstance(value, ast.Call)):
            continue
        func = value.func
        callee_name = func.attr if isinstance(func, ast.Attribute) else _name_of(func)
        if callee_name in ctor_names:
            assignments[target.id] = value
    return assignments


def _decompressor_names(tree: ast.AST, ctor_names: set[str]) -> set[str]:
    return set(_decompressor_assignments(tree, ctor_names))


def _enclosing_loop(tree: ast.AST, call_node: ast.Call) -> ast.AST | None:
    loop = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.For, ast.While)) and any(
            n is call_node for n in ast.walk(node)
        ):
            loop = node
    return loop


def _zstd_decompressor_has_window_cap(tree: ast.AST, decompressor_var: str | None) -> bool:
    """True if the specific ZstdDecompressor instance that `decompressor_var`
    (a `.decompressobj()` call) was created from was itself constructed with
    max_window_size - not just any capped instance anywhere in the file."""
    if decompressor_var is None:
        return False
    decompressobj_calls = _decompressor_assignments(tree, _ZSTD_CTOR_NAMES)
    decompressobj_call = decompressobj_calls.get(decompressor_var)
    if decompressobj_call is None:
        return False

    receiver = decompressobj_call.func.value
    if isinstance(receiver, ast.Call):
        return _is_capped_zstd_ctor_call(receiver)
    if isinstance(receiver, ast.Name):
        ctor_calls = _decompressor_assignments(tree, {"ZstdDecompressor"})
        ctor_call = ctor_calls.get(receiver.id)
        if ctor_call is not None:
            return _is_capped_zstd_ctor_call(ctor_call)
    return False


def _is_capped_zstd_ctor_call(call: ast.Call) -> bool:
    func = call.func
    callee_name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
    if callee_name != "ZstdDecompressor":
        return False
    return any(kw.arg == _ZSTD_WINDOW_CAP_KWARG for kw in call.keywords)


def _loop_has_running_size_guard(loop: ast.AST) -> bool:
    size_vars = _accumulated_size_vars(loop)
    if not size_vars:
        return False
    has_guard_compare = any(
        isinstance(n, ast.Compare)
        and any(_name_of(side) in size_vars for side in [n.left, *n.comparators])
        and any(
            _name_of(side) and _GUARD_NAME_RE.search(_name_of(side))
            for side in [n.left, *n.comparators]
        )
        for n in ast.walk(loop)
    )
    has_terminator = any(
        isinstance(n, (ast.Break, ast.Raise, ast.Return)) for n in ast.walk(loop)
    )
    return has_guard_compare and has_terminator


def _accumulated_size_vars(loop: ast.AST) -> set[str]:
    """Local variables incremented by a `len(...)` call inside the loop."""
    names: set[str] = set()
    for node in ast.walk(loop):
        if (
            isinstance(node, ast.AugAssign)
            and isinstance(node.target, ast.Name)
            and _contains_len_call(node.value)
        ):
            names.add(node.target.id)
        elif (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.BinOp)
            and isinstance(node.value.op, ast.Add)
            and _contains_len_call(node.value)
        ):
            names.add(node.targets[0].id)
    return names


def _contains_len_call(node: ast.AST) -> bool:
    return any(
        isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "len"
        for n in ast.walk(node)
    )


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

    findings: list[Finding] = []
    if _JS_BROTLI_HINT.search(source):
        findings.extend(_analyze_js_library(file_path, source, "brotli", _JS_BROTLI_CALL_RE))
    if _JS_ZSTD_HINT.search(source):
        findings.extend(_analyze_js_library(file_path, source, "zstd", _JS_ZSTD_CALL_RE))
    return findings


def _analyze_js_library(
    file_path: Path, source: str, library: str, call_re: re.Pattern
) -> list[Finding]:
    findings = []
    for match in call_re.finditer(source):
        if library == "brotli" and _JS_MAX_OUTPUT_LENGTH_RE.search(
            _call_args_text(source, match.end() - 1)
        ):
            continue
        block = _enclosing_loop_block(source, match.start())
        if _js_has_running_size_guard(block):
            continue
        lineno = source.count("\n", 0, match.start()) + 1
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


def _call_args_text(source: str, open_paren_pos: int) -> str:
    """Text of a call's argument list, from its opening `(` through the
    matching `)`, so an option like maxOutputLength can be tied to the
    specific call it's passed to rather than matched anywhere in the file."""
    depth = 0
    for i in range(open_paren_pos, len(source)):
        if source[i] == "(":
            depth += 1
        elif source[i] == ")":
            depth -= 1
            if depth == 0:
                return source[open_paren_pos : i + 1]
    return source[open_paren_pos:]


_JS_LOOP_HEADER_RE = re.compile(r"\b(?:for|while)\b[^{]*\{")


def _enclosing_loop_block(source: str, position: int) -> str:
    """Innermost for/while block (text) containing `position`, or the whole
    source if `position` is not inside any loop."""
    best_block = source
    best_start = -1
    for header in _JS_LOOP_HEADER_RE.finditer(source):
        brace_start = header.end() - 1
        if brace_start > position:
            continue
        depth = 0
        end = None
        for i in range(brace_start, len(source)):
            if source[i] == "{":
                depth += 1
            elif source[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        if end is None or end < position:
            continue
        if brace_start > best_start:
            best_start = brace_start
            best_block = source[brace_start : end + 1]
    return best_block


def _js_has_running_size_guard(source: str) -> bool:
    accum_vars = set(_JS_SIZE_ACCUM_RE.findall(source))
    if not accum_vars or not _JS_TERMINATOR_RE.search(source):
        return False
    for var in accum_vars:
        escaped = re.escape(var)
        guard_re = re.compile(
            rf"\b{escaped}\b\s*[<>]=?\s*\w*(?:max|limit|cap)\w*"
            rf"|(?:max|limit|cap)\w*\s*[<>]=?\s*\w*\b{escaped}\b",
            re.IGNORECASE,
        )
        if guard_re.search(source):
            return True
    return False
