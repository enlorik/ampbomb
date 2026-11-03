import ast
import re
from pathlib import Path

from ampbomb.checks.base import Finding

_RULE_ID = "decompression.unbounded-window-decompress"

# Neither brotli's Decompressor() nor zstandard's max_window_size bounds the
# *output* of a decompression: brotli's Decompressor() takes no constructor
# arguments at all, and max_window_size only limits the decoder's sliding-
# window memory, not the total bytes a stream can expand to (verified against
# libzstd: a stream respecting a 1KB window limit still expanded 65KB into
# 16MB). The only real mitigation for either library is a running-size check
# that breaks the loop. The `brotli` package's streaming method is .process();
# the `brotlicffi` package also exposes .decompress() as an alias, so both are
# treated as decompress call sites.
_GUARD_NAME_RE = re.compile(r"(?i)max|limit|cap")

_BROTLI_METHODS = {"process", "decompress"}
_BROTLI_CTOR_NAMES = {"Decompressor"}
_ZSTD_METHOD = "decompress"
_ZSTD_CTOR_NAMES = {"decompressobj"}

_JS_BROTLI_HINT = re.compile(r"brotliDecompress")
_JS_ZSTD_HINT = re.compile(r"@mongodb-js/zstd")
_JS_BROTLI_CALL_RE = re.compile(r"brotliDecompress(?:Sync)?\s*\(")
_JS_ZSTD_BARE_CALL_RE = re.compile(r"\bdecompress\s*\(")
# A `.`-prefixed identifier directly before the call, used to tell a
# qualified `zstd.decompress(...)` from an unrelated `customCodec
# .decompress(...)` - only the former is the @mongodb-js/zstd package's own
# export, reached through a namespace binding instead of destructuring.
_JS_QUALIFIER_RE = re.compile(r"([A-Za-z_$][\w$]*)\s*\.\s*$")
_JS_ZSTD_NAMESPACE_BINDING_RE = re.compile(
    r"(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['\"]@mongodb-js/zstd['\"]\s*\)"
    r"|import\s+(?:\*\s+as\s+(\w+)|(\w+))\s+from\s+['\"]@mongodb-js/zstd['\"]"
)
# Node's BROTLI_DECODER_PARAM_LARGE_WINDOW only enables large-window decoding;
# it is not a size cap, so it must never suppress a finding on its own.
# maxOutputLength, by contrast, really does throw once decompressed output
# exceeds it, so it's a genuine cap - but only for the call it's passed to,
# and only when it's actually set to something (not left `undefined`, and
# not just the bare identifier showing up as some unrelated argument).
_JS_SIZE_ACCUM_RE = re.compile(r"\b(\w+)\s*\+=\s*[^;\n]*\.length\b")
_JS_TERMINATOR_RE = re.compile(r"\b(?:break|return|throw)\b")
_JS_MAX_OUTPUT_LENGTH_RE = re.compile(r"maxOutputLength\s*:\s*(?!undefined\b)\S")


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

    scope_by_node, loop_by_node = _build_containment_index(tree)
    ctor_by_scope, all_names_by_scope = _own_assignments_by_scope(tree, scope_by_node)
    brotli_names_cache: dict[ast.AST, set[str]] = {}
    zstd_names_cache: dict[ast.AST, set[str]] = {}

    findings = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        attr = node.func.attr
        if attr not in _BROTLI_METHODS and attr != _ZSTD_METHOD:
            continue

        receiver_name = _name_of(node.func.value)
        scope = scope_by_node[node]

        library = None
        if uses_brotli and attr in _BROTLI_METHODS:
            names = brotli_names_cache.get(scope)
            if names is None:
                names = _decompressor_names(
                    scope, _BROTLI_CTOR_NAMES, scope_by_node, ctor_by_scope, all_names_by_scope
                )
                brotli_names_cache[scope] = names
            if receiver_name in names:
                library = "brotli"
        if library is None and uses_zstd and attr == _ZSTD_METHOD:
            names = zstd_names_cache.get(scope)
            if names is None:
                names = _decompressor_names(
                    scope, _ZSTD_CTOR_NAMES, scope_by_node, ctor_by_scope, all_names_by_scope
                )
                zstd_names_cache[scope] = names
            if receiver_name in names:
                library = "zstandard"
        if library is None:
            continue

        loop = loop_by_node[node]
        if loop is not None and _loop_has_running_size_guard(loop):
            continue

        if library == "brotli":
            message = (
                "brotli decompress call inside a loop with no running-size "
                "check (brotli's Decompressor has no size-cap constructor option)"
            )
        else:
            message = (
                "zstandard decompress call with no running-size check "
                "(max_window_size only bounds decoder memory, not output size)"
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


def _own_assignments_by_scope(
    tree: ast.AST, scope_by_node: dict[ast.AST, ast.AST]
) -> tuple[dict[ast.AST, dict[str, str]], dict[ast.AST, set[str]]]:
    """One whole-tree pass bucketing every assignment by the scope it's
    directly written in (not some nested function's scope, even though a
    plain `ast.walk` of that nested function's enclosing scope would also
    reach it textually): `ctor_by_scope[scope]` maps a locally-assigned
    name to the constructor it was called with (`x = y.Decompressor()` or
    a direct `x = Decompressor()` import-bound call); `all_names_by_scope`
    is every name assigned to anything at all in that scope, used to tell
    whether an outer scope's binding is shadowed before it's ever inherited."""
    ctor_by_scope: dict[ast.AST, dict[str, str]] = {}
    all_names_by_scope: dict[ast.AST, set[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if not isinstance(target, ast.Name):
                continue
            scope = scope_by_node[node]
            all_names_by_scope.setdefault(scope, set()).add(target.id)
            value = node.value
            if isinstance(value, ast.Call):
                func = value.func
                callee_name = func.attr if isinstance(func, ast.Attribute) else _name_of(func)
                if callee_name is not None:
                    ctor_by_scope.setdefault(scope, {})[target.id] = callee_name
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            all_names_by_scope.setdefault(scope_by_node[node], set()).add(node.target.id)
    return ctor_by_scope, all_names_by_scope


def _decompressor_names(
    scope: ast.AST,
    ctor_names: set[str],
    scope_by_node: dict[ast.AST, ast.AST],
    ctor_by_scope: dict[ast.AST, dict[str, str]],
    all_names_by_scope: dict[ast.AST, set[str]],
) -> set[str]:
    """Names bound to one of `ctor_names` and visible from `scope`: assigned
    directly in `scope`, or assigned in an enclosing scope (module level, or
    an outer function this one closes over) and not reassigned to something
    else anywhere in between - a module-level `decompressor =
    brotli.Decompressor()` read by a function that never reassigns
    `decompressor` locally is a real closure read of the outer binding, not
    a miss; a function that *does* reassign it locally shadows the outer
    name for itself and anything nested inside it."""
    visible: set[str] = set()
    shadowed: set[str] = set()
    current = scope
    while True:
        for name, callee in ctor_by_scope.get(current, {}).items():
            if callee in ctor_names and name not in shadowed:
                visible.add(name)
        shadowed |= all_names_by_scope.get(current, set())
        parent = scope_by_node[current]
        if parent is current:
            break
        current = parent
    return visible


def _build_containment_index(
    tree: ast.AST,
) -> tuple[dict[ast.AST, ast.AST], dict[ast.AST, ast.AST | None]]:
    """Map every node to its nearest enclosing function (or the module root)
    and its nearest enclosing for/while loop (or None), in one linear pass
    instead of a fresh whole-tree walk per call site - re-walking per call
    turned this check quadratic on files with many unrelated calls (500
    simple functions took ~8.6s, 1000 took ~33.6s)."""
    scope_by_node: dict[ast.AST, ast.AST] = {}
    loop_by_node: dict[ast.AST, ast.AST | None] = {}
    stack: list[tuple[ast.AST, ast.AST, ast.AST | None]] = [(tree, tree, None)]
    while stack:
        node, scope, loop = stack.pop()
        scope_by_node[node] = scope
        loop_by_node[node] = loop
        next_scope = node if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else scope
        next_loop = node if isinstance(node, (ast.For, ast.While)) else loop
        for child in ast.iter_child_nodes(node):
            stack.append((child, next_scope, next_loop))
    return scope_by_node, loop_by_node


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
        findings.extend(_analyze_js_zstd(file_path, source))
    return findings


def _analyze_js_library(
    file_path: Path, source: str, library: str, call_re: re.Pattern
) -> list[Finding]:
    findings = []
    for match in call_re.finditer(source):
        if _JS_MAX_OUTPUT_LENGTH_RE.search(_call_args_text(source, match.end() - 1)):
            continue
        block = _enclosing_loop_block(source, match.start())
        if _js_has_running_size_guard(block):
            continue
        findings.append(_make_js_finding(file_path, source, match.start(), library))
    return findings


def _analyze_js_zstd(file_path: Path, source: str) -> list[Finding]:
    """Zstd's call site needs its own pass rather than `_analyze_js_library`:
    its import is always a bare `decompress` (destructured or, via a
    namespace binding, qualified), so matching has to tell those two real
    forms apart from an unrelated object's own same-named `.decompress()`
    method, which a single fixed call regex can't express."""
    bindings = _zstd_namespace_bindings(source)
    findings = []
    for match in _JS_ZSTD_BARE_CALL_RE.finditer(source):
        qualifier = _JS_QUALIFIER_RE.search(source[: match.start()])
        if qualifier is not None and qualifier.group(1) not in bindings:
            continue
        block = _enclosing_loop_block(source, match.start())
        if _js_has_running_size_guard(block):
            continue
        findings.append(_make_js_finding(file_path, source, match.start(), "zstd"))
    return findings


def _zstd_namespace_bindings(source: str) -> set[str]:
    """Local identifiers bound to the whole `@mongodb-js/zstd` module (a
    `require(...)` assignment, or a namespace/default import) - `decompress`
    called through one of these (`zstd.decompress(chunk)`) is the same
    package call as the destructured `decompress(chunk)` form, just written
    with an explicit qualifier instead."""
    bindings = set()
    for match in _JS_ZSTD_NAMESPACE_BINDING_RE.finditer(source):
        name = match.group(1) or match.group(2) or match.group(3)
        if name:
            bindings.add(name)
    return bindings


def _make_js_finding(file_path: Path, source: str, match_start: int, library: str) -> Finding:
    lineno = source.count("\n", 0, match_start) + 1
    return Finding(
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
