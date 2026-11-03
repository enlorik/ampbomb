import ast
import re
from pathlib import Path

from ampbomb.checks.base import Finding

_RULE_ID = "yaml-bomb.unbounded-anchor-alias-expansion"

_YAML_CALL_NAMES = {
    "load",
    "safe_load",
    "load_all",
    "safe_load_all",
    "full_load",
    "full_load_all",
    "unsafe_load",
    "unsafe_load_all",
}
_ALIAS_NAME_RE = re.compile(r"(?i)alias|anchor")
_BOUND_NAME_RE = re.compile(r"(?i)max|limit|cap")

_JS_REQUIRE_RE = re.compile(
    r"""(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['"]js-yaml['"]\s*\)"""
)
_JS_REQUIRE_DESTRUCTURE_RE = re.compile(
    r"""(?:const|let|var)\s*\{\s*([^}]*)\}\s*=\s*require\(\s*['"]js-yaml['"]\s*\)"""
)
_JS_IMPORT_NAMESPACE_RE = re.compile(
    r"""import\s+(?:\*\s+as\s+)?(\w+)\s+from\s+['"]js-yaml['"]"""
)
_JS_IMPORT_NAMED_RE = re.compile(
    r"""import\s*\{\s*([^}]*)\}\s*from\s*['"]js-yaml['"]"""
)
_JS_YAML_CALL_NAMES = ("load", "loadAll")

_REGEX_PRECEDING_PUNCT = set("([{,;:=!&|?+-*%^~<>")
_REGEX_PRECEDING_KEYWORDS = {
    "return",
    "typeof",
    "instanceof",
    "in",
    "of",
    "new",
    "do",
    "else",
    "yield",
    "await",
    "case",
    "void",
    "delete",
}


def _regex_literal_can_start(source: str, pos: int) -> bool:
    """A `/` starts a regex literal rather than a division operator when the
    previous significant token is one that can precede an expression
    (an operator/punctuation, a keyword, or nothing at all)."""
    j = pos - 1
    while j >= 0 and source[j] in " \t\r\n":
        j -= 1
    if j < 0:
        return True
    ch = source[j]
    if ch in _REGEX_PRECEDING_PUNCT:
        return True
    if ch.isalnum() or ch in "_$":
        k = j
        while k >= 0 and (source[k].isalnum() or source[k] in "_$"):
            k -= 1
        return source[k + 1 : j + 1] in _REGEX_PRECEDING_KEYWORDS
    return False


def _find_regex_literal_end(source: str, start: int) -> int | None:
    """start is the index of the opening '/' of a candidate regex literal.
    Returns the index just past the literal (including trailing flags), or
    None if it doesn't terminate before a newline (not a valid literal)."""
    n = len(source)
    i = start + 1
    in_class = False
    while i < n:
        ch = source[i]
        if ch == "\n":
            return None
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "/" and not in_class:
            i += 1
            while i < n and (source[i].isalpha()):
                i += 1
            return i
        i += 1
    return None


def _blank_regex_literal(source: str, start: int, end: int) -> str:
    """Blank a regex literal's body (keeping the delimiters and flags),
    preserving length, so its contents can't look like a live YAML call
    (e.g. a pattern that literally contains the text `yaml.load(raw)`)."""
    text = source[start:end]
    i = len(text) - 1
    while i > 0 and text[i].isalpha():
        i -= 1
    return text[0] + " " * (i - 1) + text[i:]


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

    guarded_class_names = _guarded_loader_class_names(tree)

    findings = []
    for call_node in _find_yaml_calls(tree):
        if _call_uses_guarded_loader(call_node, guarded_class_names):
            continue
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

    source = _strip_js_comments(source)
    module_aliases, bare_load_names = _js_yaml_bindings(source)
    if not module_aliases and not bare_load_names:
        return []

    call_suffix = r"\.(?:" + "|".join(_JS_YAML_CALL_NAMES) + r")\s*\("
    call_patterns = [r"\b" + re.escape(alias) + call_suffix for alias in module_aliases]
    # (?<!\.) keeps a bare imported name from matching a property access on
    # an unrelated object (e.g. `obj.load(raw)` where `obj` is unrelated).
    call_patterns += [r"(?<!\.)\b" + re.escape(name) + r"\s*\(" for name in bare_load_names]
    call_re = re.compile("|".join(call_patterns))

    call_source = _strip_js_string_literals(source)
    findings = []
    for match in call_re.finditer(call_source):
        lineno = call_source.count("\n", 0, match.start()) + 1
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


def _strip_js_comments(source: str) -> str:
    """Blank out // line comments and /* block */ comments (preserving
    newlines and overall length) so a disabled call like
    `// yaml.load(raw)` or a commented-out import doesn't get analyzed as
    live code."""
    result = []
    i = 0
    n = len(source)
    in_string = None
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_string:
            result.append(ch)
            if ch == "\\" and i + 1 < n:
                result.append(nxt)
                i += 2
                continue
            if ch == in_string:
                in_string = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_string = ch
            result.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            end = source.find("\n", i)
            end = n if end == -1 else end
            result.append(" " * (end - i))
            i = end
            continue
        if ch == "/" and nxt == "*":
            end = source.find("*/", i + 2)
            end = n if end == -1 else end + 2
            result.append("".join(c if c == "\n" else " " for c in source[i:end]))
            i = end
            continue
        if ch == "/" and _regex_literal_can_start(source, i):
            end = _find_regex_literal_end(source, i)
            if end is not None:
                result.append(source[i:end])
                i = end
                continue
        result.append(ch)
        i += 1
    return "".join(result)


def _strip_js_string_literals(source: str) -> str:
    """Blank out the literal-text contents of string/template literals
    (preserving newlines and overall length) so call-site matching never
    fires on text that merely looks like a call inside a string. Template
    literal `${...}` interpolations are real executable code - e.g.
    `` `${yaml.load(raw)}` `` - so their contents are left untouched rather
    than blanked along with the surrounding literal text."""
    result = []
    i = 0
    n = len(source)
    # Stack of modes: ("quote", char) inside a '/" string; ("template",)
    # inside template-literal text; ("expr", brace_depth) inside a
    # template literal's ${...} code region.
    stack: list[tuple] = []
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        mode = stack[-1] if stack else None

        if mode and mode[0] == "quote":
            if ch == "\\" and i + 1 < n:
                result.append("  " if nxt != "\n" else " \n")
                i += 2
                continue
            if ch == mode[1]:
                stack.pop()
                result.append(ch)
            else:
                result.append(ch if ch == "\n" else " ")
            i += 1
            continue

        if mode and mode[0] == "template":
            if ch == "\\" and i + 1 < n:
                result.append("  " if nxt != "\n" else " \n")
                i += 2
                continue
            if ch == "`":
                stack.pop()
                result.append(ch)
                i += 1
                continue
            if ch == "$" and nxt == "{":
                stack.append(("expr", 0))
                result.append("${")
                i += 2
                continue
            result.append(ch if ch == "\n" else " ")
            i += 1
            continue

        if mode and mode[0] == "expr":
            if ch == "/" and _regex_literal_can_start(source, i):
                end = _find_regex_literal_end(source, i)
                if end is not None:
                    result.append(_blank_regex_literal(source, i, end))
                    i = end
                    continue
            if ch in ("'", '"'):
                stack.append(("quote", ch))
            elif ch == "`":
                stack.append(("template",))
            elif ch == "{":
                stack[-1] = ("expr", mode[1] + 1)
            elif ch == "}":
                if mode[1] == 0:
                    stack.pop()
                else:
                    stack[-1] = ("expr", mode[1] - 1)
            result.append(ch)
            i += 1
            continue

        if ch in ("'", '"'):
            stack.append(("quote", ch))
            result.append(ch)
            i += 1
            continue
        if ch == "`":
            stack.append(("template",))
            result.append(ch)
            i += 1
            continue
        if ch == "/" and _regex_literal_can_start(source, i):
            end = _find_regex_literal_end(source, i)
            if end is not None:
                result.append(_blank_regex_literal(source, i, end))
                i = end
                continue
        result.append(ch)
        i += 1
    return "".join(result)


def _js_yaml_bindings(source: str) -> tuple[set[str], set[str]]:
    """Local names bound to the js-yaml module (namespace-style, so
    `<name>.load(...)` is recognized) and names bound directly to its `load`
    export (named import/destructure, so a bare `<name>(...)` is
    recognized) - covers `require("js-yaml")`, destructured `require`,
    `import ... from "js-yaml"`, and named `import { load } from "js-yaml"`
    regardless of the local binding name chosen."""
    module_aliases = set()
    bare_load_names = set()

    for match in _JS_REQUIRE_RE.finditer(source):
        module_aliases.add(match.group(1))
    for match in _JS_IMPORT_NAMESPACE_RE.finditer(source):
        module_aliases.add(match.group(1))

    for match in _JS_REQUIRE_DESTRUCTURE_RE.finditer(source):
        for item in match.group(1).split(","):
            item = item.strip()
            if not item:
                continue
            # CommonJS destructuring renames with `:` (`{ load: parseYaml }`),
            # not the ES-module `as` keyword.
            exported_name, _, local_name = item.partition(":")
            local_name = local_name.strip() or exported_name.strip()
            if exported_name.strip() in _JS_YAML_CALL_NAMES:
                bare_load_names.add(local_name)

    for match in _JS_IMPORT_NAMED_RE.finditer(source):
        for item in match.group(1).split(","):
            item = item.strip()
            if not item:
                continue
            parts = item.split(" as ")
            exported_name = parts[0].strip()
            local_name = parts[-1].strip()
            if exported_name in _JS_YAML_CALL_NAMES:
                bare_load_names.add(local_name)

    return module_aliases, bare_load_names


def _find_yaml_calls(tree: ast.AST) -> list[ast.Call]:
    """Resolve each bare/attribute call against the binding actually visible
    at that point in the scope chain, so a function parameter or local
    variable that shadows an imported yaml name (or a different function's
    own `from yaml import ...`) isn't mistaken for the real import."""
    results = []

    def visit(node: ast.AST, bindings: dict[str, str]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            # Parameter defaults, decorators, and the return annotation are
            # evaluated at definition time in the *enclosing* scope - a
            # parameter can't shadow the module inside its own default
            # expression (`def f(yaml=yaml.safe_load(raw)): ...`).
            args = node.args
            for default in (*args.defaults, *(d for d in args.kw_defaults if d is not None)):
                visit(default, bindings)
            if not isinstance(node, ast.Lambda):
                for decorator in node.decorator_list:
                    visit(decorator, bindings)
                if node.returns is not None:
                    visit(node.returns, bindings)

            scope_bindings = dict(bindings)
            scope_bindings.update(_own_scope_yaml_bindings(node))
            if isinstance(node, ast.Lambda):
                visit(node.body, scope_bindings)
            else:
                for stmt in node.body:
                    visit(stmt, scope_bindings)
            return
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in _YAML_CALL_NAMES:
                if isinstance(func.value, ast.Name) and bindings.get(func.value.id) == "yaml_module":
                    results.append(node)
            elif isinstance(func, ast.Name) and bindings.get(func.id) == "yaml_call":
                results.append(node)
        for child in ast.iter_child_nodes(node):
            visit(child, bindings)

    visit(tree, _own_scope_yaml_bindings(tree))
    return results


def _own_scope_yaml_bindings(scope_node: ast.AST) -> dict[str, str]:
    """Names bound directly within this scope's own statements (function
    parameters, assignment targets, imports) - never descending into a
    nested function/class, which gets its own independent scope. Maps each
    name to "yaml_module" (`import yaml as X`), "yaml_call" (`from yaml
    import safe_load as X`), or "other" (anything else that rebinds the
    name, shadowing whatever the enclosing scope bound it to)."""
    bindings: dict[str, str] = {}

    def shadow(name: str) -> None:
        bindings[name] = "other"

    def walk(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                continue
            if isinstance(child, ast.ImportFrom) and child.module == "yaml":
                for alias in child.names:
                    if alias.name in _YAML_CALL_NAMES:
                        bindings[alias.asname or alias.name] = "yaml_call"
            elif isinstance(child, ast.Import):
                for alias in child.names:
                    if alias.name == "yaml":
                        bindings[alias.asname or alias.name] = "yaml_module"
            elif isinstance(child, ast.Assign):
                for target in child.targets:
                    if isinstance(target, ast.Name):
                        shadow(target.id)
            elif isinstance(child, (ast.AnnAssign, ast.For, ast.AsyncFor)) and isinstance(
                child.target, ast.Name
            ):
                shadow(child.target.id)
            walk(child)

    if isinstance(scope_node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        args = scope_node.args
        for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
            shadow(arg.arg)
        if args.vararg:
            shadow(args.vararg.arg)
        if args.kwarg:
            shadow(args.kwarg.arg)

    walk(scope_node)
    return bindings


def _guarded_loader_class_names(tree: ast.AST) -> set[str]:
    """Names of classes that subclass a *Loader, override construct_yaml_map
    with a comparison that both references an alias/anchor-named value and
    enforces a numeric or max/limit/cap-named bound on it, AND actually
    re-register that override via add_constructor. PyYAML's constructors are
    stored as plain function references in a class-level dict, not resolved
    through normal method dispatch, so overriding construct_yaml_map alone
    has no effect unless the subclass also calls add_constructor to point
    the tag back at its own override."""
    guarded = set()
    loader_classes = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.ClassDef) and any(_is_loader_base(base) for base in node.bases)
    ]

    for node in loader_classes:
        for item in node.body:
            if not isinstance(item, ast.FunctionDef):
                continue
            if item.name == "construct_yaml_map":
                if _method_enforces_alias_bound(item) and _reregisters_constructor(
                    tree, node.name
                ):
                    guarded.add(node.name)
            elif (
                item.name == "compose_node"
                and not _has_c_accelerated_base(node)
                and _compose_node_enforces_alias_bound(item)
            ):
                guarded.add(node.name)

    # A locally defined subclass of an already-guarded loader that doesn't
    # itself override either guard method inherits that protection - run to
    # a fixed point so multi-level inheritance chains all propagate.
    changed = True
    while changed:
        changed = False
        for node in loader_classes:
            if node.name in guarded:
                continue
            overridden_methods = {
                item.name for item in node.body if isinstance(item, ast.FunctionDef)
            }
            if "construct_yaml_map" in overridden_methods or "compose_node" in overridden_methods:
                continue
            base_names = {_name_of(base) for base in node.bases}
            if base_names & guarded:
                guarded.add(node.name)
                changed = True

    return guarded


_C_LOADER_NAMES = {"CLoader", "CSafeLoader", "CUnsafeLoader", "CBaseLoader", "CDangerLoader"}


def _has_c_accelerated_base(class_node: ast.ClassDef) -> bool:
    """CSafeLoader/CLoader/etc. parse and compose via libyaml in C, so a
    Python-level compose_node override on a subclass is never called -
    composition never reaches the Python method, unlike the pure-Python
    SafeLoader/Loader/FullLoader bases."""
    return any(_name_of(base) in _C_LOADER_NAMES for base in class_node.bases)


def _compose_node_enforces_alias_bound(method: ast.FunctionDef) -> bool:
    """Unlike construct_yaml_map, Composer.compose_node is dispatched through
    normal method resolution (self.compose_node(...)), so a subclass override
    here takes effect without any add_constructor-style re-registration.
    Recognize it as a guard only when an alias/anchor-bound comparison (e.g.
    `self._alias_count > MAX_ALIASES`) actually gates a raise - an unrelated
    comparison elsewhere in the method (e.g. `if index == 0`) must not count,
    even if the method separately references an alias event somewhere else."""
    for node in ast.walk(method):
        if not isinstance(node, ast.If):
            continue
        test = node.test
        if not isinstance(test, ast.Compare):
            continue
        operands = [test.left, *test.comparators]
        names = [_name_of(operand) for operand in operands]
        has_alias_name = any(name and _ALIAS_NAME_RE.search(name) for name in names)
        has_numeric_bound = any(
            isinstance(operand, ast.Constant) and isinstance(operand.value, (int, float))
            for operand in operands
        )
        has_named_bound = any(name and _BOUND_NAME_RE.search(name) for name in names)
        if not (has_alias_name and (has_numeric_bound or has_named_bound)):
            continue
        if any(isinstance(inner, ast.Raise) for inner in ast.walk(node)):
            return True
    return False


def _reregisters_constructor(tree: ast.AST, class_name: str) -> bool:
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "add_constructor"
        ):
            continue
        args = list(node.args) + [kw.value for kw in node.keywords]
        if any(
            isinstance(arg, ast.Attribute)
            and arg.attr == "construct_yaml_map"
            and _name_of(arg.value) == class_name
            for arg in args
        ):
            return True
    return False


def _method_enforces_alias_bound(method: ast.FunctionDef) -> bool:
    for node in ast.walk(method):
        if not isinstance(node, ast.Compare):
            continue
        operands = [node.left, *node.comparators]
        names = [_name_of(operand) for operand in operands]
        has_alias_name = any(name and _ALIAS_NAME_RE.search(name) for name in names)
        has_numeric_bound = any(
            isinstance(operand, ast.Constant) and isinstance(operand.value, (int, float))
            for operand in operands
        )
        has_named_bound = any(name and _BOUND_NAME_RE.search(name) for name in names)
        if has_alias_name and (has_numeric_bound or has_named_bound):
            return True
    return False


def _call_uses_guarded_loader(call_node: ast.Call, guarded_class_names: set[str]) -> bool:
    for kw in call_node.keywords:
        if kw.arg != "Loader":
            continue
        loader_name = _local_class_name(kw.value)
        if loader_name is not None and loader_name in guarded_class_names:
            return True
    # yaml.load(stream, Loader) and yaml.load_all(stream, Loader) also accept
    # the loader as the second positional argument.
    if len(call_node.args) >= 2:
        loader_name = _local_class_name(call_node.args[1])
        if loader_name is not None and loader_name in guarded_class_names:
            return True
    return False


def _local_class_name(node: ast.AST) -> str | None:
    """A guarded class is only ever referenced by its bare name
    (e.g. `Loader=AliasLimitedLoader`) - a module-qualified reference like
    `yaml.SafeLoader` always means the real built-in, even if some
    unrelated local class happens to share that final attribute name."""
    return node.id if isinstance(node, ast.Name) else None


def _is_loader_base(base: ast.AST) -> bool:
    name = _name_of(base)
    return name is not None and "loader" in name.lower()


def _name_of(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None
