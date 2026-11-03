import re
from dataclasses import dataclass
from pathlib import Path

import tree_sitter
import tree_sitter_javascript as tsjavascript
import tree_sitter_python as tspython
import tree_sitter_typescript as tstypescript

_PY_LANGUAGE = tree_sitter.Language(tspython.language())
_JS_LANGUAGE = tree_sitter.Language(tsjavascript.language())
_TS_LANGUAGE = tree_sitter.Language(tstypescript.language_typescript())

_FUNCTION_KINDS = {
    "function_definition",
    "function_declaration",
    "method_definition",
    "arrow_function",
    "function_expression",
}
_CLASS_KINDS = {"class_definition", "class_declaration"}
_CALL_KINDS = {"call", "call_expression"}
_COMPARISON_OPERATORS = {"<", ">", "<=", ">=", "==", "!=", "===", "!=="}
_EQUALITY_OPERATORS = {"==", "!=", "===", "!=="}
_INCREMENT_OPERATORS = {"+=", "-="}
_UPDATE_OPERATORS = {"++", "--"}
_ARITHMETIC_OPERATORS = {"+", "-"}
_AND_OPERATORS = {"and", "&&"}
_OR_OPERATORS = {"or", "||"}
_NUMBER_KINDS = {"integer", "float", "number"}
_BINARY_KINDS = {"comparison_operator", "binary_expression", "binary_operator"}
_ASSIGN_KINDS = {"assignment", "assignment_expression"}
_AUGASSIGN_KINDS = {"augmented_assignment", "augmented_assignment_expression"}
_DEFAULT_PARAM_KINDS = {
    "default_parameter",
    "assignment_pattern",
    "required_parameter",
    "optional_parameter",
    "typed_default_parameter",
}
_DECLARATOR_KINDS = {"variable_declarator"}
_SELF_RECEIVER_NAMES = {"self", "this"}
_EXIT_STATEMENT_KINDS = {"return_statement", "raise_statement", "throw_statement", "break_statement"}
_BLOCK_KINDS = {"block", "statement_block"}

_EMPTY_CHECK_RE = re.compile(
    r"(?i)(^not\s+{p}$)|(len\(\s*{p}\s*\)\s*==\s*0)|({p}\.length\s*===?\s*0)"
)
# Deliberately excludes `== None`/`== null`: this check is only ever
# combined with `call_shrinks_param`'s slice/subscript shrink (`items[1:]`),
# which can only ever produce an empty collection, never `None`/`null` - a
# None-check guarding a slice-shrunk recursion never actually fires and the
# recursion is genuinely unbounded.
#
# Also deliberately excludes the JS/TS truthiness negation `!{p}` (unlike
# Python's `not {p}`, which really is a correct emptiness check for an
# empty list/str/dict): a JavaScript/TypeScript array is truthy even when
# empty, so `if (!items) return;` never fires on `[]` and doesn't guard a
# `.slice()`-shrinking recursion at all.

_PYTHON_EMPTY_LITERAL_RE = re.compile(r"(?i)^{p}\s*==\s*(\[\]|\"\"|'')$")
# `{p} == []`/`{p} == ""`/`{p} == ''` is a real emptiness check only in
# Python, where `==` compares collection *contents*. The identical text is
# valid JS/TS too, but `==`/`===` there compares array/object *identity* -
# `[] == []` is false even when both sides are genuinely empty - so this
# pattern is gated on the node actually being Python's own
# `comparison_operator` type, never JS/TS's `binary_expression`.

@dataclass
class FunctionInfo:
    name: str
    class_name: str | None
    class_node: object | None
    enclosing_function: object | None
    alias_name: str | None = None


@dataclass
class RecursiveCall:
    caller_display: str
    callee_display: str
    call_node: object
    function_node: object
    callee_node: object
    scc_id: int


def language_for(path: Path):
    suffix = path.suffix.lower()
    if suffix == ".py":
        return _PY_LANGUAGE
    if suffix == ".js":
        return _JS_LANGUAGE
    if suffix == ".ts":
        return _TS_LANGUAGE
    return None


def parse_file(path: Path):
    language = language_for(path)
    if language is None:
        return None
    try:
        source = path.read_bytes()
    except OSError:
        return None
    parser = tree_sitter.Parser(language)
    try:
        tree = parser.parse(source)
    except Exception:  # noqa
        return None
    return tree, source


def _walk(node):
    """Pre-order traversal, iterative so a deeply nested tree (thousands of
    nested literals, for instance) can't exceed Python's own call-stack
    recursion limit and crash the whole scan."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def _walk_own_scope(node):
    """Like _walk, but doesn't descend into nested function or class
    bodies. Used when scanning *this* function's own body for guards,
    increments, or call sites: a nested helper's unrelated `if`/counter
    (or a locally-defined class's methods) must not be mistaken for a guard
    on the outer function's recursion - each nested def is discovered and
    analyzed separately as its own entry by find_function_defs. Iterative
    for the same reason as _walk above."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        children = [
            c for c in current.children if c.type not in _FUNCTION_KINDS and c.type not in _CLASS_KINDS
        ]
        stack.extend(reversed(children))


def _negated_argument(node):
    """If `node` is a boolean negation (`not x` in Python, `!x` in JS/TS),
    return its operand; otherwise None."""
    if node.type == "not_operator":
        return node.child_by_field_name("argument")
    if node.type == "unary_expression":
        operator = node.child_by_field_name("operator")
        if operator is not None and _text_of_identifier(operator) == "!":
            return node.child_by_field_name("argument")
    return None


def _text(node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")


def _text_of_identifier(node) -> str:
    return node.text.decode("utf-8", errors="ignore") if node.text else ""


def _contains(ancestor, node) -> bool:
    return ancestor.start_byte <= node.start_byte and node.end_byte <= ancestor.end_byte


def _enclosing_function(node):
    """Nearest enclosing function/method definition node, or None if
    `node` sits directly at module scope. Used to resolve a bare call by
    the same lexical-scoping rule a real interpreter would use: a nested
    `def`/function expression is a local name in its *enclosing* function's
    scope (not its own), which is exactly what lets it call itself
    recursively by its own name."""
    current = node.parent
    while current is not None:
        if current.type in _FUNCTION_KINDS:
            return current
        current = current.parent
    return None


def _enclosing_class_node(node):
    """The class node this function is a *direct* method of - stopping at
    the first enclosing function boundary, not just the first enclosing
    class. Without that stop, a plain closure nested inside a method
    would be misattributed to the class several levels up, and could
    collide with an unrelated same-named sibling method in that class's
    own method table. Returns the node itself, not just its name: two
    unrelated local classes that happen to share a name (each defined
    inside a different factory function, say) are still two distinct
    nodes, and a lookup keyed by name string alone would conflate their
    separate method tables."""
    current = node.parent
    while current is not None:
        if current.type in _CLASS_KINDS:
            return current
        if current.type in _FUNCTION_KINDS:
            return None
        current = current.parent
    return None


def _enclosing_class_name(class_node) -> str | None:
    if class_node is None:
        return None
    name_node = class_node.child_by_field_name("name")
    return _text_of_identifier(name_node) if name_node is not None else None


def _display_name(class_name: str | None, name: str) -> str:
    return f"{class_name}.{name}" if class_name else name


def _declared_name(node) -> str | None:
    """For a JS/TS `arrow_function`/`function_expression`, which carry no
    "name" field of their own, the name it's actually callable by: the
    variable it's directly assigned to (`const walk = (x) => ...` /
    `const walk = function(x) { ... }`). Returns None for every other
    shape (an anonymous callback passed straight to `.map(...)`, say) -
    there's no name for a bare recursive call to resolve to in that case
    anyway, so it's correctly left out of the call graph."""
    parent = node.parent
    if parent is None or parent.type not in _DECLARATOR_KINDS:
        return None
    if parent.child_by_field_name("value") != node:
        return None
    name_node = parent.child_by_field_name("name")
    if name_node is None or name_node.type != "identifier":
        return None
    return _text_of_identifier(name_node)


def find_function_defs(root) -> dict[object, FunctionInfo]:
    """Maps each function-definition NODE to its FunctionInfo. Keying by
    the node itself - rather than by (class, name) - means two functions
    that happen to share a name can never silently overwrite each other's
    entry and drop out of the analysis: a module-level function and an
    unrelated function nested inside some other function (or two functions
    nested inside two different enclosing functions) are common in
    recursive-descent parsers and must both stay independently visible."""
    functions: dict[object, FunctionInfo] = {}
    for node in _walk(root):
        if node.type not in _FUNCTION_KINDS:
            continue
        name_node = node.child_by_field_name("name")
        own_name = _text_of_identifier(name_node) if name_node is not None else None
        declared_name = _declared_name(node)
        # A named function expression assigned to a differently-named
        # variable (`const outer = function inner() { return outer(); };`)
        # is callable by BOTH names: `inner` only from within its own
        # body (JS's self-reference feature for an otherwise-anonymous
        # expression), `outer` from anywhere the variable binding is
        # visible, including its own body. The variable binding is the
        # one real callers actually use, so it's the primary `name`; the
        # expression's own internal name - when it differs - is recorded
        # as an `alias_name` so a self-call written using it still
        # resolves instead of silently finding no callee at all.
        name = declared_name or own_name
        if name is None:
            continue
        alias_name = own_name if (declared_name and own_name and declared_name != own_name) else None
        class_node = _enclosing_class_node(node)
        functions[node] = FunctionInfo(
            name=name,
            class_name=_enclosing_class_name(class_node),
            class_node=class_node,
            enclosing_function=_enclosing_function(node),
            alias_name=alias_name,
        )
    return functions


def _build_lookup_indices(functions: dict[object, FunctionInfo]):
    """Two name -> node indices built from the registry: `locals_by_scope`
    maps each enclosing-function node (or None for module scope) to the
    *bare* functions directly defined in it, for resolving a bare call by
    walking the caller's actual enclosing-scope chain outward;
    `methods_by_class` maps each class NODE (not name - two unrelated
    local classes can share a name, e.g. one defined inside each of two
    different factory functions, and must not share a method table) to
    its direct methods, for the permissive self./this. fallback below. A
    method belongs only in `methods_by_class`, never in `locals_by_scope`:
    a class's methods aren't callable by their bare name (only via
    `self.`/`this.`), and `_enclosing_function` tracks function nesting
    only, not class nesting, so a method directly in a module-level class
    has the exact same `enclosing_function` of `None` as a bare
    module-level function - a same-named one of each would otherwise
    collide in that shared bucket and silently replace each other."""
    locals_by_scope: dict[object | None, dict[str, object]] = {}
    methods_by_class: dict[object, dict[str, object]] = {}
    for node, info in functions.items():
        if info.class_node is None:
            locals_by_scope.setdefault(info.enclosing_function, {})[info.name] = node
            if info.alias_name is not None:
                # A named function expression's own internal name is
                # only ever visible to code *inside its own body* calling
                # itself by that name (JS's self-reference feature for an
                # otherwise-anonymous expression) - real JS/TS scoping
                # does not expose it to the enclosing scope at all, where
                # an unrelated function could legitimately already own
                # that same name. Registering it there instead - even
                # with setdefault - risks that exact collision: a
                # self-call would resolve to the unrelated function
                # rather than to itself. Keying it by the function's own
                # node, rather than its enclosing scope, makes
                # `_resolve_bare_name`'s outward walk check this
                # function's own internal name first - starting from
                # `caller_node` itself for a direct self-call - before it
                # ever reaches the enclosing scope.
                locals_by_scope.setdefault(node, {})[info.alias_name] = node
        else:
            methods_by_class.setdefault(info.class_node, {})[info.name] = node
    return locals_by_scope, methods_by_class


def _resolve_bare_name(name: str, caller_node, locals_by_scope: dict, source: bytes):
    """Resolve a bare call from the caller's own scope outward: the
    caller's own locals first (functions nested directly inside it, which
    is where a call from inside the caller to one of its own nested
    helpers resolves), then its enclosing function's locals, and so on out
    to module scope. This is what makes a nested helper's self-recursion -
    and a caller invoking its own nested helper - resolve correctly instead
    of colliding with an unrelated same-named function somewhere else in
    the file.

    A parameter or local variable can shadow an enclosing function of the
    same name (`def f(f): return f()` calls the parameter, not the
    module-level `f`), and `locals_by_scope` only tracks function
    definitions, so the outward walk would otherwise skip straight past
    that shadow and wrongly resolve to the enclosing function. Once a
    scope binds `name` as something other than a function, the walk stops
    there instead of continuing outward."""
    scope = caller_node
    while True:
        bucket = locals_by_scope.get(scope)
        if bucket and name in bucket:
            return bucket[name]
        if scope is not None and _is_locally_bound(scope, name, source):
            return None
        if scope is None:
            return None
        scope = _enclosing_function(scope)


def _resolve_callee_node(
    func_node, caller_node, caller_class_node, locals_by_scope: dict, methods_by_class: dict, source: bytes
):
    if func_node.type == "identifier":
        name = _text_of_identifier(func_node)
        resolved = _resolve_bare_name(name, caller_node, locals_by_scope, source)
        if resolved is not None:
            return resolved
        # For calls made from inside a method without an explicit receiver
        # (which Python/JS don't actually allow for same-class methods, but
        # keeping this permissive costs nothing), fall back to a sibling in
        # the same class.
        if caller_class_node is not None:
            bucket = methods_by_class.get(caller_class_node)
            if bucket and name in bucket:
                return bucket[name]
        return None
    if func_node.type in ("attribute", "member_expression"):
        obj = func_node.child_by_field_name("object")
        prop = func_node.child_by_field_name("attribute") or func_node.child_by_field_name(
            "property"
        )
        if prop is None or prop.type not in ("identifier", "property_identifier"):
            return None
        name = _text_of_identifier(prop)
        obj_text = _text_of_identifier(obj) if obj is not None else None
        # Only resolve self.foo()/this.foo() - calls through any other
        # receiver are ambiguous (could be any object with a same-named
        # method) and we'd rather miss them than misattribute a call.
        if obj_text in _SELF_RECEIVER_NAMES and caller_class_node is not None:
            bucket = methods_by_class.get(caller_class_node)
            if bucket and name in bucket:
                return bucket[name]
        return None
    return None


def find_call_sites(
    function_node, caller_class_node, locals_by_scope: dict, methods_by_class: dict, source: bytes
) -> list[tuple[object, object]]:
    body = function_node.child_by_field_name("body")
    if body is None:
        return []
    results = []
    for node in _walk_own_scope(body):
        if node.type not in _CALL_KINDS:
            continue
        func = node.child_by_field_name("function")
        if func is None:
            continue
        callee = _resolve_callee_node(
            func, function_node, caller_class_node, locals_by_scope, methods_by_class, source
        )
        if callee is not None:
            results.append((callee, node))
    return results


def find_recursion_cycles(root, source: bytes) -> list[RecursiveCall]:
    """Find every recursive call site (self-recursion and mutual recursion
    among 2+ functions). Uses Tarjan's SCC algorithm - O(V+E) - rather than
    enumerating every simple cycle, which is exponential on dense call
    graphs (a file where many functions all call each other)."""
    functions = find_function_defs(root)
    locals_by_scope, methods_by_class = _build_lookup_indices(functions)
    call_edges: dict[object, list[tuple[object, object]]] = {
        node: find_call_sites(node, info.class_node, locals_by_scope, methods_by_class, source)
        for node, info in functions.items()
    }

    scc_id = _tarjan_scc({node: [callee for callee, _ in edges] for node, edges in call_edges.items()})

    recursive_calls: list[RecursiveCall] = []
    for caller, edges in call_edges.items():
        for callee, call_node in edges:
            is_self_loop = caller == callee
            same_scc = scc_id.get(caller) == scc_id.get(callee) and scc_id.get(caller) is not None
            if is_self_loop or same_scc:
                recursive_calls.append(
                    RecursiveCall(
                        caller_display=_display_name(functions[caller].class_name, functions[caller].name),
                        callee_display=_display_name(functions[callee].class_name, functions[callee].name),
                        call_node=call_node,
                        function_node=caller,
                        callee_node=callee,
                        scc_id=scc_id[caller],
                    )
                )
    return recursive_calls


def _tarjan_scc(graph: dict) -> dict:
    """Standard Tarjan's strongly-connected-components algorithm, run
    iteratively to avoid Python recursion-depth limits on files with many
    functions. Returns node -> scc id; a node in a singleton SCC with no
    self-loop (i.e. not actually part of any cycle) gets its own unique id
    and will never match another node's id."""
    index_counter = [0]
    index: dict = {}
    lowlink: dict = {}
    on_stack: dict = {}
    stack: list = []
    scc_id: dict = {}
    next_scc_id = [0]

    for start in graph:
        if start in index:
            continue
        # (node, iterator-position-in-neighbors) work stack for an iterative
        # Tarjan so one huge call graph can't blow the Python call stack.
        work: list = [(start, 0)]
        while work:
            node, i = work[-1]
            if i == 0:
                index[node] = index_counter[0]
                lowlink[node] = index_counter[0]
                index_counter[0] += 1
                stack.append(node)
                on_stack[node] = True

            neighbors = graph.get(node, [])
            recursed = False
            while i < len(neighbors):
                neighbor = neighbors[i]
                i += 1
                if neighbor not in index:
                    work[-1] = (node, i)
                    work.append((neighbor, 0))
                    recursed = True
                    break
                if on_stack.get(neighbor):
                    lowlink[node] = min(lowlink[node], index[neighbor])
            if recursed:
                continue

            work[-1] = (node, i)
            if i >= len(neighbors):
                work.pop()
                if work:
                    parent = work[-1][0]
                    lowlink[parent] = min(lowlink[parent], lowlink[node])
                if lowlink[node] == index[node]:
                    current_id = next_scc_id[0]
                    next_scc_id[0] += 1
                    while True:
                        member = stack.pop()
                        on_stack[member] = False
                        scc_id[member] = current_id
                        if member == node:
                            break
    return scc_id


def _typed_parameter_name_node(node):
    """tree-sitter-python's `typed_parameter` (an annotated parameter with
    no default, e.g. `n: int`) carries no field names at all - unlike
    `typed_default_parameter`, which does - so the identifier has to be
    found positionally instead."""
    for child in node.children:
        if child.type == "identifier":
            return child
    return None


def _unparenthesized_arrow_parameter(function_node):
    """A JS/TS arrow function's single parameter when it's written without
    parentheses (`n => ...`) - tree-sitter exposes that one identifier
    through a singular "parameter" field rather than the "parameters"
    field a parenthesized parameter list uses, so looking up "parameters"
    alone finds nothing and the function reads as having no parameters at
    all."""
    return function_node.child_by_field_name("parameter")


def parameter_names_with_numeric_defaults(function_node, source: bytes) -> dict[str, bool]:
    """Maps parameter name -> True if it has a numeric default (a statically
    known bound), False if it's a plain parameter with no default."""
    params_node = function_node.child_by_field_name("parameters")
    result: dict[str, bool] = {}
    if params_node is None:
        single = _unparenthesized_arrow_parameter(function_node)
        if single is not None and single.type == "identifier":
            result[_text(single, source)] = False
        return result
    for child in params_node.children:
        if child.type == "identifier":
            result[_text(child, source)] = False
        elif child.type == "typed_parameter":
            name_node = _typed_parameter_name_node(child)
            if name_node is not None:
                result[_text(name_node, source)] = False
        elif child.type in _DEFAULT_PARAM_KINDS:
            # Python's default_parameter/typed_default_parameter uses
            # name/value fields; JS's assignment_pattern (for default
            # params) uses left/right; TypeScript's
            # required_parameter/optional_parameter (used for every typed
            # parameter, defaulted or not) uses pattern/value.
            name_node = (
                child.child_by_field_name("name")
                or child.child_by_field_name("left")
                or child.child_by_field_name("pattern")
            )
            value_node = child.child_by_field_name("value") or child.child_by_field_name("right")
            if name_node is not None:
                has_numeric_default = value_node is not None and value_node.type in _NUMBER_KINDS
                result[_text(name_node, source)] = has_numeric_default
    return result


def _ordered_parameter_names(function_node, source: bytes) -> list[str]:
    """Parameter names in declaration order, with a leading `self`/`this`
    receiver dropped - a method's recursive call site never passes the
    receiver as an explicit argument, so position 0 of the call's argument
    list lines up with position 0 of this list only once the receiver
    itself is removed from it."""
    params_node = function_node.child_by_field_name("parameters")
    if params_node is None:
        single = _unparenthesized_arrow_parameter(function_node)
        return [_text(single, source)] if single is not None and single.type == "identifier" else []
    names: list[str] = []
    for child in params_node.children:
        name_node = None
        if child.type == "identifier":
            name_node = child
        elif child.type == "typed_parameter":
            name_node = _typed_parameter_name_node(child)
        elif child.type in _DEFAULT_PARAM_KINDS:
            name_node = (
                child.child_by_field_name("name")
                or child.child_by_field_name("left")
                or child.child_by_field_name("pattern")
            )
        if name_node is not None:
            names.append(_text(name_node, source))
    if names and names[0] in _SELF_RECEIVER_NAMES:
        names = names[1:]
    return names


def module_level_numeric_constants(root, source: bytes) -> set[str]:
    # A later module-level reassignment can replace a numeric constant with
    # something else (`LIMIT = 10` ... `LIMIT = float("inf")`), so a name
    # must track the numeric-ness of its *most recent* assignment rather
    # than being added once and never revisited.
    is_numeric: dict[str, bool] = {}
    for node in root.children:
        candidates = [node, *node.children]
        for candidate in candidates:
            if candidate.type in _ASSIGN_KINDS:
                left = candidate.child_by_field_name("left")
                right = candidate.child_by_field_name("right")
                if left is not None and right is not None:
                    is_numeric[_text(left, source)] = right.type in _NUMBER_KINDS
            elif candidate.type in _DECLARATOR_KINDS:
                name_node = candidate.child_by_field_name("name")
                value_node = candidate.child_by_field_name("value")
                if name_node is not None and value_node is not None:
                    is_numeric[_text(name_node, source)] = value_node.type in _NUMBER_KINDS
    return {name for name, numeric in is_numeric.items() if numeric}


def _else_body(else_clause):
    """The statement/block an `else_clause` guards. tree-sitter-python's
    else_clause names this child with a "body" field, but
    tree-sitter-javascript/typescript's else_clause has no named fields at
    all - it's just `else` followed by one positional child (a block, or a
    nested if_statement for `else if`). Falling back to the field name
    alone silently returns None for every JS/TS else-branch, making that
    whole guard shape invisible in those languages."""
    body = else_clause.child_by_field_name("body")
    if body is not None:
        return body
    named = else_clause.named_children
    return named[0] if len(named) == 1 else None


def _is_early_exit(node, source: bytes) -> bool:
    """True if every control-flow path through `node` ends in an early
    exit (return/raise/throw/break) rather than falling through. A plain
    text search for those keywords would also match one buried behind some
    further, non-exhaustive nested conditional inside `node` (`if x: if
    maybe: return` only exits when both conditions hold) - walk the actual
    structure instead so an exit that isn't actually guaranteed can't be
    mistaken for one that is. `source` is unused; kept for call-site
    compatibility.

    Implemented as an explicit stack rather than direct recursion, the
    same reason `_evaluate_condition` was: an early-exit branch built from
    hundreds of nested `if`/`else` blocks nests this deep enough to
    exceed Python's own call-stack recursion limit, which must not crash
    the whole scan for one source file."""
    # Work-stack entries are ("eval", node) to compute one node's result,
    # or ("and"/"or", count) to pop `count` just-computed results off
    # `results` and push their combination back on. Pushing a combiner
    # before its operands (in reverse, so they come off the work stack -
    # and land in `results` - in their original order) reproduces the
    # same evaluate-then-combine order the direct-recursion version used.
    work: list = [("eval", node)]
    results: list[bool] = []

    while work:
        tag, payload = work.pop()
        if tag == "and":
            values = [results.pop() for _ in range(payload)]
            results.append(all(values))
            continue
        if tag == "or":
            values = [results.pop() for _ in range(payload)]
            results.append(any(values))
            continue

        current = payload
        if current is None:
            results.append(False)
            continue
        if current.type in _EXIT_STATEMENT_KINDS:
            results.append(True)
            continue
        if current.type in _BLOCK_KINDS:
            children = current.named_children
            work.append(("or", len(children)))
            for child in reversed(children):
                work.append(("eval", child))
            continue
        if current.type == "if_statement":
            alternatives = current.children_by_field_name("alternative")
            # A Python if/elif/.../elif with no final else has a nonempty
            # alternatives list even though every condition could end up
            # false and fall straight through - only a chain that
            # actually ends in an else_clause has covered every case. (A
            # JS/TS chained `else if` always nests as a single
            # else_clause wrapping its own if_statement, so this list
            # never has more than one entry there and the same check
            # applies uniformly.)
            if not alternatives or alternatives[-1].type != "else_clause":
                results.append(False)
                continue
            operands = [current.child_by_field_name("consequence"), *alternatives]
            work.append(("and", len(operands)))
            for operand in reversed(operands):
                work.append(("eval", operand))
            continue
        if current.type == "elif_clause":
            work.append(("eval", current.child_by_field_name("consequence")))
            continue
        if current.type == "else_clause":
            work.append(("eval", _else_body(current)))
            continue
        results.append(False)

    return results.pop()


_FLIPPED_OPERATOR = {
    "<": ">",
    ">": "<",
    "<=": ">=",
    ">=": "<=",
    "==": "==",
    "!=": "!=",
    "===": "===",
    "!==": "!==",
}
_NEGATED_OPERATOR = {
    "<": ">=",
    ">": "<=",
    "<=": ">",
    ">=": "<",
    "==": "!=",
    "!=": "==",
    "===": "!==",
    "!==": "===",
}


def required_delta_for_termination(operator: str, wraps_call: bool) -> tuple[str, ...] | None:
    """Which direction(s) (`"+"`, `"-"`) the compared variable must move in
    for `ident OP bound` to eventually flip and stop the recursion.

    wraps_call=True means the call only happens while the condition holds
    (recursion stops once it goes false): ident < bound needs ident rising
    toward bound; ident > bound needs ident falling toward bound.

    wraps_call=False means the condition is an early-exit taken before an
    unconditional call (recursion stops once the condition fires): ident <
    bound needs ident falling to eventually cross below it; ident > bound
    needs ident rising to eventually cross above it - the opposite sense.

    `==`/`!=`/`===`/`!==` guard an exact-equality base case ("count up or
    down to a bound"): depending on which side of the bound the starting
    value is on, either direction can be the one that eventually lands on
    it exactly, so both are accepted.
    """
    if operator in ("==", "!=", "===", "!=="):
        return ("+", "-")
    if operator not in ("<", "<=", ">", ">="):
        return None
    lt_like = operator in ("<", "<=")
    if wraps_call:
        return ("+",) if lt_like else ("-",)
    return ("-",) if lt_like else ("+",)


def _blocks_on_path_to_call(call_node, body):
    """Yield (block, entry_child) pairs from the call's immediate parent up
    to and including the function body: `entry_child` is the node on the
    direct path from `call_node` to `body`, and `block` is its parent - the
    exact set of containers whose sibling statements are guaranteed to run
    whenever the call is reached. A guard that is a child of one of these
    `block`s and precedes `entry_child` genuinely sits on the call's own
    control-flow path; a guard nested one level deeper, inside some other
    branch or loop body that isn't itself on this chain, may never execute
    on the way to the call and must not count."""
    # tree_sitter.Node defines `==` by tree position, not identity - `is`
    # would never match here since `.parent`/`.child_by_field_name` mint a
    # fresh wrapper object on every call.
    entry_child = call_node
    while True:
        block = entry_child.parent
        if block is None:
            return
        yield block, entry_child
        if block == body:
            return
        entry_child = block


def _is_sibling_guard_before_call(node, path_blocks) -> bool:
    return any(
        node.parent == block and node.start_byte < entry_child.start_byte
        for block, entry_child in path_blocks
    )


def _find_guard_sites(function_node, call_node, source: bytes):
    """Yield (condition_node, wraps_call, negate) for each if-statement that
    actually gates reaching `call_node`:

    - the call sits in the if-statement's consequence (then-branch): gated
      by the condition being true, as written;
    - the call sits in an elif-clause's own consequence: gated by that
      elif's own condition being true. Unlike a chained JS `else if`,
      tree-sitter never nests a Python elif as its own if_statement - every
      elif_clause (and a trailing else_clause) hangs directly off the
      original if_statement's "alternative" field, each with its own
      condition, so each has to be matched here explicitly or its guard is
      invisible to this walk;
    - the call sits in the final else-branch: gated by the condition being
      *false* - specifically the nearest preceding condition (the last
      elif's, or the original if's when there is no elif) - `negate` is set
      so the rest of the analysis reasons about the condition that's
      actually true when the call runs;
    - the call is reached unconditionally after the if-statement, whose
      consequence early-exits (return/raise/throw/break): gated by the
      condition firing before the call is ever reached - but only when the
      if-statement is a genuine block-level sibling on the path to the
      call. An if-statement nested one level deeper, inside some other
      branch or loop that isn't on that path, may never run on the way to
      the call (and its consequence's early exit is itself conditional on
      whatever encloses it) and must not be mistaken for a guard.

    A condition that merely appears earlier in the function in unrelated
    code (an assignment, an unused local, a sibling statement) does not
    count - it gates nothing.
    """
    body = function_node.child_by_field_name("body")
    if body is None:
        return
    path_blocks = list(_blocks_on_path_to_call(call_node, body))

    for node in _walk_own_scope(body):
        if node.type != "if_statement":
            continue

        condition = node.child_by_field_name("condition")
        consequence = node.child_by_field_name("consequence")
        if condition is None:
            continue

        guard_condition = None
        wraps_call = negate = None

        if consequence is not None and _contains(consequence, call_node):
            guard_condition, wraps_call, negate = condition, True, False
        else:
            preceding_condition = condition
            for alt in node.children_by_field_name("alternative"):
                if alt.type == "elif_clause":
                    alt_condition = alt.child_by_field_name("condition")
                    alt_consequence = alt.child_by_field_name("consequence")
                    if alt_consequence is not None and _contains(alt_consequence, call_node):
                        guard_condition, wraps_call, negate = alt_condition, True, False
                        break
                    if alt_condition is not None:
                        preceding_condition = alt_condition
                elif alt.type == "else_clause":
                    alt_body = _else_body(alt)
                    if alt_body is not None and _contains(alt_body, call_node):
                        guard_condition, wraps_call, negate = preceding_condition, True, True
                        break

        if guard_condition is None:
            # Check the cheap, O(path-length) sibling test before the
            # O(subtree-size) `_is_early_exit` walk: most if-statements in
            # a deeply nested body aren't siblings on the call's own path
            # at all, and evaluating `_is_early_exit` on every one of them
            # regardless - rather than short-circuiting on the sibling
            # check first - turns one nested guard chain into O(depth^2)
            # work across this whole `_walk_own_scope` loop.
            if (
                consequence is not None
                and _is_sibling_guard_before_call(node, path_blocks)
                and _is_early_exit(consequence, source)
            ):
                guard_condition, wraps_call, negate = condition, False, False
            else:
                continue

        yield guard_condition, wraps_call, negate


_GUARD_RESULT_RANK = {"invalid": 0, "found": 1, "confirmed": 2}


def _better_result(a: str, b: str) -> str:
    return a if _GUARD_RESULT_RANK[a] >= _GUARD_RESULT_RANK[b] else b


def _worse_result(a: str, b: str) -> str:
    return a if _GUARD_RESULT_RANK[a] <= _GUARD_RESULT_RANK[b] else b


def _is_chained_comparison(node) -> bool:
    """True for a Python chained comparison like `a >= b >= c`, which
    tree-sitter represents as a single `comparison_operator` with more
    than one operator token among its children rather than two nested
    binary nodes. `_left_right`'s first/last-child fallback would then
    silently pair `a` with `c` under the first operator it finds, reading
    `a >= b >= c` as the single comparison `a >= c` and ignoring that
    `b >= c` might never hold. Each adjacent pair is actually ANDed
    together, not collapsible into one bound check, so a chain like this
    is left unconfirmed rather than risk confirming termination on only
    part of what the condition actually requires."""
    return node.type == "comparison_operator" and (
        sum(1 for child in node.children if child.type in _COMPARISON_OPERATORS) > 1
    )


def _evaluate_condition(node, wraps_call: bool, negated: bool, source: bytes, leaf_fn) -> str:
    """Evaluate whether `node` guarantees eventual termination of the call
    it gates, returning "confirmed" (every comparison this guard
    structurally depends on has a statically-confirmed bound), "found"
    (the comparisons line up and move the right direction, but at least
    one bound can't be confirmed statically), or "invalid" (this
    expression - or something it unconditionally depends on - offers no
    termination guarantee at all).

    `and`/`or` require different combination rules depending on
    `wraps_call`, because they constrain *when the call stops happening* in
    opposite ways:

    - wraps_call=True (`if cond: recurse()`): the call stops once `cond`
      goes false. `A and B` goes false as soon as either operand does, so
      either operand alone terminating it is enough (ANY); `A or B` only
      goes false once *both* do, so both must independently terminate it
      (ALL).
    - wraps_call=False (`if cond: return` before an unconditional call):
      the call stops once `cond` fires true. `A and B` only becomes true
      once *both* operands do, so both must independently become true
      (ALL); `A or B` becomes true as soon as either does (ANY).

    A `not`/`!` wrapping a boolean operator flips which case applies (De
    Morgan's) by flipping the effective and/or-ness at that node while
    leaving `negated` to flip each leaf's own comparison operator, exactly
    as for a `not`/`!` wrapping a bare comparison.

    Implemented as an explicit stack rather than direct recursion: a
    condition built from a few thousand chained `or`s - unusual code, but
    not invalid code - nests this deep enough to exceed Python's own
    call-stack recursion limit, which must not crash the whole scan for
    one source file.
    """
    # Work-stack entries are ("eval", node, negated) to evaluate a subtree,
    # or ("combine", require_all) to pop two just-evaluated results off
    # `results` and push their combination back on. Pushing combine before
    # its two operands (right, then left, so left is evaluated first and
    # ends up deeper in `results`) reproduces the same left-then-right,
    # combine-after-both order the direct-recursion version used.
    work: list = [("eval", node, negated)]
    results: list[str] = []

    while work:
        frame = work.pop()
        if frame[0] == "combine":
            require_all = frame[1]
            right_result = results.pop()
            left_result = results.pop()
            results.append(
                _worse_result(left_result, right_result)
                if require_all
                else _better_result(left_result, right_result)
            )
            continue

        _, current, current_negated = frame
        while current.type == "parenthesized_expression":
            children = current.named_children
            if len(children) != 1:
                results.append("invalid")
                current = None
                break
            current = children[0]
        if current is None:
            continue

        argument = _negated_argument(current)
        while argument is not None:
            current_negated = not current_negated
            current = argument
            while current.type == "parenthesized_expression":
                children = current.named_children
                if len(children) != 1:
                    results.append("invalid")
                    current = None
                    break
                current = children[0]
            if current is None:
                break
            argument = _negated_argument(current)
        if current is None:
            continue

        operator = _operator_token(current)

        if operator in _AND_OPERATORS or operator in _OR_OPERATORS:
            left, right = _left_right(current)
            if left is None or right is None:
                results.append("invalid")
                continue
            is_and = operator in _AND_OPERATORS
            effective_is_and = is_and if not current_negated else not is_and
            require_all = (wraps_call and not effective_is_and) or (
                not wraps_call and effective_is_and
            )
            work.append(("combine", require_all))
            work.append(("eval", right, current_negated))
            work.append(("eval", left, current_negated))
            continue

        if _is_chained_comparison(current):
            results.append("invalid")
            continue

        if operator in _COMPARISON_OPERATORS and current.type in _BINARY_KINDS:
            left, right = _left_right(current)
            if left is None or right is None:
                results.append("invalid")
                continue
            best = "invalid"
            if left.type == "identifier":
                effective_op = _NEGATED_OPERATOR[operator] if current_negated else operator
                best = _better_result(
                    best, leaf_fn(_text(left, source), right, effective_op, wraps_call)
                )
            if right.type == "identifier":
                flipped = _FLIPPED_OPERATOR[operator]
                effective_op = _NEGATED_OPERATOR[flipped] if current_negated else flipped
                best = _better_result(
                    best, leaf_fn(_text(right, source), left, effective_op, wraps_call)
                )
            results.append(best)
            continue

        results.append("invalid")

    return results.pop()


def _position_matches_callee_param(
    function_node, callee_node, variable: str, source: bytes
) -> bool:
    """True if `variable`'s own parameter position in `function_node` is a
    position the resolved callee also names `variable` at - i.e. this
    argument slot's binding genuinely carries into the same-named
    variable on the other side of the call, rather than some unrelated
    parameter. Mutually recursive functions can order their parameters
    differently: `a(n=0, other=0)` calling `b(n + 1, 0)` while
    `b(other=0, n=0)` calls `a(0, n + 1)` advances "n" at position 0 by
    each function's own naming, but position 0 binds to `b`'s `other` and
    `a`'s `n` respectively - the two calls reset each other's actual `n`
    to 0 every time despite each looking locally advanced. Self-recursion
    (`callee_node` is the same node as `function_node`) always satisfies
    this trivially, since a function's own position for its own parameter
    is by definition that same parameter."""
    params = _ordered_parameter_names(function_node, source)
    if variable not in params:
        return False
    position = params.index(variable)
    callee_params = _ordered_parameter_names(callee_node, source)
    return position < len(callee_params) and callee_params[position] == variable


def _resolve_call_argument(args, position: int, variable: str, source: bytes):
    """The argument node actually bound to parameter `variable` (whose
    declared position is `position`) on a call's argument list. Resolves
    Python's `name=value` keyword arguments by name first - `f(n=n + 1)`
    binds to `n` wherever it appears in the call, not by its position in
    the argument list - then falls back to `position`'s index among the
    remaining positional-only arguments (valid call syntax never puts a
    positional argument after a keyword one, so filtering keyword
    arguments out first doesn't shift any positional argument's own
    index)."""
    positional = []
    for arg in args:
        if arg.type == "keyword_argument":
            name_node = arg.child_by_field_name("name")
            if name_node is not None and _text(name_node, source) == variable:
                return arg.child_by_field_name("value")
        else:
            positional.append(arg)
    if position < len(positional):
        return positional[position]
    return None


def _call_argument_at_own_position(function_node, call_node, variable: str, source: bytes):
    """The argument node bound to `variable`'s own parameter position on
    `call_node`, or None if `variable` isn't a parameter of
    `function_node`, or the call doesn't pass that many arguments (in
    which case `variable`'s own default - unchanged from this
    invocation's starting point - applies to the next one). Callers must
    check `_position_matches_callee_param` themselves first - whether
    "not passed" should be trusted or distrusted differs by caller, so
    that isn't folded into this helper's own return value."""
    params = _ordered_parameter_names(function_node, source)
    if variable not in params:
        return None
    position = params.index(variable)
    args_node = call_node.child_by_field_name("arguments")
    args = args_node.named_children if args_node is not None else []
    return _resolve_call_argument(args, position, variable, source)


def _call_preserves_param(function_node, callee_node, call_node, variable: str, source: bytes) -> bool:
    """True if the recursive call passes `variable` straight through
    unchanged (or doesn't pass it at all, so its own default reapplies) -
    the two shapes that keep a parameterized bound fixed call over call.
    A numeric default alone doesn't confirm a bound stays put: `def
    f(n=0, limit=10)` with `if n >= limit: return` then `f(n + 1, limit +
    1)` moves the bound right along with the counter, so the gap between
    them never closes despite `limit` having a statically known starting
    value."""
    if not _position_matches_callee_param(function_node, callee_node, variable, source):
        return False
    arg = _call_argument_at_own_position(function_node, call_node, variable, source)
    if arg is None:
        return True
    return arg.type == "identifier" and _text(arg, source) == variable


def _call_resets_local_progress(
    function_node, callee_node, call_node, variable: str, source: bytes
) -> bool:
    """True if the recursive call passes something other than `variable`
    itself at `variable`'s own parameter position - meaning a local
    mutation to `variable` earlier in the function body
    (`has_increment_before`'s evidence) doesn't actually carry forward
    into the next invocation, because that invocation starts from
    whatever this call passes instead. `if n >= 10: return` / `n += 1` /
    `return f(0)` locally increments `n` but then always restarts the
    next call from a literal `0`, so the increment never accumulates and
    the recursion is genuinely unbounded."""
    if not _position_matches_callee_param(function_node, callee_node, variable, source):
        return True
    arg = _call_argument_at_own_position(function_node, call_node, variable, source)
    if arg is None:
        return False
    return not (arg.type == "identifier" and _text(arg, source) == variable)


def _is_locally_bound(function_node, name: str, source: bytes) -> bool:
    """True if `name` is one of `function_node`'s own parameters, or is
    assigned anywhere within this function's own scope - meaning a
    module-level numeric constant of the same name is shadowed here and
    must not be trusted as a fixed bound. `LIMIT = 10` at module level
    with a function that does `LIMIT = n + 10` then `if n >= LIMIT:
    return` recomputes its own local `LIMIT` every call, so membership in
    the module-constants set alone would wrongly confirm a bound that
    actually moves right along with `n`."""
    if name in _ordered_parameter_names(function_node, source):
        return True
    body = function_node.child_by_field_name("body")
    if body is None:
        return False
    for node in _walk_own_scope(body):
        if node.type in _ASSIGN_KINDS or node.type in _AUGASSIGN_KINDS:
            left = node.child_by_field_name("left")
            if left is not None and _text(left, source) == name:
                return True
        elif node.type in _DECLARATOR_KINDS:
            name_node = node.child_by_field_name("name")
            if name_node is not None and _text(name_node, source) == name:
                return True
    return False


def evaluate_guard(
    function_node,
    callee_node,
    call_node,
    source: bytes,
    module_constants: set[str],
    param_defaults: dict[str, bool],
) -> tuple[str, list[tuple[str, str]]]:
    """Overall verdict for whether `call_node`'s recursion is guarded:
    "confirmed", "found" (direction-correct but an unconfirmed bound), or
    "invalid" (no guard site protects this call at all) - plus the list of
    (ident, direction) pairs whose confirmation contributed to a
    "confirmed" verdict, so a caller can later check whether some *other*
    call in the same mutual-recursion cycle relied on the opposite
    direction for the same name (which would mean the two calls
    contradict each other and neither is really confirmed - see
    `_assess_guard`/`_conflicting_directions` in check.py). Different
    if-statements are independent alternatives - any single site that by
    itself confirms termination is enough, regardless of what any other
    site found."""
    confirmed_uses: list[tuple[str, str]] = []

    def leaf_fn(ident, other_operand, operator, wraps_call):
        expected_deltas = required_delta_for_termination(operator, wraps_call)
        if expected_deltas is None:
            return "invalid"
        matched_delta = None
        for delta in expected_deltas:
            satisfied = (
                has_increment_before(function_node, ident, call_node, source, delta)
                and not _call_resets_local_progress(function_node, callee_node, call_node, ident, source)
            ) or call_argument_increments(function_node, callee_node, call_node, ident, source, delta)
            if satisfied:
                matched_delta = delta
                break
        if matched_delta is None:
            return "invalid"
        other_name = other_operand.text.decode() if other_operand.text else ""
        bound_confirmed = (
            other_operand.type in _NUMBER_KINDS
            or (
                param_defaults.get(other_name) is True
                and _call_preserves_param(function_node, callee_node, call_node, other_name, source)
            )
            or (
                other_name in module_constants
                and not _is_locally_bound(function_node, other_name, source)
            )
        )
        if not bound_confirmed:
            return "found"
        if operator in _EQUALITY_OPERATORS and not (
            (
                has_increment_before(
                    function_node, ident, call_node, source, matched_delta, require_unit_step=True
                )
                and not _call_resets_local_progress(function_node, callee_node, call_node, ident, source)
            )
            or call_argument_increments(
                function_node,
                callee_node,
                call_node,
                ident,
                source,
                matched_delta,
                require_unit_step=True,
            )
        ):
            # An exact-equality bound needs every step to land precisely on
            # it - a confirmed non-unit step (`n += 2` toward `n == 3`) can
            # jump clean over the target and recurse forever, so it's only
            # ever "found" (direction-correct, unconfirmed), never
            # "confirmed".
            return "found"
        confirmed_uses.append((ident, matched_delta))
        return "confirmed"

    best = "invalid"
    for guard_condition, wraps_call, negate in _find_guard_sites(function_node, call_node, source):
        result = _evaluate_condition(guard_condition, wraps_call, negate, source, leaf_fn)
        best = _better_result(best, result)
        if best == "confirmed":
            break
    return best, confirmed_uses


_ALL_OPERATORS = (
    _COMPARISON_OPERATORS
    | _INCREMENT_OPERATORS
    | _ARITHMETIC_OPERATORS
    | _AND_OPERATORS
    | _OR_OPERATORS
    | _UPDATE_OPERATORS
)


def _operator_token(node) -> str | None:
    for child in node.children:
        if child.type in _ALL_OPERATORS:
            return child.type
    return None


def _left_right(node):
    """child_by_field_name("left"/"right") works for every binary-like node
    we care about except Python's comparison_operator, which carries no field
    names at all - fall back to positional children for that case."""
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if left is not None and right is not None:
        return left, right
    children = node.children
    if len(children) >= 3:
        return children[0], children[-1]
    return None, None


_AUGASSIGN_DELTA = {"+=": "+", "-=": "-"}
_UPDATE_EXPRESSION_DELTA = {"++": "+", "--": "-"}
_UNARY_KINDS = {"unary_operator", "unary_expression"}


def _numeric_literal_value(node, source: bytes) -> float | None:
    """The value of a (possibly sign-prefixed, e.g. `-1`) numeric literal
    node, or None if `node` isn't one. Used to confirm an increment's
    operand actually has the sign and magnitude its arithmetic operator
    token implies - `n + 0` doesn't move `n` at all, and `n + (-1)` moves
    it backward despite the `+`."""
    if node is None:
        return None
    sign = 1.0
    while node.type in _UNARY_KINDS:
        operator = node.child_by_field_name("operator")
        argument = node.child_by_field_name("argument")
        if operator is None or argument is None or operator.type not in ("+", "-"):
            return None
        if operator.type == "-":
            sign = -sign
        node = argument
    if node.type not in _NUMBER_KINDS:
        return None
    try:
        return sign * float(_text(node, source))
    except ValueError:
        return None


def _binary_step_matches_delta(binary_node, source: bytes, expected_delta: str) -> bool:
    """True if `binary_node` (`ident OP operand`) is a genuine step in
    `expected_delta`'s direction. The operator token alone isn't enough to
    confirm that - `operand` also has to be a literal whose sign agrees
    with it, since `n + 0` moves nothing and `n + (-1)` moves `n` the
    opposite way from what the `+` suggests."""
    if _operator_token(binary_node) != expected_delta:
        return False
    _, right = _left_right(binary_node)
    value = _numeric_literal_value(right, source)
    return value is not None and value > 0


def _writes_to(node, variable: str, source: bytes) -> bool:
    """True if `node` assigns to `variable` at all - regardless of
    whether the new value is itself a qualifying step - so a later plain
    reset can be recognized as overwriting an earlier real increment."""
    if node.type == "update_expression":
        argument = node.child_by_field_name("argument")
        return argument is not None and _text(argument, source) == variable
    if node.type in _AUGASSIGN_KINDS or node.type in _ASSIGN_KINDS:
        left = node.child_by_field_name("left")
        return left is not None and _text(left, source) == variable
    return False


def _write_matches_delta(
    node, variable: str, source: bytes, expected_delta: str, require_unit_step: bool
) -> bool:
    """True if `node` - already confirmed by `_writes_to` to assign to
    `variable` - is itself a genuine step of `expected_delta`'s direction
    (and, if `require_unit_step`, exactly magnitude 1)."""
    if node.type == "update_expression":
        op = _operator_token(node)
        return _UPDATE_EXPRESSION_DELTA.get(op) == expected_delta
    if node.type in _AUGASSIGN_KINDS:
        right = node.child_by_field_name("right")
        op = _operator_token(node)
        return _AUGASSIGN_DELTA.get(op) == expected_delta and (
            not require_unit_step or _numeric_literal_value(right, source) == 1
        )
    if node.type in _ASSIGN_KINDS:
        right = node.child_by_field_name("right")
        if right is None or right.type not in _BINARY_KINDS:
            return False
        if not _binary_step_matches_delta(right, source, expected_delta):
            return False
        right_left, right_right = _left_right(right)
        return right_left is not None and _text(right_left, source) == variable and (
            not require_unit_step or _numeric_literal_value(right_right, source) == 1
        )
    return False


def has_increment_before(
    function_node,
    variable: str,
    call_node,
    source: bytes,
    expected_delta: str,
    *,
    require_unit_step: bool = False,
) -> bool:
    """True if `variable` is moved specifically in `expected_delta`'s
    direction ("+" or "-") somewhere guaranteed to run before `call_node`
    is reached - not just anywhere earlier in the function's text. An
    increment buried in a conditional branch that the call's own path
    doesn't go through (`if flag: n += 1` ahead of an unconditional call)
    must not count, the same sibling-path requirement `_find_guard_sites`
    applies to guards. Direction matters too: a guard that needs the
    counter rising to terminate is not satisfied by a decrement, and vice
    versa. `require_unit_step=True` additionally demands the step be
    exactly magnitude 1 - needed for an exact-equality bound (`n == 3`),
    where `n += 2` can jump clean over the target and never land on it,
    unlike an inequality threshold which only needs eventual crossing
    regardless of step size. `++`/`--` are always unit steps.

    Looks at the LAST guaranteed-path write to `variable` before the
    call, not just whether any qualifying one exists anywhere earlier:
    `if n >= 10: return` / `n += 1` / `n = 0` / `return f(n)` has a real
    increment, but a later plain reset undoes it before the call is ever
    reached, so `n` never actually accumulates."""
    body = function_node.child_by_field_name("body")
    if body is None:
        return False
    before_byte = call_node.start_byte
    path_blocks = list(_blocks_on_path_to_call(call_node, body))
    found_any_write = False
    last_write_matches = False
    for node in _walk_own_scope(body):
        if node.start_byte >= before_byte:
            continue
        if not _writes_to(node, variable, source):
            continue
        if not _is_on_guaranteed_path(node, path_blocks):
            continue
        found_any_write = True
        last_write_matches = _write_matches_delta(
            node, variable, source, expected_delta, require_unit_step
        )
    return found_any_write and last_write_matches


_STATEMENT_WRAPPER_KINDS = {"expression_statement"}


def _is_on_guaranteed_path(node, path_blocks) -> bool:
    """True if `node` is a block-level sibling statement on the guaranteed
    path to the call, the same test `_is_sibling_guard_before_call` applies
    to a guarding if-statement itself. Unwraps at most one level of a pure
    syntactic wrapper (JS/TS wraps `n++`/`n += 1` in an expression_statement
    that Python has no equivalent for) - but must not climb any further:
    walking up through an actual conditional (an enclosing if's consequence
    block) would wrongly validate an increment that only runs on some
    branches as if it were unconditional."""
    if _is_sibling_guard_before_call(node, path_blocks):
        return True
    parent = node.parent
    if parent is not None and parent.type in _STATEMENT_WRAPPER_KINDS:
        return _is_sibling_guard_before_call(parent, path_blocks)
    return False


def call_argument_increments(
    function_node,
    callee_node,
    call_node,
    variable: str,
    source: bytes,
    expected_delta: str,
    *,
    require_unit_step: bool = False,
) -> bool:
    """True if the argument that actually binds to parameter `variable` on
    the next call is a `variable +/- literal` step in `expected_delta`'s
    direction. Checking every argument for the variable's name - rather
    than only the one at `variable`'s own parameter position - would credit
    an unrelated parameter's argument expression as if it advanced
    `variable` itself: `f(depth, depth + 1)` binds `depth + 1` to whichever
    parameter sits second, not to `depth`, so `depth` never actually
    changes even though its name appears in that argument's text.
    `require_unit_step=True` additionally demands the step be exactly
    magnitude 1 (see `has_increment_before` for why that matters for an
    exact-equality bound). Also requires `_position_matches_callee_param`:
    for mutual recursion, `variable`'s own position in `function_node`
    might bind to an entirely different, differently-named parameter on
    the resolved callee's side."""
    if not _position_matches_callee_param(function_node, callee_node, variable, source):
        return False
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return False
    params = _ordered_parameter_names(function_node, source)
    position = params.index(variable)
    arg = _resolve_call_argument(args_node.named_children, position, variable, source)
    if arg is None or arg.type not in _BINARY_KINDS:
        return False
    if not _binary_step_matches_delta(arg, source, expected_delta):
        return False
    left, right = _left_right(arg)
    if left is None or _text(left, source) != variable:
        return False
    return not require_unit_step or _numeric_literal_value(right, source) == 1


def base_case_guarded_params(function_node, call_node, source: bytes) -> set[str]:
    """Parameter names that have an emptiness/length base-case check (with an
    early return/raise) that's a genuine block-level sibling on the path
    to `call_node` - the same sibling-path requirement the main guard walk
    enforces (see `_is_sibling_guard_before_call`), and for the same
    reason: a base-case check nested one level inside some other, unrelated
    branch or loop may never run on the way to the call and must not be
    mistaken for one that does."""
    params = set(parameter_names_with_numeric_defaults(function_node, source))
    body = function_node.child_by_field_name("body")
    if body is None or not params:
        return set()
    path_blocks = list(_blocks_on_path_to_call(call_node, body))

    guarded = set()
    for node in _walk_own_scope(body):
        if node.type != "if_statement" or not _is_sibling_guard_before_call(node, path_blocks):
            continue
        condition = node.child_by_field_name("condition")
        consequence = node.child_by_field_name("consequence")
        if condition is None or consequence is None:
            continue
        if not _is_early_exit(consequence, source):
            continue
        for p in params:
            if _emptiness_condition_for_param(condition, p, source):
                guarded.add(p)
    return guarded


def _emptiness_condition_for_param(node, param: str, source: bytes) -> bool:
    """True if `node` - or, when it's an `or`/`||` expression, at least one
    of its operands - is *exactly* an emptiness/length-zero check on
    `param`, such that the condition is guaranteed true whenever `param`
    is empty no matter what else the full condition requires. An `and`
    needs every operand to hold, so an emptiness check nested inside one is
    not alone enough to guarantee the early exit fires: `len(items) == 0
    and flag` does nothing when `flag` is false even though `items` is
    empty, and recursion on the now-empty `items` continues unbounded. A
    substring match anywhere in the condition's text would wrongly treat
    that `and` the same as a bare `len(items) == 0`.

    Walks the `or` chain with an explicit stack rather than direct
    recursion - a condition built from thousands of chained `or`s nests
    deep enough to exceed Python's own call-stack recursion limit, the
    same crash `_evaluate_condition` had to be made iterative to avoid."""
    pattern = _EMPTY_CHECK_RE.pattern.format(p=re.escape(param))
    python_literal_pattern = _PYTHON_EMPTY_LITERAL_RE.pattern.format(p=re.escape(param))
    stack = [node]
    while stack:
        current = stack.pop()
        while current.type == "parenthesized_expression":
            children = current.named_children
            if len(children) != 1:
                current = None
                break
            current = children[0]
        if current is None:
            continue
        operator = _operator_token(current)
        if operator in _OR_OPERATORS:
            left, right = _left_right(current)
            if left is None or right is None:
                continue
            stack.append(left)
            stack.append(right)
            continue
        text = _text(current, source).strip()
        if re.fullmatch(pattern, text, re.IGNORECASE) is not None:
            return True
        if current.type == "comparison_operator" and re.fullmatch(
            python_literal_pattern, text, re.IGNORECASE
        ):
            return True
    return False


_SLICE_METHOD_NAMES = {"slice", "substring", "substr"}


def call_shrinks_param(
    function_node, callee_node, call_node, params: set[str], source: bytes
) -> bool:
    """True if the argument bound to one of `params`' own parameter
    position - and only that position, checked against the resolved
    callee's own naming via `_position_matches_callee_param` - is a
    genuine size-reducing view of it: a slice/subscript (`items[1:]`) or a
    slice-style method call (`items.slice(1)`). Scanning every argument
    for the param's name anywhere in the call, regardless of position,
    would credit `f(items, items[1:])` as shrinking `items` through its
    *second* argument even though the first argument - the one that
    actually binds to `items`' own position - passes the unshrunk value
    straight through, so `items` itself never gets any smaller. A
    slice/method call also has to actually narrow the value - `items[:]`,
    `.slice()`, and `.slice(0)` are full copies, not shrinks, and must not
    count either."""
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return False
    args = args_node.named_children
    ordered_params = _ordered_parameter_names(function_node, source)
    for param in params:
        if param not in ordered_params:
            continue
        position = ordered_params.index(param)
        if not _position_matches_callee_param(function_node, callee_node, param, source):
            continue
        arg = _resolve_call_argument(args, position, param, source)
        if arg is not None and _arg_is_shrink_of(arg, param, source):
            return True
    return False


def _arg_is_shrink_of(arg, param: str, source: bytes) -> bool:
    if arg.type == "subscript":
        value = arg.child_by_field_name("value")
        index = arg.child_by_field_name("subscript")
        return bool(
            value is not None
            and index is not None
            and index.type == "slice"
            and _text(value, source).strip() == param
            and len(index.named_children) > 0
        )
    if arg.type == "call_expression":
        func = arg.child_by_field_name("function")
        if func is None or func.type != "member_expression":
            return False
        obj = func.child_by_field_name("object")
        prop = func.child_by_field_name("property")
        return bool(
            obj is not None
            and prop is not None
            and _text(obj, source).strip() == param
            and _text(prop, source) in _SLICE_METHOD_NAMES
            and _slice_call_narrows(arg, source)
        )
    return False


def _slice_call_narrows(call_node, source: bytes) -> bool:
    """`.slice(1)`/`.slice(0, -1)`/`.substring(1)` actually narrow the
    value; `.slice()` and `.slice(0)` are identity copies of the whole
    thing and don't shrink anything."""
    args_node = call_node.child_by_field_name("arguments")
    args = args_node.named_children if args_node is not None else []
    if not args:
        return False
    if len(args) == 1:
        return _text(args[0], source).strip() != "0"
    return True
