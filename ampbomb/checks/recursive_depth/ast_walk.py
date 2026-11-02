import re
from dataclasses import dataclass
from pathlib import Path

import tree_sitter
import tree_sitter_javascript as tsjavascript
import tree_sitter_python as tspython

_PY_LANGUAGE = tree_sitter.Language(tspython.language())
_JS_LANGUAGE = tree_sitter.Language(tsjavascript.language())

_FUNCTION_KINDS = {"function_definition", "function_declaration", "method_definition"}
_CALL_KINDS = {"call", "call_expression"}
_COMPARISON_OPERATORS = {"<", ">", "<=", ">=", "==", "!="}
_INCREMENT_OPERATORS = {"+=", "-="}
_ARITHMETIC_OPERATORS = {"+", "-"}
_NUMBER_KINDS = {"integer", "float", "number"}
_BINARY_KINDS = {"comparison_operator", "binary_expression", "binary_operator"}
_ASSIGN_KINDS = {"assignment", "assignment_expression"}
_AUGASSIGN_KINDS = {"augmented_assignment", "augmented_assignment_expression"}
_DEFAULT_PARAM_KINDS = {"default_parameter", "assignment_pattern"}
_DECLARATOR_KINDS = {"variable_declarator"}

_EMPTY_CHECK_RE = re.compile(
    r"(?i)(^not\s+{p}$)|(^!\s*{p}$)|(len\(\s*{p}\s*\)\s*==\s*0)|"
    r"({p}\.length\s*===?\s*0)|({p}\s*==\s*(\[\]|\"\"|''|none|null))"
)


@dataclass
class RecursiveCall:
    caller: str
    callee: str
    call_node: object
    function_node: object


def language_for(path: Path):
    suffix = path.suffix.lower()
    if suffix == ".py":
        return _PY_LANGUAGE
    if suffix in (".js", ".ts"):
        return _JS_LANGUAGE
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
    except Exception:
        return None
    return tree, source


def _walk(node):
    yield node
    for child in node.children:
        yield from _walk(child)


def _text(node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")


def find_function_defs(root) -> dict[str, object]:
    functions: dict[str, object] = {}
    for node in _walk(root):
        if node.type not in _FUNCTION_KINDS:
            continue
        name_node = node.child_by_field_name("name")
        if name_node is None:
            continue
        functions[_text_of_identifier(name_node)] = node
    return functions


def _text_of_identifier(node) -> str:
    return node.text.decode("utf-8", errors="ignore") if node.text else ""


def _callee_name(func_node) -> str | None:
    if func_node.type == "identifier":
        return _text_of_identifier(func_node)
    if func_node.type in ("attribute", "member_expression"):
        # self.parse_expression(...) / this.parseExpression(...): a method
        # calling itself (or a sibling method) through a receiver, not a
        # bare name - still a real recursive call for our purposes.
        prop = func_node.child_by_field_name("attribute") or func_node.child_by_field_name(
            "property"
        )
        if prop is not None and prop.type == "identifier":
            return _text_of_identifier(prop)
    return None


def find_call_sites(function_node, known_names: set[str]) -> list[tuple[str, object]]:
    body = function_node.child_by_field_name("body")
    if body is None:
        return []
    results = []
    for node in _walk(body):
        if node.type not in _CALL_KINDS:
            continue
        func = node.child_by_field_name("function")
        if func is None:
            continue
        name = _callee_name(func)
        if name in known_names:
            results.append((name, node))
    return results


def find_recursion_cycles(root) -> list[RecursiveCall]:
    """Find every recursive call site (self-recursion and mutual recursion
    among 2+ functions). Uses Tarjan's SCC algorithm - O(V+E) - rather than
    enumerating every simple cycle, which is exponential on dense call
    graphs (a file where many functions all call each other)."""
    functions = find_function_defs(root)
    names = set(functions)
    call_edges: dict[str, list[tuple[str, object]]] = {
        name: find_call_sites(node, names) for name, node in functions.items()
    }

    scc_id = _tarjan_scc({name: [callee for callee, _ in edges] for name, edges in call_edges.items()})

    recursive_calls: list[RecursiveCall] = []
    for caller, edges in call_edges.items():
        for callee, call_node in edges:
            is_self_loop = caller == callee
            same_scc = scc_id.get(caller) == scc_id.get(callee) and scc_id.get(caller) is not None
            if is_self_loop or same_scc:
                recursive_calls.append(
                    RecursiveCall(
                        caller=caller,
                        callee=callee,
                        call_node=call_node,
                        function_node=functions[caller],
                    )
                )
    return recursive_calls


def _tarjan_scc(graph: dict[str, list[str]]) -> dict[str, int]:
    """Standard Tarjan's strongly-connected-components algorithm, run
    iteratively to avoid Python recursion-depth limits on files with many
    functions. Returns name -> scc id; functions in a singleton SCC with no
    self-loop (i.e. not actually part of any cycle) get their own unique id
    and will never match another function's id."""
    index_counter = [0]
    index: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: dict[str, bool] = {}
    stack: list[str] = []
    scc_id: dict[str, int] = {}
    next_scc_id = [0]

    for start in graph:
        if start in index:
            continue
        # (node, iterator-position-in-neighbors) work stack for an iterative
        # Tarjan so one huge call graph can't blow the Python call stack.
        work: list[tuple[str, int]] = [(start, 0)]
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


def parameter_names_with_numeric_defaults(function_node, source: bytes) -> dict[str, bool]:
    """Maps parameter name -> True if it has a numeric default (a statically
    known bound), False if it's a plain parameter with no default."""
    params_node = function_node.child_by_field_name("parameters")
    result: dict[str, bool] = {}
    if params_node is None:
        return result
    for child in params_node.children:
        if child.type == "identifier":
            result[_text(child, source)] = False
        elif child.type in _DEFAULT_PARAM_KINDS:
            # Python's default_parameter uses name/value fields; JS's
            # assignment_pattern (for default params) uses left/right.
            name_node = child.child_by_field_name("name") or child.child_by_field_name("left")
            value_node = child.child_by_field_name("value") or child.child_by_field_name("right")
            if name_node is not None:
                has_numeric_default = value_node is not None and value_node.type in _NUMBER_KINDS
                result[_text(name_node, source)] = has_numeric_default
    return result


def module_level_numeric_constants(root, source: bytes) -> set[str]:
    names = set()
    for node in root.children:
        candidates = [node, *node.children]
        for candidate in candidates:
            if candidate.type in _ASSIGN_KINDS:
                left = candidate.child_by_field_name("left")
                right = candidate.child_by_field_name("right")
                if left is not None and right is not None and right.type in _NUMBER_KINDS:
                    names.add(_text(left, source))
            elif candidate.type in _DECLARATOR_KINDS:
                name_node = candidate.child_by_field_name("name")
                value_node = candidate.child_by_field_name("value")
                if (
                    name_node is not None
                    and value_node is not None
                    and value_node.type in _NUMBER_KINDS
                ):
                    names.add(_text(name_node, source))
    return names


def find_comparisons_before(function_node, before_byte: int, source: bytes):
    """Yield (identifier_name, other_operand_node) for comparisons in the
    function body that start before `before_byte`."""
    body = function_node.child_by_field_name("body")
    if body is None:
        return
    for node in _walk(body):
        if node.start_byte >= before_byte:
            continue
        if node.type not in _BINARY_KINDS:
            continue
        operator = _operator_token(node)
        if operator not in _COMPARISON_OPERATORS:
            continue
        left, right = _left_right(node)
        if left is None or right is None:
            continue
        if left.type == "identifier":
            yield _text(left, source), right
        if right.type == "identifier":
            yield _text(right, source), left


_ALL_OPERATORS = _COMPARISON_OPERATORS | _INCREMENT_OPERATORS | _ARITHMETIC_OPERATORS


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


def has_increment_before(function_node, variable: str, before_byte: int, source: bytes) -> bool:
    body = function_node.child_by_field_name("body")
    if body is None:
        return False
    for node in _walk(body):
        if node.start_byte >= before_byte:
            continue
        if node.type in _AUGASSIGN_KINDS:
            left = node.child_by_field_name("left")
            if left is not None and _text(left, source) == variable:
                return True
        elif node.type in _ASSIGN_KINDS:
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if (
                left is not None
                and right is not None
                and _text(left, source) == variable
                and right.type in _BINARY_KINDS
                and _operator_token(right) in _ARITHMETIC_OPERATORS
            ):
                right_left, _ = _left_right(right)
                if right_left is not None and _text(right_left, source) == variable:
                    return True
    return False


def call_argument_increments(call_node, variable: str, source: bytes) -> bool:
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return False
    for arg in args_node.named_children:
        if arg.type not in _BINARY_KINDS:
            continue
        if _operator_token(arg) not in _ARITHMETIC_OPERATORS:
            continue
        left, _ = _left_right(arg)
        if left is not None and _text(left, source) == variable:
            return True
    return False


def base_case_guarded_params(function_node, before_byte: int, source: bytes) -> set[str]:
    """Parameter names that have an emptiness/length base-case check (with an
    early return/raise) in the function body before `before_byte`."""
    params = set(parameter_names_with_numeric_defaults(function_node, source))
    body = function_node.child_by_field_name("body")
    if body is None or not params:
        return set()

    guarded = set()
    for node in _walk(body):
        if node.start_byte >= before_byte or node.type != "if_statement":
            continue
        condition = node.child_by_field_name("condition")
        consequence = node.child_by_field_name("consequence")
        if condition is None or consequence is None:
            continue
        consequence_text = _text(consequence, source)
        if "return" not in consequence_text and "raise" not in consequence_text and (
            "throw" not in consequence_text
        ):
            continue
        condition_text = _text(condition, source).strip().strip("()").strip()
        for p in params:
            pattern = _EMPTY_CHECK_RE.pattern.format(p=re.escape(p))
            if re.search(pattern, condition_text, re.IGNORECASE):
                guarded.add(p)
    return guarded


def call_shrinks_param(call_node, params: set[str], source: bytes) -> bool:
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return False
    for arg in args_node.named_children:
        text = _text(arg, source).strip()
        for p in params:
            if p in text and text != p:
                return True
    return False
