from pathlib import Path
from typing import ClassVar

from ampbomb.checks import register_check
from ampbomb.checks.base import Check, Finding
from ampbomb.checks.recursive_depth import ast_walk

_RULE_ID = "recursive-depth.unbounded-recursion"
_SCAN_EXTS = {".py", ".js", ".ts"}


@register_check
class RecursiveDepthCheck(Check):
    name = "recursive-depth"
    languages: ClassVar[list[str]] = ["python", "js", "ts"]
    severity = "medium"

    def applies_to(self, path: Path) -> bool:
        return path.suffix.lower() in _SCAN_EXTS

    def run(self, file_path: Path) -> list[Finding]:
        parsed = ast_walk.parse_file(file_path)
        if parsed is None:
            return []
        tree, source = parsed
        root = tree.root_node

        recursive_calls = ast_walk.find_recursion_cycles(root)
        if not recursive_calls:
            return []

        module_constants = ast_walk.module_level_numeric_constants(root, source)

        findings = []
        for recursive_call in recursive_calls:
            confidence = _assess_guard(recursive_call, module_constants, source)
            if confidence is None:
                continue
            findings.append(
                Finding(
                    rule_id=_RULE_ID,
                    message=(
                        f"recursive call from '{recursive_call.caller_display}' to "
                        f"'{recursive_call.callee_display}' with no confirmed depth guard"
                    ),
                    severity=self.severity,
                    file_path=str(file_path),
                    line=recursive_call.call_node.start_point[0] + 1,
                    confidence=confidence,
                )
            )
        return findings


def _assess_guard(recursive_call, module_constants: set[str], source: bytes) -> str | None:
    function_node = recursive_call.function_node
    call_node = recursive_call.call_node
    call_start = call_node.start_byte

    param_defaults = ast_walk.parameter_names_with_numeric_defaults(function_node, source)

    guard_found = False
    guard_confirmed = False
    for ident, other_operand, operator, wraps_call in ast_walk.find_guarding_comparisons_before(
        function_node, call_node, source
    ):
        expected_deltas = ast_walk.required_delta_for_termination(operator, wraps_call)
        if expected_deltas is None:
            continue
        incremented = any(
            ast_walk.has_increment_before(function_node, ident, call_start, source, delta)
            or ast_walk.call_argument_increments(call_node, ident, source, delta)
            for delta in expected_deltas
        )
        if not incremented:
            continue
        guard_found = True
        other_name = other_operand.text.decode() if other_operand.text else ""
        bound_confirmed = (
            other_operand.type in ("integer", "float", "number")
            or param_defaults.get(other_name) is True
            or other_name in module_constants
        )
        if bound_confirmed:
            guard_confirmed = True

    if guard_confirmed:
        return None

    base_case_params = ast_walk.base_case_guarded_params(function_node, call_start, source)
    if base_case_params and ast_walk.call_shrinks_param(call_node, base_case_params, source):
        return None

    if guard_found:
        return "low"
    return "high"
