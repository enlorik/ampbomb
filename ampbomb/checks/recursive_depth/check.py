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
    callee_node = recursive_call.callee_node
    call_node = recursive_call.call_node

    param_defaults = ast_walk.parameter_names_with_numeric_defaults(function_node, source)
    result = ast_walk.evaluate_guard(
        function_node, callee_node, call_node, source, module_constants, param_defaults
    )

    if result == "confirmed":
        return None

    base_case_params = ast_walk.base_case_guarded_params(function_node, call_node, source)
    if base_case_params and ast_walk.call_shrinks_param(
        function_node, callee_node, call_node, base_case_params, source
    ):
        return None

    if result == "found":
        return "low"
    return "high"
