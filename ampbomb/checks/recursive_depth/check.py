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

        recursive_calls = ast_walk.find_recursion_cycles(root, source)
        if not recursive_calls:
            return []

        module_constants = ast_walk.module_level_numeric_constants(root, source)

        assessments = [_assess_guard(rc, module_constants, source) for rc in recursive_calls]
        conflicting = _conflicting_directions(recursive_calls, assessments)

        findings = []
        for recursive_call, (confidence, confirmed_uses) in zip(recursive_calls, assessments):
            if confidence is None and any(
                (recursive_call.scc_id, ident) in conflicting for ident, _ in confirmed_uses
            ):
                # This call's guard was individually confirmed, but some
                # other call in the same mutual-recursion cycle relied on
                # the *opposite* direction for the same name - see
                # `_conflicting_directions` - so the two confirmations
                # contradict each other and neither one is real.
                confidence = "high"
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


def _assess_guard(
    recursive_call, module_constants: set[str], source: bytes
) -> tuple[str | None, list[tuple[str, str]]]:
    function_node = recursive_call.function_node
    callee_node = recursive_call.callee_node
    call_node = recursive_call.call_node

    param_defaults = ast_walk.parameter_names_with_numeric_defaults(function_node, source)
    result, confirmed_uses = ast_walk.evaluate_guard(
        function_node, callee_node, call_node, source, module_constants, param_defaults
    )

    if result == "confirmed":
        return None, confirmed_uses

    base_case_params = ast_walk.base_case_guarded_params(function_node, call_node, source)
    if base_case_params and ast_walk.call_shrinks_param(
        function_node, callee_node, call_node, base_case_params, source
    ):
        return None, []

    if result == "found":
        return "low", []
    return "high", []


def _conflicting_directions(recursive_calls, assessments) -> set[tuple[int, str]]:
    """(scc_id, ident) pairs where a "confirmed" call elsewhere in the same
    mutual-recursion cycle relied on the *opposite* direction for the same
    name. Analyzing each call edge independently misses this: `a(n=0)`
    guarding `n >= 10` and calling `b(n + 1)`, while `b(n=0)` guards
    `n <= 0` and calls `a(n - 1)`, has every individual edge look
    confirmed (each advances its own guard's own `n` the right way for
    *that* guard), but the two directions cancel out and `a`/`b` oscillate
    forever rather than ever reaching either bound."""
    directions_seen: dict[tuple[int, str], set[str]] = {}
    for recursive_call, (confidence, confirmed_uses) in zip(recursive_calls, assessments):
        if confidence is not None:
            continue
        for ident, delta in confirmed_uses:
            directions_seen.setdefault((recursive_call.scc_id, ident), set()).add(delta)
    return {key for key, deltas in directions_seen.items() if len(deltas) > 1}
