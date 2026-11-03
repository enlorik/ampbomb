from pathlib import Path
from typing import ClassVar

from ampbomb.checks import register_check
from ampbomb.checks.base import Check, Finding
from ampbomb.checks.redos import automata, extractors, heuristic, timing

# Go's regexp package and Rust's regex crate are both automata-based (RE2
# and a Thompson NFA / Pike's algorithm respectively) and guarantee
# linear-time matching by construction — unlike Python/JS/Ruby/Java's
# backtracking engines, no input can make them exhibit catastrophic
# backtracking. Confirming patterns extracted from these languages against a
# backtracking-oriented detector produces findings the target engine can't
# actually reproduce, so they're excluded from confirmation entirely.
_NON_BACKTRACKING_LANGUAGES = frozenset({"go", "rust"})


@register_check
class RedosCheck(Check):
    name = "redos"
    languages: ClassVar[list[str]] = ["python", "js", "go", "rust", "ruby", "java"]
    severity = "high"

    def applies_to(self, path: Path) -> bool:
        return path.suffix.lower() in extractors.SCAN_EXTS

    def run(self, file_path: Path) -> list[Finding]:
        findings = []
        for extracted in extractors.extract_from_file(file_path):
            if extracted.language in _NON_BACKTRACKING_LANGUAGES:
                continue
            if not heuristic.is_suspicious(extracted.pattern):
                continue

            try:
                result = automata.check_pattern(
                    extracted.pattern,
                    anchor=not extracted.unanchored_search,
                    flags=extracted.flags,
                    full_match=extracted.full_match,
                )
            except automata.AutomataUnavailable:
                result = timing.check_pattern(extracted.pattern, flags=extracted.flags)

            if not result.vulnerable:
                continue

            findings.append(
                Finding(
                    rule_id="redos.catastrophic-backtracking",
                    message=(
                        f"regex `{extracted.pattern}` ({extracted.language}) is "
                        f"vulnerable to catastrophic backtracking, attack string: "
                        f"{result.attack_string!r}"
                    ),
                    severity=self.severity,
                    file_path=extracted.file_path,
                    line=extracted.line,
                    confidence="high",
                )
            )
        return findings
