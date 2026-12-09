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
            if not heuristic.is_suspicious(
                extracted.pattern,
                unanchored=extracted.unanchored_search,
                language=extracted.language,
            ):
                continue

            confidence = "high"

            try:
                result = automata.check_pattern(
                    extracted.pattern,
                    anchor=not extracted.unanchored_search,
                    flags=extracted.flags,
                    full_match=extracted.full_match,
                )
            except automata.AutomataUnavailable:
                result = timing.check_pattern(extracted.pattern, flags=extracted.flags)
            else:
                if result.vulnerable:
                    # recheck's "runtime verification" (for both automaton-
                    # and fuzz-sourced verdicts) runs against its own
                    # ECMA/JS-semantics model, not necessarily the actual
                    # target engine the pattern was extracted from - the
                    # same cross-engine gap already handled below for \w
                    # on "safe" verdicts applies just as much to "vulnerable"
                    # ones. Caught in practice: recheck reported \d+$
                    # (unanchored) as vulnerable (degree 2) with an all-
                    # digit attack string, but re.search(r"\d+$", "0"*n)
                    # against the real Python engine is linear, not
                    # quadratic - matches immediately at position 0, so
                    # there's never a retry-at-every-position cost to
                    # exploit. Trusting the source field to skip our own
                    # confirmation let that false positive straight through
                    # at confidence: high. Always verify against the real
                    # engine regardless of source - recheck's much better
                    # attack strings (vs. the old redos-detector) mean more
                    # of them will actually pass this now, this isn't
                    # re-litigating recheck's own proof, it's checking that
                    # proof transfers to the engine that actually matters
                    # here.
                    confirmed = timing.confirm_attack_string(
                        extracted.pattern,
                        result.attack_string,
                        flags=extracted.flags,
                        degree=result.degree,
                    )
                    if not confirmed:
                        fallback = timing.check_pattern(
                            extracted.pattern,
                            flags=extracted.flags,
                            degree=result.degree,
                        )
                        if fallback.vulnerable:
                            result = fallback
                        else:
                            confidence = "low"
                elif extracted.language == "python":
                    # recheck models JS/ECMA regex semantics, where classes
                    # like \w are ASCII-only - Python's \w is Unicode-aware,
                    # so a pattern pairing \w with a literal non-ASCII
                    # character can look safe to recheck while still
                    # blowing up for real under Python. Cross-check a
                    # "safe" verdict against the actual engine.
                    cross_check = timing.check_pattern(
                        extracted.pattern, flags=extracted.flags
                    )
                    if cross_check.vulnerable:
                        result = cross_check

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
                    confidence=confidence,
                )
            )
        return findings
