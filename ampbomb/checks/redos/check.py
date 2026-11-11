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
                    # The vendored detector's ambiguity analysis and its
                    # attack-string *synthesis* are separate concerns, and
                    # dogfooding against real repos exposed both failure
                    # directions of trusting the synthesized string alone:
                    #
                    # - it can be too weak for a genuinely vulnerable
                    #   pattern (the real GitPython CVE's `(.*) <(.*?)>`
                    #   needs its two groups separated by a literal " <" to
                    #   create the backtracking ambiguity; the detector's
                    #   synthesis just repeats whichever single character
                    #   class dominates its trail, so it handed back
                    #   `"."*40 + "!"` - correctly diagnosed as ambiguous,
                    #   but a string nowhere close to proving it, and the
                    #   generic shape sweep below doesn't contain that
                    #   literal either, so it can't confirm this one on its
                    #   own),
                    # - and it can "confirm" a pattern that never actually
                    #   blows up in practice (anchored or simple single/
                    #   double-quantifier patterns like `\d+$`).
                    #
                    # So: replay the exact string, then the generic sweep,
                    # but if NEITHER empirically reproduces a timeout, don't
                    # throw the finding away - automata's own verdict can
                    # still be right even when its proof attempt is bad.
                    # Downgrade confidence instead, so an unconfirmed
                    # verdict is visibly distinguished from an empirically
                    # proven one rather than both looking equally certain.
                    confirmed = timing.confirm_attack_string(
                        extracted.pattern,
                        result.attack_string,
                        flags=extracted.flags,
                    )
                    if not confirmed:
                        fallback = timing.check_pattern(
                            extracted.pattern, flags=extracted.flags
                        )
                        if fallback.vulnerable:
                            result = fallback
                        else:
                            confidence = "low"
                elif extracted.language == "python":
                    # The vendored detector models JS/ECMA regex semantics,
                    # where classes like \w are ASCII-only - Python's \w is
                    # Unicode-aware, so a pattern pairing \w with a literal
                    # non-ASCII character can look safe to the detector
                    # while still blowing up for real under Python. Cross-
                    # check a "safe" verdict against the actual engine.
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
