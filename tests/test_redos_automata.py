import shutil
from pathlib import Path

import pytest

from ampbomb import scanner
from ampbomb.checks.redos import automata

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node is required to run redos-detector"
)

TESTDATA_ROOT = Path(__file__).resolve().parents[1] / "testdata" / "redos"


def test_known_vulnerable_pattern_is_flagged_with_attack_string():
    result = automata.check_pattern(r"(a+)+$")

    assert result.vulnerable is True
    assert result.attack_string
    assert len(result.attack_string) > 0


def test_known_safe_pattern_is_not_flagged():
    result = automata.check_pattern(r"a{1,50}")

    assert result.vulnerable is False
    assert result.attack_string is None


@pytest.mark.parametrize(
    "pattern",
    [
        r"(\w+\.)+\w+",
        r"([a-zA-Z0-9]+\s)+",
        r"(\d+-)+\d+",
        r"([^,]+,)+",
    ],
)
def test_disjoint_separator_pattern_passes_heuristic_but_is_not_flagged(pattern):
    # These all have the nested-quantifier shape that trips the heuristic
    # pre-filter, but each repetition is bounded by a literal/disjoint
    # separator the inner quantifier can't itself consume, so when anchored
    # (the default — matching how re.match/re.fullmatch are actually used)
    # there's no ambiguity for a real engine to backtrack through.
    from ampbomb.checks.redos.heuristic import is_suspicious

    assert is_suspicious(pattern)

    result = automata.check_pattern(pattern)

    assert result.vulnerable is False
    assert result.attack_string is None


def test_unanchored_search_pattern_is_flagged_despite_disjoint_separator():
    # ([^,]+,)+ is safe when anchored (above), but re.search lets the engine
    # retry the match starting at every position in the string, and that
    # any-position retry is itself what makes this pattern quadratic in
    # practice — confirmed directly: re.search(r"([^,]+,)+", "a"*30000)
    # takes ~0.3s on this machine, growing with the square of the input.
    # anchor=False tells the detector to score the real unanchored-search
    # behavior instead of hiding it behind our usual `^` anchoring.
    result = automata.check_pattern(r"([^,]+,)+", anchor=False)

    assert result.vulnerable is True
    assert result.attack_string


def test_go_and_rust_patterns_are_never_flagged_even_if_catastrophic():
    # Go's regexp (RE2) and Rust's regex crate are both automata-based and
    # guarantee linear-time matching, so no input can trigger catastrophic
    # backtracking — regardless of what automata.check_pattern would say
    # about the same pattern text run through a backtracking engine.
    findings = scanner.scan(TESTDATA_ROOT / "vulnerable")

    flagged_files = {Path(f.file_path).name for f in findings}
    assert "validator.go" not in flagged_files
    assert "validator.rs" not in flagged_files


def test_vulnerable_fixtures_are_flagged():
    findings = scanner.scan(TESTDATA_ROOT / "vulnerable")

    flagged_files = {Path(f.file_path).name for f in findings}
    assert flagged_files == {
        "validator.py",
        "validator.js",
        "validator.rb",
        "Validator.java",
    }


def test_safe_fixtures_are_not_flagged():
    findings = scanner.scan(TESTDATA_ROOT / "safe")

    assert findings == []
