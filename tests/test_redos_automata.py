import shutil
from pathlib import Path

import pytest

from ampbomb import scanner
from ampbomb.checks.redos import automata

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node is required to run recheck"
)

TESTDATA_ROOT = Path(__file__).resolve().parents[1] / "testdata" / "redos"


def test_vendor_cli_lives_inside_the_ampbomb_package():
    # The vendored recheck CLI wrapper has to ship inside the installed
    # ampbomb package (not the repo checkout root) so it's still there after
    # a non-editable pip install, which only packages the ampbomb* tree.
    import ampbomb

    package_root = Path(ampbomb.__file__).resolve().parent
    assert automata._CLI_SCRIPT.is_relative_to(package_root)
    assert automata._CLI_SCRIPT.exists()


def test_known_vulnerable_pattern_is_flagged_with_attack_string():
    result = automata.check_pattern(r"(a+)+$")

    assert result.vulnerable is True
    assert result.attack_string
    assert len(result.attack_string) > 0


def test_known_safe_pattern_is_not_flagged():
    result = automata.check_pattern(r"a{1,50}")

    assert result.vulnerable is False
    assert result.attack_string is None


def test_embedded_null_byte_raises_automata_unavailable_instead_of_crashing():
    # A pattern containing an actual NUL character is valid regex source
    # (Node accepts it), but subprocess.run() can't carry it through argv -
    # it raises ValueError ("embedded null byte") instead of running at
    # all. That must surface as AutomataUnavailable (routing to the timing
    # fallback) rather than escaping and aborting the whole scan.
    with pytest.raises(automata.AutomataUnavailable):
        automata.check_pattern("a\x00+")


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


def test_brace_quantifier_on_a_group_passes_heuristic_and_is_flagged():
    # (a+){2,} is just as vulnerable as (a+)+ - a brace quantifier repeats
    # the group the same unbounded number of times - but the structural
    # pre-filter only recognized +/* after a group, so this never even
    # reached confirmation.
    from ampbomb.checks.redos.heuristic import is_suspicious

    pattern = r"^(a+){2,}$"
    assert is_suspicious(pattern)

    result = automata.check_pattern(pattern)

    assert result.vulnerable is True
    assert result.attack_string


def test_full_match_pattern_is_flagged_even_though_prefix_match_looks_safe():
    # Anchoring at ^ alone (the re.match default) lets redos-detector treat
    # anything after the pattern as optional trailing input, which reads as
    # safe since a prefix match can always just stop early. re.fullmatch
    # requires the entire string to match, though, and confirmed directly:
    # re.fullmatch(r"(a+)+", "a"*30 + "!") actually times out.
    prefix_only = automata.check_pattern(r"(a+)+", full_match=False)
    assert prefix_only.vulnerable is False

    full_match = automata.check_pattern(r"(a+)+", full_match=True)
    assert full_match.vulnerable is True
    assert full_match.attack_string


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


def test_large_trail_dump_does_not_truncate_and_fall_back_to_timing():
    # ^(x|xx)+$ produces a large enough trail dump that piping stdout through
    # capture_output used to truncate the JSON before Node's process.exit()
    # let it flush, silently falling back to timing.py - whose fixed a/ab
    # alphabet never matches "x" at all, so it reported this as safe. The
    # real detector must get a chance to answer directly instead.
    result = automata.check_pattern(r"(x|xx)+$")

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


def test_group_with_optional_inner_atom_passes_heuristic_and_is_flagged():
    # (a?){100} has no +/*/{m,n} inside the repeated group, only `?`, but
    # the group can still match a variable number of characters across its
    # repetitions - just as ambiguous as (a+){2,} once a trailing
    # requirement forces the engine to try every split.
    from ampbomb.checks.redos.heuristic import is_suspicious

    pattern = r"^(a?){100}a{100}$"
    assert is_suspicious(pattern)

    result = automata.check_pattern(pattern)

    assert result.vulnerable is True
    assert result.attack_string


def test_single_quantified_atom_passes_heuristic_when_unanchored_and_is_flagged():
    # \d+$ has no nested group or adjacent-atom shape at all. recheck still
    # reports it vulnerable (degree 2) when unanchored, with an all-digit
    # attack string - but that specific claim doesn't hold up: an all-digit
    # string matches \d+$ immediately at position 0 under re.search, so
    # there's no retry-at-every-position cost to exploit, and timing it
    # directly confirms re.search(r"\d+$", "0"*n) is linear in practice, not
    # quadratic. recheck's own "runtime verification" here runs against its
    # ECMA/JS-semantics model, not the real Python engine the pattern was
    # extracted from. This is exactly why check.py always replays the
    # attack string against the real engine before trusting a verdict,
    # regardless of source - this test only pins recheck's raw claim, not
    # whether it's actually true.
    from ampbomb.checks.redos.heuristic import is_suspicious

    pattern = r"\d+$"
    assert not is_suspicious(pattern)
    assert is_suspicious(pattern, unanchored=True)

    result = automata.check_pattern(pattern, anchor=False)

    assert result.vulnerable is True
    assert result.attack_string


def test_vulnerable_fixtures_are_flagged():
    findings = scanner.scan(TESTDATA_ROOT / "vulnerable")

    flagged_files = {Path(f.file_path).name for f in findings}
    assert flagged_files == {
        "validator.py",
        "validator.js",
        "validator.rb",
        "Validator.java",
        "unicode_word_class.py",
        "optional_inner_atom.py",
        "slash_in_char_class.js",
        "empty_negated_class.js",
    }


def test_safe_fixtures_are_not_flagged_with_high_confidence():
    # A pattern the automata still calls "vulnerable" but that this check
    # can't empirically reproduce is downgraded to low confidence rather
    # than dropped outright, so it can still surface for human review
    # instead of vanishing - see RedosCheck.run. The quality bar for a
    # "safe" fixture is that it's never reported with unqualified high
    # confidence, not that it never appears in the output at all.
    findings = scanner.scan(TESTDATA_ROOT / "safe")

    high_confidence = [f for f in findings if f.confidence == "high"]
    assert high_confidence == []
