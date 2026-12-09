from pathlib import Path

from ampbomb.checks.redos import automata, timing
from ampbomb.checks.redos.check import RedosCheck

VULNERABLE_PY = Path(__file__).resolve().parents[1] / "testdata" / "redos" / "vulnerable" / "validator.py"
UNICODE_WORD_CLASS_PY = (
    Path(__file__).resolve().parents[1]
    / "testdata"
    / "redos"
    / "vulnerable"
    / "unicode_word_class.py"
)


def test_falls_back_to_timing_when_automata_unavailable(monkeypatch):
    def _raise(*_args, **_kwargs):
        raise automata.AutomataUnavailable("node is not available on PATH")

    monkeypatch.setattr(automata, "check_pattern", _raise)

    findings = RedosCheck().run(VULNERABLE_PY)

    assert len(findings) == 1
    assert findings[0].rule_id == "redos.catastrophic-backtracking"


def test_safe_automata_verdict_on_python_is_cross_checked_against_timing(monkeypatch):
    # recheck models JS/ECMA regex semantics (\w is ASCII-only), so it can
    # call a Python pattern "safe" when Python's own Unicode-aware \w
    # actually makes it vulnerable. A Python-language "safe" verdict from
    # automata must get a second opinion from the real engine instead of
    # being trusted outright.
    def _safe(*_args, **_kwargs):
        return automata.AutomataResult(vulnerable=False, attack_string=None)

    monkeypatch.setattr(automata, "check_pattern", _safe)

    findings = RedosCheck().run(UNICODE_WORD_CLASS_PY)

    assert len(findings) == 1
    assert findings[0].rule_id == "redos.catastrophic-backtracking"


def test_automaton_sourced_verdict_skips_confirmation_entirely(monkeypatch):
    # source == "automaton" means recheck already built its attack string
    # from the NFA states that create the ambiguity and runtime-verified it
    # against the real engine itself before returning it - replaying it via
    # confirm_attack_string, or falling back to the generic shape sweep,
    # would just be re-proving something recheck already proved.
    def _vulnerable(*_args, **_kwargs):
        return automata.AutomataResult(
            vulnerable=True, attack_string="a" * 5000 + "!", source="automaton"
        )

    def _fail_if_called(*_args, **_kwargs):
        raise AssertionError(
            "confirmation should not run at all for an automaton-sourced verdict"
        )

    monkeypatch.setattr(automata, "check_pattern", _vulnerable)
    monkeypatch.setattr(timing, "confirm_attack_string", _fail_if_called)
    monkeypatch.setattr(timing, "check_pattern", _fail_if_called)

    findings = RedosCheck().run(VULNERABLE_PY)

    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_fuzz_sourced_verdict_confirmed_by_its_own_attack_string_skips_fallback_sweep(
    monkeypatch,
):
    # source == "fuzz" means recheck fell back to its less-trustworthy fuzz
    # checker, so its attack string isn't runtime-verified the same way as
    # an automaton-sourced one. A realistically-sized attack string (long
    # enough to actually drive ^([a-zA-Z0-9]+)+@ into real backtracking)
    # should still confirm on its own via confirm_attack_string - the more
    # expensive generic shape sweep in timing.check_pattern is only needed
    # when the provided string doesn't pan out, not on every verdict.
    def _vulnerable(*_args, **_kwargs):
        return automata.AutomataResult(
            vulnerable=True, attack_string="a" * 5000 + "!", source="fuzz"
        )

    def _fail_if_called(*_args, **_kwargs):
        raise AssertionError(
            "timing.check_pattern fallback sweep should not run when the "
            "automata's own attack string already confirms the finding"
        )

    monkeypatch.setattr(automata, "check_pattern", _vulnerable)
    monkeypatch.setattr(timing, "check_pattern", _fail_if_called)

    findings = RedosCheck().run(VULNERABLE_PY)

    assert len(findings) == 1
    assert findings[0].confidence == "high"


def test_automata_verdict_with_bad_attack_string_still_confirms_via_fallback_sweep():
    # Caught during dogfooding: ^(a?){100}a{100}$ really is catastrophic
    # (confirmed manually - it hangs for real), but the automata detector's
    # own synthesized attack string for it didn't reproduce the slowdown.
    # Trusting only that one string would have silently dropped a genuine
    # finding. The generic shape sweep in timing.check_pattern is what
    # recovers it.
    pattern_path = (
        Path(__file__).resolve().parents[1]
        / "testdata"
        / "redos"
        / "vulnerable"
        / "optional_inner_atom.py"
    )

    findings = RedosCheck().run(pattern_path)

    assert len(findings) == 1
    assert findings[0].rule_id == "redos.catastrophic-backtracking"


def test_fuzz_sourced_verdict_unconfirmed_by_either_path_is_downgraded_not_dropped(
    monkeypatch,
):
    # A fuzz-sourced "vulnerable" verdict that neither its own attack string
    # nor the generic shape sweep can reproduce against the real engine is
    # downgraded to low confidence rather than dropped outright, so it can
    # still surface for human review instead of vanishing - see
    # RedosCheck.run. (Automaton-sourced verdicts skip this path entirely -
    # see test_automaton_sourced_verdict_skips_confirmation_entirely.)
    def _vulnerable(*_args, **_kwargs):
        return automata.AutomataResult(
            vulnerable=True, attack_string="not a real attack", source="fuzz"
        )

    def _not_vulnerable(*_args, **_kwargs):
        return timing.TimingResult(vulnerable=False, attack_string=None)

    monkeypatch.setattr(automata, "check_pattern", _vulnerable)
    monkeypatch.setattr(timing, "check_pattern", _not_vulnerable)

    findings = RedosCheck().run(VULNERABLE_PY)

    assert len(findings) == 1
    assert findings[0].confidence == "low"
