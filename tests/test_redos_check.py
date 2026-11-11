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
    # The vendored detector models JS/ECMA regex semantics (\w is
    # ASCII-only), so it can call a Python pattern "safe" when Python's own
    # Unicode-aware \w actually makes it vulnerable. A Python-language
    # "safe" verdict from automata must get a second opinion from the real
    # engine instead of being trusted outright.
    def _safe(*_args, **_kwargs):
        return automata.AutomataResult(vulnerable=False, attack_string=None)

    monkeypatch.setattr(automata, "check_pattern", _safe)

    findings = RedosCheck().run(UNICODE_WORD_CLASS_PY)

    assert len(findings) == 1
    assert findings[0].rule_id == "redos.catastrophic-backtracking"


def test_vulnerable_automata_verdict_confirmed_by_its_own_attack_string_skips_fallback_sweep(
    monkeypatch,
):
    # A realistically-sized attack string (long enough to actually drive
    # ^([a-zA-Z0-9]+)+@ into real backtracking) should confirm on its own
    # via confirm_attack_string - the more expensive generic shape sweep in
    # timing.check_pattern is only needed when the provided string doesn't
    # pan out, not on every vulnerable verdict.
    def _vulnerable(*_args, **_kwargs):
        return automata.AutomataResult(vulnerable=True, attack_string="a" * 5000 + "!")

    def _fail_if_called(*_args, **_kwargs):
        raise AssertionError(
            "timing.check_pattern fallback sweep should not run when the "
            "automata's own attack string already confirms the finding"
        )

    monkeypatch.setattr(automata, "check_pattern", _vulnerable)
    monkeypatch.setattr(timing, "check_pattern", _fail_if_called)

    findings = RedosCheck().run(VULNERABLE_PY)

    assert len(findings) == 1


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


def test_automata_verdict_unconfirmed_by_either_path_is_downgraded_not_dropped(monkeypatch):
    # A pattern the automata calls "vulnerable" but that neither its own
    # attack string nor the generic shape sweep can reproduce against the
    # real engine (the exact dogfooding failure mode - \d+$ flagged
    # "vulnerable" when it never actually blows up) is downgraded to low
    # confidence rather than dropped outright. Dropping it silently would
    # also have erased the real GitPython CVE demo, whose pattern is
    # genuinely vulnerable but whose automata-synthesized attack string is
    # too weak to prove it either - see RedosCheck.run for the full story.
    def _vulnerable(*_args, **_kwargs):
        return automata.AutomataResult(vulnerable=True, attack_string="not a real attack")

    def _not_vulnerable(*_args, **_kwargs):
        return timing.TimingResult(vulnerable=False, attack_string=None)

    monkeypatch.setattr(automata, "check_pattern", _vulnerable)
    monkeypatch.setattr(timing, "check_pattern", _not_vulnerable)

    findings = RedosCheck().run(VULNERABLE_PY)

    assert len(findings) == 1
    assert findings[0].confidence == "low"
