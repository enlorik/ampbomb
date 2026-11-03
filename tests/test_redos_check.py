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


def test_vulnerable_automata_verdict_is_not_overridden_by_timing(monkeypatch):
    def _vulnerable(*_args, **_kwargs):
        return automata.AutomataResult(vulnerable=True, attack_string="aaaa!")

    def _fail_if_called(*_args, **_kwargs):
        raise AssertionError("timing.check_pattern should not run when automata already flagged it")

    monkeypatch.setattr(automata, "check_pattern", _vulnerable)
    monkeypatch.setattr(timing, "check_pattern", _fail_if_called)

    findings = RedosCheck().run(VULNERABLE_PY)

    assert len(findings) == 1
