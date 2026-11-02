from pathlib import Path

from ampbomb.checks.redos import automata
from ampbomb.checks.redos.check import RedosCheck

VULNERABLE_PY = Path(__file__).resolve().parents[1] / "testdata" / "redos" / "vulnerable" / "validator.py"


def test_falls_back_to_timing_when_automata_unavailable(monkeypatch):
    def _raise(*_args, **_kwargs):
        raise automata.AutomataUnavailable("node is not available on PATH")

    monkeypatch.setattr(automata, "check_pattern", _raise)

    findings = RedosCheck().run(VULNERABLE_PY)

    assert len(findings) == 1
    assert findings[0].rule_id == "redos.catastrophic-backtracking"
