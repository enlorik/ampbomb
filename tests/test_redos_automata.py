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


def test_vulnerable_fixtures_are_flagged():
    findings = scanner.scan(TESTDATA_ROOT / "vulnerable")

    flagged_files = {Path(f.file_path).name for f in findings}
    assert flagged_files == {"validator.py", "validator.js", "validator.go", "validator.rs"}


def test_safe_fixtures_are_not_flagged():
    findings = scanner.scan(TESTDATA_ROOT / "safe")

    assert findings == []
