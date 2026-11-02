import shutil

import pytest

from ampbomb.checks.redos import automata

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node is required to run redos-detector"
)


def test_known_vulnerable_pattern_is_flagged_with_attack_string():
    result = automata.check_pattern(r"(a+)+$")

    assert result.vulnerable is True
    assert result.attack_string
    assert len(result.attack_string) > 0


def test_known_safe_pattern_is_not_flagged():
    result = automata.check_pattern(r"a{1,50}")

    assert result.vulnerable is False
    assert result.attack_string is None
