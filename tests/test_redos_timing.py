from ampbomb.checks.redos import timing


def test_known_vulnerable_pattern_times_out_and_is_flagged():
    result = timing.check_pattern(r"(a+)+$", timeout=1.0, n=30)

    assert result.vulnerable is True
    assert result.attack_string
    assert result.shape == "repeated_trailing_suffix"


def test_known_safe_pattern_is_not_flagged():
    result = timing.check_pattern(r"a{1,50}", timeout=1.0)

    assert result.vulnerable is False
    assert result.attack_string is None


def test_invalid_pattern_is_not_flagged():
    result = timing.check_pattern(r"(unclosed", timeout=1.0)

    assert result.vulnerable is False
