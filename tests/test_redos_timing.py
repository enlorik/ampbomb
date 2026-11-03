import subprocess

from ampbomb.checks.redos import timing


def test_argv_too_long_is_treated_as_not_vulnerable(monkeypatch):
    # A pattern long enough to push argv+envp past the kernel's ARG_MAX makes
    # subprocess.run raise OSError (E2BIG) instead of running at all - that's
    # a real regex a scan can legitimately hit well under the file-size
    # limit, and must not crash the whole scan.
    def _raise(*_args, **_kwargs):
        raise OSError("[Errno 7] Argument list too long")

    monkeypatch.setattr(subprocess, "run", _raise)

    result = timing.check_pattern(r"(a+)+$", timeout=1.0, n=30)

    assert result.vulnerable is False


def test_deeply_nested_groups_do_not_crash_the_scan():
    # A pattern with hundreds of nested groups can blow CPython's own
    # compile-time recursion limit - that's a real pattern a scan can
    # legitimately hit (well under the file-size limit), not a syntax
    # error, and it must not raise out of check_pattern.
    pattern = "(" * 600 + "a" + ")" * 600 + "+"

    result = timing.check_pattern(pattern, timeout=1.0)

    assert result.vulnerable is False


def test_oversized_repetition_count_does_not_crash_the_scan():
    # {4294967296} is syntactically valid but too large for re to represent
    # internally - that's a real pattern a scan can legitimately hit, not a
    # syntax error, and re.compile raises OverflowError (not re.error) for
    # it, which must not escape check_pattern and abort the whole scan.
    pattern = r"^(?P<x>a+){4294967296}$"

    result = timing.check_pattern(pattern, timeout=1.0)

    assert result.vulnerable is False


def test_embedded_null_byte_does_not_crash_the_scan():
    # A pattern containing an actual NUL character is valid regex source,
    # but subprocess.run() can't pass it through argv - it raises
    # ValueError ("embedded null byte") instead of running at all, same as
    # the ARG_MAX/E2BIG OSError case above.
    result = timing.check_pattern("a\x00+", timeout=1.0)

    assert result.vulnerable is False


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
