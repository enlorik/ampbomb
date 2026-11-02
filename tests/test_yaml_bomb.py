from pathlib import Path

from ampbomb.checks.yaml_bomb.check import YamlBombCheck

_TESTDATA = Path(__file__).parent.parent / "testdata" / "yaml_bomb"


def _run(file_path: Path):
    return YamlBombCheck().run(file_path)


def test_plain_safe_load_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "plain_safe_load.py")
    assert len(findings) == 1
    assert findings[0].rule_id == "yaml-bomb.unbounded-anchor-alias-expansion"


def test_plain_load_all_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "plain_load_all.py")
    assert len(findings) == 1


def test_from_import_load_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "from_import_load.py")
    assert len(findings) == 1


def test_js_yaml_load_is_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "js_yaml_load.js")
    assert len(findings) == 1


def test_mixed_guarded_and_unguarded_call_flags_only_the_unguarded_one():
    findings = _run(_TESTDATA / "vulnerable" / "mixed_guarded_and_unguarded.py")
    assert len(findings) == 1
    assert findings[0].line == 19


def test_full_load_and_unsafe_load_are_flagged():
    findings = _run(_TESTDATA / "vulnerable" / "full_and_unsafe_load.py")
    assert len(findings) == 2


def test_fake_comment_guard_does_not_suppress_the_call():
    findings = _run(_TESTDATA / "vulnerable" / "fake_comment_guard.py")
    assert len(findings) == 1


def test_unrelated_load_function_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "unrelated_load_function.py")
    assert findings == []


def test_custom_loader_with_alias_count_guard_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "guarded_loader.py")
    assert findings == []


def test_custom_loader_guarding_load_all_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "guarded_load_all.py")
    assert findings == []


def test_file_with_no_yaml_calls_is_not_flagged():
    findings = _run(_TESTDATA / "safe" / "no_yaml_calls.ts")
    assert findings == []
