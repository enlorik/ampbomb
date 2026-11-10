from pathlib import Path

from ampbomb.cli import main

_UNBOUNDED_RECURSION = Path("testdata/recursive_depth/vulnerable/unbounded_descent.py")
_YAML_BILLION_LAUGHS = Path("testdata/yaml_bomb/vulnerable/plain_safe_load.py")


def test_scan_empty_dir_exits_zero_with_no_findings(tmp_path, capsys):
    exit_code = main(["scan", str(tmp_path), "--format", "json"])

    assert exit_code == 0
    captured = capsys.readouterr()
    assert captured.out.strip() == "[]"


def test_scan_nonexistent_path_exits_nonzero(tmp_path, capsys):
    missing = tmp_path / "does-not-exist"
    exit_code = main(["scan", str(missing), "--format", "json"])

    assert exit_code != 0
    captured = capsys.readouterr()
    assert captured.out.strip() == ""


def test_fail_on_severity_exits_nonzero_when_threshold_met(capsys):
    exit_code = main(
        ["scan", str(_YAML_BILLION_LAUGHS), "--format", "json", "--fail-on-severity", "medium"]
    )

    assert exit_code == 1


def test_fail_on_severity_exits_zero_when_threshold_not_met(capsys):
    exit_code = main(
        ["scan", str(_YAML_BILLION_LAUGHS), "--format", "json", "--fail-on-severity", "critical"]
    )

    assert exit_code == 0


def test_no_fail_on_severity_exits_zero_regardless_of_findings(capsys):
    exit_code = main(["scan", str(_UNBOUNDED_RECURSION), "--format", "json"])

    assert exit_code == 0


def test_fail_on_severity_none_exits_zero_regardless_of_findings(capsys):
    exit_code = main(
        ["scan", str(_UNBOUNDED_RECURSION), "--format", "json", "--fail-on-severity", "none"]
    )

    assert exit_code == 0
