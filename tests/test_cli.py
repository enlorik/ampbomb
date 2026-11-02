from ampbomb.cli import main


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
