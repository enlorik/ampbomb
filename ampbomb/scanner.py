import os
from pathlib import Path

from ampbomb.checks import CHECK_REGISTRY
from ampbomb.checks.base import Finding

SKIP_DIRS = {"vendor", "node_modules", "dist", ".git", "target"}
MAX_FILE_SIZE = 200 * 1024 * 1024


def scan(root: Path, exclude_checks: frozenset[str] = frozenset()) -> list[Finding]:
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"scan path does not exist: {root}")

    checks = [
        check_cls() for check_cls in CHECK_REGISTRY if check_cls.name not in exclude_checks
    ]
    findings: list[Finding] = []

    if root.is_file():
        findings.extend(_scan_file(root, checks))
        return findings

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            file_path = Path(dirpath) / filename
            try:
                if file_path.stat().st_size > MAX_FILE_SIZE:
                    continue
            except OSError:
                continue
            findings.extend(_scan_file(file_path, checks))

    return findings


def _scan_file(file_path: Path, checks: list) -> list[Finding]:
    findings: list[Finding] = []
    for check in checks:
        if check.applies_to(file_path):
            findings.extend(check.run(file_path))
    return findings
