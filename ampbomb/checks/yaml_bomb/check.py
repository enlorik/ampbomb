from pathlib import Path
from typing import ClassVar

from ampbomb.checks import register_check
from ampbomb.checks.base import Check, Finding
from ampbomb.checks.yaml_bomb import anchor_alias

_SCAN_EXTS = {".py", ".js", ".ts"}


@register_check
class YamlBombCheck(Check):
    name = "yaml-billion-laughs"
    languages: ClassVar[list[str]] = ["python", "js", "ts"]
    severity = "medium"

    def applies_to(self, path: Path) -> bool:
        return path.suffix.lower() in _SCAN_EXTS

    def run(self, file_path: Path) -> list[Finding]:
        return anchor_alias.analyze(file_path)
