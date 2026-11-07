from pathlib import Path
from typing import ClassVar

from ampbomb.checks import register_check
from ampbomb.checks.base import Check, Finding
from ampbomb.checks.decompression import brotli_zstd, gzip_zip_bomb

_SCAN_EXTS = {".py", ".js", ".ts"}


@register_check
class DecompressionBombCheck(Check):
    name = "decompression-bomb"
    languages: ClassVar[list[str]] = ["python", "js", "ts"]
    severity = "high"

    def applies_to(self, path: Path) -> bool:
        return path.suffix.lower() in _SCAN_EXTS

    def run(self, file_path: Path) -> list[Finding]:
        return gzip_zip_bomb.analyze(file_path) + brotli_zstd.analyze(file_path)
