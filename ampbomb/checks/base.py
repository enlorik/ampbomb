from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Finding:
    rule_id: str
    message: str
    severity: str
    file_path: str
    line: int = 1
    column: int = 1
    confidence: str = "high"
    extra: dict = field(default_factory=dict)


class Check(ABC):
    name: str
    languages: list[str]
    severity: str

    @abstractmethod
    def applies_to(self, path: Path) -> bool:
        """Return True if this check should run against the given file path."""

    @abstractmethod
    def run(self, file_path: Path) -> list[Finding]:
        """Run the check against a single file and return any findings."""
