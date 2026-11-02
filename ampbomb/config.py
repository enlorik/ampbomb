from dataclasses import dataclass, field
from pathlib import Path

import yaml

CONFIG_FILENAME = ".ampbomb.yml"


@dataclass
class Config:
    ignore_paths: list[str] = field(default_factory=list)
    severity_gate: str = "high"


def load_config(scan_root: Path) -> Config:
    config_path = Path(scan_root) / CONFIG_FILENAME
    if not config_path.is_file():
        return Config()

    with open(config_path) as f:
        data = yaml.safe_load(f) or {}

    return Config(
        ignore_paths=data.get("ignore_paths", []),
        severity_gate=data.get("severity_gate", "high"),
    )
