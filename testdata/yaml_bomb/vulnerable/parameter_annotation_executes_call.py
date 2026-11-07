import yaml


def parse_config(raw, value: yaml.safe_load(raw)):
    # Without `from __future__ import annotations`, this annotation
    # expression actually executes when the function is defined.
    return value
