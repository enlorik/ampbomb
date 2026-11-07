import json

from yaml import safe_load


def parse_with_json(safe_load, raw):
    # The parameter name shadows the module-level `safe_load` import within
    # this function's scope - this call never touches yaml.
    return safe_load(raw)


def parse_config(raw: str):
    return parse_with_json(json.loads, raw)
