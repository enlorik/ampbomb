import yaml


def parse_config(raw, strict):
    if strict:
        return yaml.safe_load(raw)
    return None
