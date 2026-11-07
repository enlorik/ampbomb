from yaml import safe_load


def parse(raw: str) -> dict:
    return safe_load(raw)
