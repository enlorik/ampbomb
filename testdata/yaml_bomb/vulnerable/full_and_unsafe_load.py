import yaml


def load_full(raw: str):
    return yaml.full_load(raw)


def load_unsafe(raw: str):
    return yaml.unsafe_load(raw)
