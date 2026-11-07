import yaml


def load_config(user_input: str) -> dict:
    return yaml.safe_load(user_input)
