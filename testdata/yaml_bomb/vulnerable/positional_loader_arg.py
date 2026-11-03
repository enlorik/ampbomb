import yaml


class UnguardedLoader(yaml.SafeLoader):
    pass


def load_config(user_input: str) -> dict:
    return yaml.load(user_input, UnguardedLoader)
