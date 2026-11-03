import yaml as y


def load_config(user_input: str) -> dict:
    return y.safe_load(user_input)
