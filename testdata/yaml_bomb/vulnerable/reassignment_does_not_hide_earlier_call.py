import yaml


def parse_config(raw: str):
    # The right-hand side still sees the imported module - reassigning the
    # name afterward must not retroactively hide this call.
    yaml = yaml.safe_load(raw)
    return yaml
