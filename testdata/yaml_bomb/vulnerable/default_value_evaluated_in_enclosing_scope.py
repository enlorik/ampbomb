import yaml


def parse_config(raw, yaml=yaml.safe_load(raw)):
    # The default expression runs at definition time in the enclosing
    # scope, where `yaml` is still the imported module - the parameter of
    # the same name only shadows it inside this function's body.
    return yaml
