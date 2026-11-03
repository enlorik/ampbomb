import yaml


def parse_config(get_parser, raw):
    with get_parser() as yaml:
        # This "yaml" is the context manager's bound variable, not the
        # imported module.
        return yaml.safe_load(raw)
