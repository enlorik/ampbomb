import yaml

parsers = [yaml]  # some list of parser-like objects, unrelated to this import


def parse_with_each(raw):
    for yaml in parsers:
        # This "yaml" is the loop variable, not the imported module.
        yaml.safe_load(raw)
