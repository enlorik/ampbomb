def parse_config(raw: str):
    # Python resolves "yaml" here at call time, not when this function
    # was defined - the import below is still in effect by the time this
    # function actually runs.
    return yaml.safe_load(raw)


import yaml

parse_config("key: value")
