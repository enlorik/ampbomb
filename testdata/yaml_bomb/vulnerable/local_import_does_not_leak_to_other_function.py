def parse_yaml_config(raw: str):
    from yaml import safe_load as parse

    return parse(raw)


def parse_json_config(parse, raw: str):
    # "parse" here is just this function's own parameter - it has nothing
    # to do with the unrelated local yaml import above in a sibling
    # function, even though both bind the same name.
    return parse(raw)
