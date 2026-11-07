from yaml import safe_load as parse
from json import loads as parse


def parse_config(raw: str):
    # "parse" now means json.loads - the earlier yaml import no longer
    # applies to this name.
    return parse(raw)
