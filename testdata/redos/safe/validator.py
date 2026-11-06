import re


def is_valid_code(value: str) -> bool:
    pattern = re.compile(r"^a{1,50}$")
    return bool(pattern.match(value))
