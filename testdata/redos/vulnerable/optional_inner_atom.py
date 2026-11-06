import re


def is_valid_padded_code(value: str) -> bool:
    pattern = re.compile(r"^(a?){100}a{100}$")
    return bool(pattern.match(value))
