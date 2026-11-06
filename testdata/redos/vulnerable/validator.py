import re


def is_valid_email_ish(value: str) -> bool:
    pattern = re.compile(r"^([a-zA-Z0-9]+)+@")
    return bool(pattern.match(value))
