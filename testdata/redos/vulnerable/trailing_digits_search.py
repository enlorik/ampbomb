import re


def ends_with_run_of_digits(value: str) -> bool:
    return bool(re.search(r"\d+$", value))
