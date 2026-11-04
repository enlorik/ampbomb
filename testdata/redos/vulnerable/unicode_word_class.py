import re


def is_valid_name(value: str) -> bool:
    # Python's \w is Unicode-aware and matches non-ASCII letters like "é",
    # so this alternation overlaps with itself on any run of "é" characters
    # even though a non-Unicode-aware detector would see \w and "éé" as
    # disjoint and call it safe.
    pattern = re.compile(r"^(\w|éé)+$")
    return bool(pattern.match(value))
