import re

# A repeated group is just as vulnerable written with a brace quantifier
# ((a+){2,}) as with +/* ((a+)+) - both repeat a sub-pattern that can itself
# match the empty string or backtrack internally an unbounded number of
# times.
_REPEAT = r'(?:[+*]|\{\d+,?\d*\})'

# Structural shapes that commonly cause catastrophic backtracking. This is a
# cheap pre-filter only: a match here means "maybe vulnerable", never
# "confirmed" — confirmation comes from automata.py or timing.py.
SUSPICIOUS_RE = re.compile(
    rf'\([^)]*[+*][^)]*\){_REPEAT}'   # (a+)+ / (a*)* / (a+){{2,}} style
    rf'|\([^)]*\|[^)]*\){_REPEAT}'    # (a|b)+ / (a|b){{2,}} style
    rf'|\(\.[*+]\){_REPEAT}'          # (.*)+ / (.*){{2,}} style
    r'|\[[^\]]+\][+*]\s*[+*]'        # [abc]++ style
    r'|\.[*+][^|)]{0,5}\.[*+]'       # .*.* style
)


def is_suspicious(pattern: str) -> bool:
    return bool(SUSPICIOUS_RE.search(pattern))
