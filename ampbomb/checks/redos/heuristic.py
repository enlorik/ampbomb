import re

# Structural shapes that commonly cause catastrophic backtracking. This is a
# cheap pre-filter only: a match here means "maybe vulnerable", never
# "confirmed" — confirmation comes from automata.py or timing.py.
SUSPICIOUS_RE = re.compile(
    r'\([^)]*[+*][^)]*\)[+*]'        # (a+)+ / (a*)* / (a*)+ style
    r'|\([^)]*\|[^)]*\)[+*]'         # (a|b)+ style
    r'|\(\.[*+]\)[+*]'               # (.*)+ style
    r'|\[[^\]]+\][+*]\s*[+*]'        # [abc]++ style
    r'|\.[*+][^|)]{0,5}\.[*+]'       # .*.* style
)


def is_suspicious(pattern: str) -> bool:
    return bool(SUSPICIOUS_RE.search(pattern))
