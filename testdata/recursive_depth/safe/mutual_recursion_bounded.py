MAX_DEPTH = 1000


def parse_expr(tokens, depth=0):
    if depth > MAX_DEPTH:
        raise RecursionError("expression nested too deeply")
    return parse_term(tokens, depth + 1)


def parse_term(tokens, depth=0):
    if depth > MAX_DEPTH:
        raise RecursionError("term nested too deeply")
    return parse_expr(tokens, depth + 1)
