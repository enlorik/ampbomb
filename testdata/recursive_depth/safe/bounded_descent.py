def parse_expression(tokens, depth=0, max_depth=1000):
    if depth > max_depth:
        raise RecursionError("expression nested too deeply")
    if tokens and tokens[0] == "(":
        return parse_expression(tokens[1:], depth + 1, max_depth)
    return tokens
