def parse_expression(tokens):
    if tokens and tokens[0] == "(":
        return parse_expression(tokens[1:])
    return tokens
