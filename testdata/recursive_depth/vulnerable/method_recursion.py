class Parser:
    def parse_expression(self, tokens):
        if tokens and tokens[0] == "(":
            return self.parse_expression(tokens[1:])
        return tokens
