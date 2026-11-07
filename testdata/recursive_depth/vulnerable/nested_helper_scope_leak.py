def outer(n):
    def helper(depth):
        if depth > 10:
            return 0
        depth += 1
        return helper(depth)
    return outer(n)
