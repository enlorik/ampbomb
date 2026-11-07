def outer_a():
    def helper(n):
        return helper(n - 1)
    return helper(5)


def outer_b():
    def helper(n, max_n=10):
        if n > max_n:
            return
        return helper(n + 1, max_n)
    return helper(0, 10)
