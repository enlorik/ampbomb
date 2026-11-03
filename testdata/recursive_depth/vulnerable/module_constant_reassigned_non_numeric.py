LIMIT = 10
LIMIT = float("inf")


def f(n=0):
    if n >= LIMIT:
        return
    return f(n + 1)
