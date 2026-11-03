LIMIT = 10


def f(n=0):
    LIMIT = n + 10
    if n >= LIMIT:
        return
    return f(n + 1)
