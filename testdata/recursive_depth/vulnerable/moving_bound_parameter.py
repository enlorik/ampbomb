def f(n=0, limit=10):
    if n >= limit:
        return
    return f(n + 1, limit + 1)
