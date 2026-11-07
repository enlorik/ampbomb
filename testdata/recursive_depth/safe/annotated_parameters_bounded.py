def f(n: int, limit: int = 10) -> int:
    if n >= limit:
        return n
    return f(n + 1, limit)
