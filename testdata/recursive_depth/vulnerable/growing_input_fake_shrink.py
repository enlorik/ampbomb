def f(items):
    if not items:
        return None
    return f(items + [1])
