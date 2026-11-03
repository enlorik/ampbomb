def f(items, other=None):
    if not items:
        return
    return f(items, items[1:])
