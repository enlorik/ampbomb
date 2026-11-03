def f(items, other):
    for x in other:
        if not items:
            return
    return f(items[1:], other)
