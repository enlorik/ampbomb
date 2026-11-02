def g(n, items):
    for item in items:
        if item > 5:
            return
    return g(n - 1, items)
