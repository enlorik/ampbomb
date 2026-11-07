def f(depth=0, value=0):
    if depth >= 10:
        return
    return f(depth, depth + 1)
