def bar(x, depth=0, max_depth=1000):
    if depth > max_depth:
        return x
    else:
        return bar(x, depth + 1, max_depth)
