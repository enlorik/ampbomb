def recurse(depth, max_depth=1000):
    if depth < max_depth:
        return recurse(depth - 1, max_depth)
    return depth
