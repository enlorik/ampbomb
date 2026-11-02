def walk(depth, max_depth=1000):
    if not (depth < max_depth):
        return
    walk(depth - 1, max_depth)
