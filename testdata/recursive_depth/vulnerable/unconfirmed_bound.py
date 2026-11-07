def walk(node, depth, limit):
    if depth > limit:
        return None
    return walk(node.child, depth + 1, limit)
