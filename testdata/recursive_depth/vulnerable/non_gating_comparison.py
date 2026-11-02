def walk(node, depth):
    is_shallow = depth < 10
    depth += 1
    return walk(node.child, depth)
