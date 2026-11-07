def binary_search(items, target):
    if not items:
        return False
    midpoint = len(items) // 2
    if items[midpoint] == target:
        return True
    if items[midpoint] < target:
        return binary_search(items[midpoint + 1 :], target)
    return binary_search(items[:midpoint], target)
