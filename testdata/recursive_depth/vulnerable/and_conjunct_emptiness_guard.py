def f(items, flag=False):
    if len(items) == 0 and flag:
        return None
    return f(items[1:], flag)
