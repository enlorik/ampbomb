def f(items, flag):
    if flag:
        if not items:
            return
    return f(items[1:], flag)
