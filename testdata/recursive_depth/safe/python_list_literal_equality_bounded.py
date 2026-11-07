def f(items):
    if items == []:
        return
    return f(items[1:])
