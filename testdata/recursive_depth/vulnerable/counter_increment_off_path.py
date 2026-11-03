def f(n, flag):
    if n >= 10:
        return
    if flag:
        n += 1
    return f(n, flag)
