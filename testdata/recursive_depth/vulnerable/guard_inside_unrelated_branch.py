def f(n, flag):
    if flag:
        if n <= 0:
            return
    return f(n - 1, flag)
