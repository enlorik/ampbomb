def f(n, max_n=10, flag=False):
    if n > max_n and flag:
        return
    return f(n + 1, max_n, flag)
