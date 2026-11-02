def f(n, max_n=10):
    if n > max_n:
        if False:
            return
    n = n + 1
    return f(n, max_n)
