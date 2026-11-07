def f(n, max_n=10):
    if n < 0:
        return
    elif n < max_n:
        f(n + 1, max_n)
