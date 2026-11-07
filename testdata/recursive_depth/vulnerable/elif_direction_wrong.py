def f(n, max_n=10):
    if n > max_n:
        return
    elif n < max_n:
        f(n - 1, max_n)
