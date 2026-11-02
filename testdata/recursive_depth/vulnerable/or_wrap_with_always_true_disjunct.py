def f(n, max_n=10, always_true=True):
    if n < max_n or always_true:
        return f(n + 1, max_n, always_true)
