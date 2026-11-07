def f(n, m, max_n=10, max_m=10):
    if n < max_n or m < max_m:
        return f(n + 1, m + 1, max_n, max_m)
