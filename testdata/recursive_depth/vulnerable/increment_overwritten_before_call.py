def f(n=0):
    if n >= 10:
        return
    n += 1
    n = 0
    return f(n)
