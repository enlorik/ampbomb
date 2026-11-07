def a(n=5):
    if n >= 10:
        return
    return b(n + 1)


def b(n=5):
    if n <= 0:
        return
    return a(n - 1)
