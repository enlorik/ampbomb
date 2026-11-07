def a(n=0, other=0):
    if n >= 10:
        return
    return b(n + 1, 0)


def b(other=0, n=0):
    if n >= 10:
        return
    return a(0, n + 1)
