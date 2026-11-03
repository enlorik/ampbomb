def outer(n):
    def inner(n):
        return outer(n)

    return inner(n)
