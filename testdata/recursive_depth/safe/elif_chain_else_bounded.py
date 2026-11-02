def classify(n, low=0, high=10):
    if n < low:
        return
    elif n > high:
        return
    else:
        classify(n + 1, low, high)
