def f(n=0, flag=False, other_flag=False):
    if n >= 10:
        if flag:
            return
        elif other_flag:
            return
    return f(n + 1, flag, other_flag)
