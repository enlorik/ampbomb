class A:
    def handle(self, x):
        if x is None:
            return None
        return self.handle(x.next)


class B:
    def handle(self, x):
        return x * 2
