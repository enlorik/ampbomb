def factory_one():
    class C:
        def walk(self):
            return self.walk()

    return C()


def factory_two():
    class C:
        def walk(self):
            return 0

    return C()
