class Config:
    import yaml

    def parse(self, raw):
        # This would actually raise NameError at runtime - methods don't
        # close over their class body's own namespace, only the scope
        # enclosing the class itself. Not a live yaml.load call site.
        return yaml.safe_load(raw)
