class Config:
    import yaml

    def parse(self, raw, loader=yaml.safe_load(raw)):
        # The default value runs as part of the class body's own
        # sequential execution, so it really does see the class-local
        # "yaml" import above - even though the method body itself
        # (resolved separately, deferred to call time) would not.
        return loader
