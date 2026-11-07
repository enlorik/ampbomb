class Config:
    def parse(self, raw):
        return yaml.safe_load(raw)


import yaml

Config().parse("key: value")
