import yaml

MAX_ALIASES = 10


class AliasLimitedLoader(yaml.SafeLoader):
    def construct_yaml_map(self, node):
        alias_count = getattr(node, "_alias_count", 0)
        if alias_count > MAX_ALIASES:
            raise ValueError("too many anchor/alias expansions")
        return super().construct_yaml_map(node)


AliasLimitedLoader.add_constructor(
    "tag:yaml.org,2002:map", AliasLimitedLoader.construct_yaml_map
)


def load_trusted_config(raw: str) -> dict:
    return yaml.load(raw, Loader=AliasLimitedLoader)


def load_untrusted_config(raw: str) -> dict:
    return yaml.safe_load(raw)
