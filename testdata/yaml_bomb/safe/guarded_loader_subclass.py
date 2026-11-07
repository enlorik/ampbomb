import yaml

MAX_ALIASES = 100


class AliasLimitedLoader(yaml.SafeLoader):
    def construct_yaml_map(self, node):
        alias_count = getattr(node, "_alias_count", 0)
        if alias_count > MAX_ALIASES:
            raise ValueError("too many anchor/alias expansions")
        return super().construct_yaml_map(node)


AliasLimitedLoader.add_constructor(
    "tag:yaml.org,2002:map", AliasLimitedLoader.construct_yaml_map
)


class ApplicationLoader(AliasLimitedLoader):
    pass


def load_config(user_input: str) -> dict:
    return yaml.load(user_input, Loader=ApplicationLoader)
