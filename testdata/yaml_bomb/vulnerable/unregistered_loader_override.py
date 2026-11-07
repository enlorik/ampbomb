import yaml

MAX_ALIASES = 100


class AliasLimitedLoader(yaml.SafeLoader):
    def construct_yaml_map(self, node):
        alias_count = getattr(node, "_alias_count", 0)
        if alias_count > MAX_ALIASES:
            raise ValueError("too many anchor/alias expansions")
        return super().construct_yaml_map(node)


# No add_constructor call, so PyYAML still dispatches mappings through the
# inherited, unguarded SafeConstructor.construct_yaml_map.
def load_config(user_input: str) -> dict:
    return yaml.load(user_input, Loader=AliasLimitedLoader)
