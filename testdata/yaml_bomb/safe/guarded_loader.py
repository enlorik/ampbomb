import yaml

MAX_ALIASES = 100


class AliasLimitedLoader(yaml.SafeLoader):
    # compose_node runs before construction and sees every AliasEvent, so
    # it's the only place a real running alias count can be produced -
    # nothing in PyYAML ever populates node._alias_count on its own.
    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            self._alias_count = getattr(self, "_alias_count", 0) + 1
        node = super().compose_node(parent, index)
        node._alias_count = getattr(self, "_alias_count", 0)
        return node

    def construct_yaml_map(self, node):
        alias_count = getattr(node, "_alias_count", 0)
        if alias_count > MAX_ALIASES:
            raise ValueError("too many anchor/alias expansions")
        return super().construct_yaml_map(node)


# PyYAML looks up constructors in a class-level dict, not via normal method
# dispatch, so the override above has no effect without this re-registration.
AliasLimitedLoader.add_constructor(
    "tag:yaml.org,2002:map", AliasLimitedLoader.construct_yaml_map
)


def load_config(user_input: str) -> dict:
    return yaml.load(user_input, Loader=AliasLimitedLoader)
