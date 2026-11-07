import yaml

MAX_ALIASES = 50


class BoundedAliasLoader(yaml.SafeLoader):
    # construct_yaml_map only runs for mapping nodes, so a sequence-only
    # or scalar-only alias bomb would never reach it - the real limit has
    # to be enforced here in compose_node, which runs for every node type.
    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            self._anchor_depth = getattr(self, "_anchor_depth", 0) + 1
            if self._anchor_depth > MAX_ALIASES:
                raise ValueError("alias expansion depth exceeded")
        node = super().compose_node(parent, index)
        node._anchor_depth = getattr(self, "_anchor_depth", 0)
        return node

    def construct_yaml_map(self, node):
        anchor_depth = getattr(node, "_anchor_depth", 0)
        if anchor_depth > MAX_ALIASES:
            raise ValueError("alias expansion depth exceeded")
        return super().construct_yaml_map(node)


# PyYAML looks up constructors in a class-level dict, not via normal method
# dispatch, so the override above has no effect without this re-registration.
BoundedAliasLoader.add_constructor(
    "tag:yaml.org,2002:map", BoundedAliasLoader.construct_yaml_map
)


def load_documents(stream):
    return list(yaml.load_all(stream, Loader=BoundedAliasLoader))
