import yaml

MAX_ALIASES = 50


class BoundedAliasLoader(yaml.SafeLoader):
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
