import yaml


class LooksGuardedLoader(yaml.SafeLoader):
    def construct_yaml_map(self, node):
        # alias/anchor handling TODO, not actually implemented
        if node.tag == "unrelated":
            pass
        return super().construct_yaml_map(node)


def load_config(raw: str) -> dict:
    return yaml.load(raw, Loader=LooksGuardedLoader)
