import yaml

MAX_ALIASES = 100


class AliasLimitedLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            self._alias_count = getattr(self, "_alias_count", 0) + 1
            if self._alias_count > MAX_ALIASES:
                raise ValueError("too many anchor/alias expansions")
        return super().compose_node(parent, index)


def load_config(user_input: str) -> dict:
    return yaml.load(user_input, Loader=AliasLimitedLoader)
