import yaml

MAX_ALIASES = 100


class SafeLoader(yaml.SafeLoader):
    # Shares its final name with yaml.SafeLoader, but this is a different,
    # genuinely guarded class - it must not be confused with a call that
    # explicitly selects the real built-in via the qualified yaml.SafeLoader.
    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            self._alias_count = getattr(self, "_alias_count", 0) + 1
            if self._alias_count > MAX_ALIASES:
                raise ValueError("too many anchor/alias expansions")
        return super().compose_node(parent, index)


def load_config(user_input: str) -> dict:
    return yaml.load(user_input, Loader=yaml.SafeLoader)
