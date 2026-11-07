import yaml


class LoggedLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            print("alias event seen")
        if index == 0:
            print("first child")
        return super().compose_node(parent, index)


def load_config(user_input: str) -> dict:
    return yaml.load(user_input, Loader=LoggedLoader)
