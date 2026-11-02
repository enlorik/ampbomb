from ampbomb.checks.base import Check

CHECK_REGISTRY: list[type[Check]] = []


def register_check(cls: type[Check]) -> type[Check]:
    CHECK_REGISTRY.append(cls)
    return cls


from ampbomb.checks.yaml_bomb.check import YamlBombCheck  # noqa
