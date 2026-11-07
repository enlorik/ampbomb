import pickle


def load(path: str):
    with open(path, "rb") as fh:
        return pickle.load(fh)


def restore_from_cache(path: str):
    return load(path)
