import pickle


def load(path: str):
    with open(path, "rb") as fh:
        return pickle.load(fh)
