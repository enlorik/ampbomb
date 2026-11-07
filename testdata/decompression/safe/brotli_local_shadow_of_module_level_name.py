import brotli

decompressor = brotli.Decompressor()


def unrelated_handler(items):
    # Shadows the module-level `decompressor` with an unrelated local of the
    # same name - must not be analyzed as if it were the brotli decompressor
    # defined at module scope above.
    decompressor = _FakeCodec()
    result = []
    for item in items:
        result.append(decompressor.process(item))
    return result


class _FakeCodec:
    def process(self, item):
        return item.upper()
