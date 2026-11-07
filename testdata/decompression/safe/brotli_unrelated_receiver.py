import brotli  # imported for an unrelated feature flag check elsewhere


class Pipeline:
    def process(self, item):
        return item.upper()


def run(items):
    pipeline = Pipeline()
    result = []
    for item in items:
        result.append(pipeline.process(item))
    return result
