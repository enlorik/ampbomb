import brotli

MAX_RETRIES = 3


def decompress_stream(response):
    decompressor = brotli.Decompressor()
    result = b""
    retries = 0
    for chunk in response.iter_content(chunk_size=8192):
        if retries > MAX_RETRIES:
            retries += 1
        if not chunk:
            break
        result += decompressor.process(chunk)
    return result
