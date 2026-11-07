from brotli import Decompressor


def decompress_stream(response):
    decompressor = Decompressor()
    result = b""
    for chunk in response.iter_content(chunk_size=8192):
        result += decompressor.process(chunk)
    return result
