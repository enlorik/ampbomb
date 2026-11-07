import brotli

MAX_OUTPUT_SIZE = 64 * 1024 * 1024


def decompress_stream(response):
    decompressor = brotli.Decompressor()
    total = 0
    result = b""
    for chunk in response.iter_content(chunk_size=8192):
        data = decompressor.process(chunk)
        total += len(data)
        if total > MAX_OUTPUT_SIZE:
            raise ValueError("decompressed output exceeds the size cap")
        result += data
    return result
