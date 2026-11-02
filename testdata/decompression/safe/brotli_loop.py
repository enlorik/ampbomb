import brotli


def decompress_stream(response):
    decompressor = brotli.Decompressor(
        large_window=True,  # BROTLI_DECODER_PARAM_LARGE_WINDOW
    )
    result = b""
    for chunk in response.iter_content(chunk_size=8192):
        result += decompressor.decompress(chunk)
    return result
