import zstandard


def decompress_stream(sock):
    # max_window_size only bounds decoder memory for the sliding window, not
    # the total decompressed output - this is NOT a substitute for a
    # running-size check.
    dctx = zstandard.ZstdDecompressor(max_window_size=1 << 27)
    decompressor = dctx.decompressobj()
    result = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        result += decompressor.decompress(chunk)
    return result
