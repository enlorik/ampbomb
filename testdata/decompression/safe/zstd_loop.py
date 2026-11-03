import zstandard

MAX_OUTPUT_SIZE = 64 * 1024 * 1024


def decompress_stream(sock):
    # max_window_size bounds decoder memory, not output size - it's kept
    # here for its own sake, but the running-size check below is what
    # actually makes this safe.
    dctx = zstandard.ZstdDecompressor(max_window_size=1 << 27)
    decompressor = dctx.decompressobj()
    total = 0
    result = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data = decompressor.decompress(chunk)
        total += len(data)
        if total > MAX_OUTPUT_SIZE:
            break
        result += data
    return result
