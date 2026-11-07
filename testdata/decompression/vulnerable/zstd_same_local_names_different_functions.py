import zstandard

MAX_OUTPUT_SIZE = 64 * 1024 * 1024


def safe_handler(sock):
    dctx = zstandard.ZstdDecompressor()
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


def unsafe_handler(sock):
    # Reuses the exact same local names as safe_handler above, but has no
    # running-size guard of its own - must still be flagged regardless of
    # how the other function's identically-named locals are guarded.
    dctx = zstandard.ZstdDecompressor()
    decompressor = dctx.decompressobj()
    result = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        result += decompressor.decompress(chunk)
    return result
