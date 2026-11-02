import zstandard


def decompress_stream(sock):
    dctx = zstandard.ZstdDecompressor(max_window_size=1 << 27)
    decompressor = dctx.decompressobj()
    result = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        result += decompressor.decompress(chunk)
    return result
