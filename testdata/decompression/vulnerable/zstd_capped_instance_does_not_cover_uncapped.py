import zstandard


def decompress_both(bounded_sock, unbounded_sock):
    bounded = zstandard.ZstdDecompressor(max_window_size=1024).decompressobj()
    unbounded = zstandard.ZstdDecompressor().decompressobj()

    while True:
        chunk = bounded_sock.recv(4096)
        if not chunk:
            break
        bounded.decompress(chunk)

    result = b""
    while True:
        chunk = unbounded_sock.recv(4096)
        if not chunk:
            break
        result += unbounded.decompress(chunk)
    return result
