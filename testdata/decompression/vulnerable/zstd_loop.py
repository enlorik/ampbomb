import zstandard


def decompress_stream(sock):
    dctx = zstandard.ZstdDecompressor()
    decompressor = dctx.decompressobj()
    result = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        result += decompressor.decompress(chunk)
    return result
