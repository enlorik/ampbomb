import zstandard

MAX_OUTPUT_SIZE = 32 * 1024 * 1024


def decompress_stream(sock):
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
