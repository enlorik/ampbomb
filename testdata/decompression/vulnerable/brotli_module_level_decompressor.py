import brotli

decompressor = brotli.Decompressor()


def decompress_stream(sock):
    result = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        result += decompressor.process(chunk)
    return result
