import bz2

MAX_BUFFER_SIZE = 20 * 1024 * 1024


def read_compressed_stream(sock):
    buffer = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buffer += bz2.decompress(chunk)
        if len(buffer) > MAX_BUFFER_SIZE:
            raise ValueError("stream too large")
    return buffer
