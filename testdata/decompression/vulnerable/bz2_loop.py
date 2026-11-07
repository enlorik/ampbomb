import bz2


def read_compressed_stream(sock):
    buffer = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buffer += bz2.decompress(chunk)
    return buffer
