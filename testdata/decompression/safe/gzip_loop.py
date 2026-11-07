import gzip

MAX_DECOMPRESSED_SIZE = 50 * 1024 * 1024


def handle_upload(response):
    total = 0
    chunks = []
    for chunk in response.iter_content(chunk_size=4096):
        data = gzip.decompress(chunk)
        total += len(data)
        if total > MAX_DECOMPRESSED_SIZE:
            raise ValueError("decompressed payload too large")
        chunks.append(data)
    return b"".join(chunks)
