import gzip


def handle_upload(response):
    chunks = []
    for chunk in response.iter_content(chunk_size=4096):
        chunks.append(gzip.decompress(chunk))
    return b"".join(chunks)
