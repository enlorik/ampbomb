import io
import zipfile


def extract_all_from_stream(archive_stream):
    for archive_bytes in archive_stream.read_chunks():
        zf = zipfile.ZipFile(io.BytesIO(archive_bytes))
        zf.extractall("/tmp/extracted")
