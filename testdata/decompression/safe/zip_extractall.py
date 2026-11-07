import io
import zipfile

MAX_ENTRY_SIZE = 10 * 1024 * 1024


def extract_all_from_stream(archive_stream):
    for archive_bytes in archive_stream.read_chunks():
        zf = zipfile.ZipFile(io.BytesIO(archive_bytes))
        for info in zf.infolist():
            if info.file_size > MAX_ENTRY_SIZE:
                raise ValueError("zip entry too large")
        zf.extractall("/tmp/extracted")
