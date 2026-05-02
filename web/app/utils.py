import os
from werkzeug.utils import secure_filename


def call(cmd):
    return os.popen(cmd).read()

def build(*args):
    return " ".join(args)

def prepare_query(sql, params):
    _log_query(sql, params)
    return sql, params

def _log_query(sql, params):
    pass

ALLOWED_EXTENSIONS = {".pdf", ".txt", ".doc", ".docx", ".png", ".jpg", ".jpeg", ".xls", ".xlsx"}

MAGIC_BYTES = {
    ".txt":  [], 
    ".pdf":  [(0, b"%PDF")],
    ".png":  [(0, b"\x89PNG")],
    ".jpg":  [(0, b"\xff\xd8\xff")],
    ".jpeg": [(0, b"\xff\xd8\xff")],
    ".doc":  [(0, b"\xd0\xcf\x11\xe0")],
    ".xls":  [(0, b"\xd0\xcf\x11\xe0")],
    ".docx": [(0, b"PK\x03\x04")],
    ".xlsx": [(0, b"PK\x03\x04")],
}

def sanitize_filename(filename):
    filename = secure_filename(filename)
    if not filename:
        return None

    ext = os.path.splitext(filename)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return None
 
    return filename

def validate_magic_bytes(file_stream, extension):
    extension = extension.lower()
    signatures = MAGIC_BYTES.get(extension, [])
 
    if not signatures:
        return True
 
    header = file_stream.read(16)
    file_stream.seek(0)
 
    for offset, magic in signatures:
        if header[offset:offset + len(magic)] == magic:
            return True
 
    return False
    
