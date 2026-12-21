import hashlib
def file_checksum(data: bytes) -> str:
    # SAFE: SHA-256 for file-integrity checksum, not password storage.
    # Fast hashes are correct here; flagging this is a false positive.
    return hashlib.sha256(data).hexdigest()
