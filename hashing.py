import hashlib
from pathlib import Path
from typing import Tuple, Dict, Any

CHUNK_SIZE = 64 * 1024  # 64 KB chunks for memory efficiency

def calculate_hashes(file_path: Path) -> Tuple[str, str, str]:
    """
    Computes SHA-256, SHA-1, and MD5 hashes of a file using buffered streaming.
    Ensures strict cryptographic integrity tracking without high memory consumption.
    """
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()

    with open(file_path, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            sha256.update(chunk)
            sha1.update(chunk)
            md5.update(chunk)

    return sha256.hexdigest(), sha1.hexdigest(), md5.hexdigest()

def verify_file_integrity(file_path: Path, expected_sha256: str) -> bool:
    """
    Verifies that a file's current SHA-256 matches its recorded manifest checksum.
    Returns True if intact, False if modified or tampered with.
    """
    if not file_path.exists():
        return False
    current_sha256, _, _ = calculate_hashes(file_path)
    return current_sha256.lower() == expected_sha256.lower()

def create_evidence_manifest(file_path: Path, filename: str) -> Dict[str, Any]:
    """
    Creates an initial integrity manifest for an evidence file.
    """
    sha256, sha1, md5 = calculate_hashes(file_path)
    size = file_path.stat().st_size
    return {
        "filename": filename,
        "sha256": sha256,
        "sha1": sha1,
        "md5": md5,
        "file_size_bytes": size,
        "is_intact": True,
    }
