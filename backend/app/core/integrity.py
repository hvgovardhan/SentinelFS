"""Cryptographic integrity hashing and verification for forensic evidence."""

import hashlib
from pathlib import Path
from typing import Tuple

from app.config import settings


def compute_sha256(file_path: Path, chunk_size: int = settings.HASH_CHUNK_SIZE) -> str:
    """Compute SHA-256 hex digest using streaming chunks to bound memory usage."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as fp:
        while True:
            chunk = fp.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_integrity(file_path: Path, expected_sha256: str) -> Tuple[str, str]:
    """Recalculate SHA-256 and compare against the expected pre-analysis digest.

    Returns:
        Tuple of (status, actual_sha256) where status is 'VERIFIED' or 'VERIFICATION FAILED'.
    """
    actual_sha256 = compute_sha256(file_path)
    if actual_sha256.lower() == expected_sha256.lower():
        return "VERIFIED", actual_sha256
    return "VERIFICATION FAILED", actual_sha256
