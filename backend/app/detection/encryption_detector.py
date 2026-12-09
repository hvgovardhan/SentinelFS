"""Signature-based encryption metadata detector (BitLocker & LUKS).

Strictly read-only metadata inspection. Never attempts decryption,
password recovery, or authentication bypass.
"""

import struct
from dataclasses import dataclass
from typing import Optional

from app.core.image_reader import DiskImageReader

BITLOCKER_SIGNATURE = b"-FVE-FS-"
LUKS_MAGIC = b"LUKS\xba\xbe"


@dataclass
class EncryptionDetectionResult:
    detected: str  # "Yes" | "No" | "Unknown"
    status_classification: str  # "Encryption metadata detected" | "Encryption metadata not detected" | "Inconclusive"
    encryption_format: Optional[str]
    signature: Optional[str]
    confidence: str  # "High" | "Medium" | "Low" | "None"
    evidence: str


def detect_encryption_metadata(
    reader: DiskImageReader,
    start_lba: int,
    partition_size_bytes: int,
    declared_type: str = "",
) -> EncryptionDetectionResult:
    """Inspect partition header bytes for recognizable BitLocker or LUKS metadata."""
    if partition_size_bytes < 512:
        return EncryptionDetectionResult(
            detected="Unknown",
            status_classification="Inconclusive",
            encryption_format=None,
            signature=None,
            confidence="Low",
            evidence="Partition is smaller than 512 bytes; header inspection inconclusive.",
        )

    offset = start_lba * reader.sector_size
    header = reader.read_bytes(offset, 4096)
    if len(header) < 512:
        return EncryptionDetectionResult(
            detected="Unknown",
            status_classification="Inconclusive",
            encryption_format=None,
            signature=None,
            confidence="Low",
            evidence="Unable to read full 512-byte partition header within image bounds.",
        )

    # 1. BitLocker Volume Boot Record signature ("-FVE-FS-" at offset 3)
    if header[3:11] == BITLOCKER_SIGNATURE:
        has_boot_sig = header[510:512] == b"\x55\xaa"
        confidence = "High" if has_boot_sig else "Medium"
        return EncryptionDetectionResult(
            detected="Yes",
            status_classification="Encryption metadata detected",
            encryption_format="BitLocker",
            signature="-FVE-FS- (offset 0x03)",
            confidence=confidence,
            evidence=(
                f"Detected BitLocker FVE signature '-FVE-FS-' at partition offset +3 bytes"
                f"{' with valid 0x55AA boot sector marker' if has_boot_sig else ''}."
            ),
        )

    # 2. LUKS header signature ("LUKS\xba\xbe" at offset 0)
    if header[0:6] == LUKS_MAGIC:
        version = struct.unpack(">H", header[6:8])[0]
        if version == 1:
            cipher = header[8:40].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            mode = header[40:72].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            hash_spec = header[72:104].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            return EncryptionDetectionResult(
                detected="Yes",
                status_classification="Encryption metadata detected",
                encryption_format="LUKS1",
                signature="LUKS\\xBA\\xBE (v1)",
                confidence="High",
                evidence=(
                    f"Detected LUKS v1 header at partition start "
                    f"(cipher={cipher or 'unknown'}, mode={mode or 'unknown'}, hash={hash_spec or 'unknown'})."
                ),
            )
        if version == 2:
            return EncryptionDetectionResult(
                detected="Yes",
                status_classification="Encryption metadata detected",
                encryption_format="LUKS2",
                signature="LUKS\\xBA\\xBE (v2)",
                confidence="High",
                evidence="Detected LUKS v2 header magic 'LUKS\\xBA\\xBE' with version=2 at partition start.",
            )
        return EncryptionDetectionResult(
            detected="Yes",
            status_classification="Encryption metadata detected",
            encryption_format=f"LUKS (v{version})",
            signature="LUKS\\xBA\\xBE",
            confidence="Medium",
            evidence=f"Detected LUKS magic bytes with non-standard version field ({version}).",
        )

    # 3. Declared as Linux LUKS in GPT/MBR, but signature missing
    if "LUKS" in declared_type.upper():
        return EncryptionDetectionResult(
            detected="Unknown",
            status_classification="Inconclusive",
            encryption_format=None,
            signature=None,
            confidence="Low",
            evidence=(
                f"Partition type is declared as '{declared_type}', "
                "but no LUKS header magic was found at partition offset 0."
            ),
        )

    return EncryptionDetectionResult(
        detected="No",
        status_classification="Encryption metadata not detected",
        encryption_format=None,
        signature=None,
        confidence="High",
        evidence="No BitLocker (-FVE-FS-) or LUKS (LUKS\\xBA\\xBE) metadata signatures found at partition header.",
    )
