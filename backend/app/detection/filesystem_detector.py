"""Signature-based filesystem detection for partition and unallocated regions."""

import struct
from typing import Optional

from app.core.image_reader import DiskImageReader


def detect_filesystem_from_bytes(buf: bytes) -> Optional[str]:
    """Identify filesystem signature from a leading buffer (ideally >= 68 KiB)."""
    if len(buf) < 512:
        return None

    # BitLocker / LUKS containers (not a mounted plaintext filesystem)
    if buf[3:11] == b"-FVE-FS-":
        return "BitLocker FVE"
    if buf[0:6] == b"LUKS\xba\xbe":
        return "LUKS Container"

    # NTFS / exFAT / FAT32 / FAT16 / FAT12
    if buf[3:11] == b"NTFS    ":
        return "NTFS"
    if buf[3:11] == b"EXFAT   ":
        return "exFAT"
    if len(buf) >= 90 and buf[82:90] == b"FAT32   ":
        return "FAT32"
    if len(buf) >= 62 and buf[54:62] in (b"FAT16   ", b"FAT12   "):
        return buf[54:62].decode("ascii").strip()

    # XFS
    if buf[0:4] == b"XFSB":
        return "XFS"

    # Linux Swap (4K page size)
    if len(buf) >= 4096 and buf[4086:4096] in (b"SWAPSPACE2", b"SWAP-SPACE"):
        return "Linux Swap"

    # ext2 / ext3 / ext4 superblock at offset 1024 (magic 0xEF53 at +0x38 = 1080)
    if len(buf) >= 1200 and buf[1080:1082] == b"\x53\xef":
        # s_feature_compat (0x5C), s_feature_incompat (0x60), s_feature_ro_compat (0x64)
        compat = struct.unpack("<I", buf[1024 + 0x5C : 1024 + 0x60])[0]
        incompat = struct.unpack("<I", buf[1024 + 0x60 : 1024 + 0x64])[0]
        ro_compat = struct.unpack("<I", buf[1024 + 0x64 : 1024 + 0x68])[0]
        has_journal = bool(compat & 0x0004)
        has_ext4_features = bool(incompat & 0x0040) or bool(ro_compat & 0x0008)
        if has_ext4_features:
            return "ext4"
        if has_journal:
            return "ext3"
        return "ext2"

    # Btrfs superblock at offset 0x10000 (65536), magic "_BHRfS_M" at 0x10040
    if len(buf) >= 0x10048 and buf[0x10040:0x10048] == b"_BHRfS_M":
        return "Btrfs"

    return None


def detect_filesystem(reader: DiskImageReader, start_lba: int, size_bytes: int) -> str:
    """Read up to 68 KiB at partition start and identify filesystem signature."""
    read_len = min(size_bytes, 70 * 1024)
    if read_len < 512:
        return "Unknown"
    buf = reader.read_bytes(start_lba * reader.sector_size, read_len)
    fs = detect_filesystem_from_bytes(buf)
    return fs or "Unknown"
