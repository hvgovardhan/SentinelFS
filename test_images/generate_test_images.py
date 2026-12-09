"""Generate synthetic, controlled forensic disk images for SentinelFS testing.

All generated images are purely synthetic and contain zero real or private data.
"""

import struct
import uuid
import zlib
from pathlib import Path

SECTOR_SIZE = 512


def _write_mbr(
    buf: bytearray,
    entries: list[tuple[int, int, int, int]],
    valid_sig: bool = True,
) -> None:
    """Write up to 4 MBR partition entries: (boot_ind, ptype, start_lba, sectors)."""
    for idx, (boot, ptype, start_lba, sectors) in enumerate(entries[:4]):
        offset = 446 + idx * 16
        struct.pack_into("<BBBBBBBBII", buf, offset, boot, 0, 0, 0, ptype, 0, 0, 0, start_lba, sectors)
    if valid_sig:
        buf[510:512] = b"\x55\xaa"


def _write_ntfs_vbr(buf: bytearray, lba: int) -> None:
    off = lba * SECTOR_SIZE
    buf[off + 3 : off + 11] = b"NTFS    "
    buf[off + 510 : off + 512] = b"\x55\xaa"


def _write_fat32_vbr(buf: bytearray, lba: int) -> None:
    off = lba * SECTOR_SIZE
    buf[off + 82 : off + 90] = b"FAT32   "
    buf[off + 510 : off + 512] = b"\x55\xaa"


def _write_ext4_sb(buf: bytearray, lba: int) -> None:
    off = lba * SECTOR_SIZE + 1024
    struct.pack_into("<H", buf, off + 0x38, 0xEF53)
    struct.pack_into("<I", buf, off + 0x5C, 0x0004)  # has_journal
    struct.pack_into("<I", buf, off + 0x60, 0x0040)  # extents (ext4)


def _write_bitlocker_vbr(buf: bytearray, lba: int) -> None:
    off = lba * SECTOR_SIZE
    buf[off + 3 : off + 11] = b"-FVE-FS-"
    buf[off + 510 : off + 512] = b"\x55\xaa"


def _write_luks1_header(buf: bytearray, lba: int) -> None:
    off = lba * SECTOR_SIZE
    buf[off : off + 6] = b"LUKS\xba\xbe"
    struct.pack_into(">H", buf, off + 6, 1)
    buf[off + 8 : off + 11] = b"aes"
    buf[off + 40 : off + 49] = b"xts-plain"
    buf[off + 72 : off + 78] = b"sha256"


def create_mbr_multi_image(out_dir: Path) -> Path:
    """Create a 12 MiB MBR disk image with NTFS, ext4, unallocated gap, and remnant."""
    total_sectors = 24576  # 12 MiB
    buf = bytearray(total_sectors * SECTOR_SIZE)
    _write_mbr(
        buf,
        [
            (0x80, 0x07, 2048, 6144),   # P1: NTFS (3 MiB)
            (0x00, 0x83, 8192, 6144),   # P2: Linux ext4 (3 MiB)
            # LBA 14336..24575 = 5 MiB unallocated gap with a deleted FAT32 remnant at LBA 16384
        ],
    )
    _write_ntfs_vbr(buf, 2048)
    _write_ext4_sb(buf, 8192)
    _write_fat32_vbr(buf, 16384)
    path = out_dir / "mbr_multi_with_remnant.img"
    path.write_bytes(buf)
    return path


def create_gpt_encrypted_image(out_dir: Path, corrupt_crc: bool = False) -> Path:
    """Create a 12 MiB GPT disk image with EFI, BitLocker, LUKS1, and Unknown partitions."""
    total_sectors = 24576  # 12 MiB
    buf = bytearray(total_sectors * SECTOR_SIZE)

    # Protective MBR
    _write_mbr(buf, [(0x00, 0xEE, 1, total_sectors - 1)])

    # Build 128 GPT entries (128 bytes each = 16384 bytes = 32 sectors at LBA 2..33)
    entries_buf = bytearray(128 * 128)
    specs = [
        ("C12A7328-F81F-11D2-BA4B-00A0C93EC93B", 2048, 4095, "EFI System"),
        ("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", 4096, 10239, "BitLocker Data"),
        ("CA7D7CCB-63ED-4C53-861C-1742536059CC", 10240, 16383, "Linux LUKS"),
        ("12345678-1234-1234-1234-123456789ABC", 16384, 20479, "Custom Unknown"),
    ]
    for idx, (tguid, start_lba, end_lba, name) in enumerate(specs):
        off = idx * 128
        entries_buf[off : off + 16] = uuid.UUID(tguid).bytes_le
        entries_buf[off + 16 : off + 32] = uuid.uuid4().bytes_le
        struct.pack_into("<QQQ", entries_buf, off + 32, start_lba, end_lba, 0)
        encoded_name = name.encode("utf-16-le")[:72]
        entries_buf[off + 56 : off + 56 + len(encoded_name)] = encoded_name

    entries_crc = zlib.crc32(entries_buf) & 0xFFFFFFFF
    buf[2 * SECTOR_SIZE : 2 * SECTOR_SIZE + len(entries_buf)] = entries_buf

    # GPT Header at LBA 1
    hdr = bytearray(92)
    struct.pack_into(
        "<8sIIIIQQQQ16sQIII",
        hdr,
        0,
        b"EFI PART",
        0x00010000,
        92,
        0,
        0,
        1,
        total_sectors - 1,
        34,
        total_sectors - 34,
        uuid.uuid4().bytes_le,
        2,
        128,
        128,
        entries_crc,
    )
    hdr_crc = zlib.crc32(hdr) & 0xFFFFFFFF
    if corrupt_crc:
        hdr_crc ^= 0xDEADBEEF
    struct.pack_into("<I", hdr, 16, hdr_crc)
    buf[SECTOR_SIZE : SECTOR_SIZE + 92] = hdr

    # Populate partition headers
    _write_fat32_vbr(buf, 2048)
    _write_bitlocker_vbr(buf, 4096)
    _write_luks1_header(buf, 10240)

    filename = "gpt_corrupted_crc.dd" if corrupt_crc else "gpt_encrypted_and_unknown.dd"
    path = out_dir / filename
    path.write_bytes(buf)
    return path


def create_overlapping_anomaly_image(out_dir: Path) -> Path:
    """Create a 4 MiB MBR image with overlapping partitions and a type/FS mismatch."""
    total_sectors = 8192
    buf = bytearray(total_sectors * SECTOR_SIZE)
    _write_mbr(
        buf,
        [
            (0x80, 0x07, 2048, 4096),  # P1: LBA 2048..6143, declared NTFS, actually ext4!
            (0x00, 0x83, 4096, 3072),  # P2: LBA 4096..7167 (overlaps P1!)
        ],
    )
    _write_ext4_sb(buf, 2048)
    _write_ext4_sb(buf, 4096)
    path = out_dir / "mbr_overlapping_mismatch.img"
    path.write_bytes(buf)
    return path


def create_corrupt_no_sig_image(out_dir: Path) -> Path:
    """Create a 1 MiB image with no valid MBR/GPT signature."""
    buf = bytearray(2048 * SECTOR_SIZE)
    path = out_dir / "corrupted_no_table.img"
    path.write_bytes(buf)
    return path


def create_high_severity_image(out_dir: Path) -> Path:
    """Create a 6 MiB MBR image guaranteed to trigger multiple HIGH severity findings."""
    total_sectors = 12288  # 6 MiB
    buf = bytearray(total_sectors * SECTOR_SIZE)
    _write_mbr(
        buf,
        [
            (0x80, 0x07, 2048, 4096),   # P1: LBA 2048..6143 (NTFS, actually BitLocker)
            (0x00, 0x83, 4096, 4096),   # P2: LBA 4096..8191 (Overlaps P1 -> HIGH!)
            (0x00, 0x99, 8192, 8192),   # P3: LBA 8192..16383 (Exceeds disk bounds 12288 -> HIGH! + Unknown type -> MEDIUM!)
        ],
    )
    _write_bitlocker_vbr(buf, 2048)
    _write_ext4_sb(buf, 4096)
    path = out_dir / "high_severity_anomalies.img"
    path.write_bytes(buf)
    return path


def generate_all(out_dir: Path | None = None) -> list[Path]:
    target = out_dir or Path(__file__).resolve().parent
    target.mkdir(parents=True, exist_ok=True)
    return [
        create_mbr_multi_image(target),
        create_gpt_encrypted_image(target, corrupt_crc=False),
        create_gpt_encrypted_image(target, corrupt_crc=True),
        create_overlapping_anomaly_image(target),
        create_corrupt_no_sig_image(target),
        create_high_severity_image(target),
    ]


if __name__ == "__main__":
    created = generate_all()
    for p in created:
        print(f"Generated: {p} ({p.stat().st_size} bytes)")
