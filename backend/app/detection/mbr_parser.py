"""Master Boot Record (MBR) partition table parser using Python struct."""

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from app.core.image_reader import DiskImageReader

MBR_SIGNATURE = b"\x55\xaa"

MBR_TYPE_NAMES: Dict[int, str] = {
    0x00: "Empty",
    0x01: "FAT12",
    0x04: "FAT16 (<32MB)",
    0x05: "Extended (CHS)",
    0x06: "FAT16B",
    0x07: "NTFS / exFAT / HPFS",
    0x0B: "FAT32 (CHS)",
    0x0C: "FAT32 (LBA)",
    0x0E: "FAT16B (LBA)",
    0x0F: "Extended (LBA)",
    0x11: "Hidden FAT12",
    0x14: "Hidden FAT16",
    0x17: "Hidden NTFS",
    0x1B: "Hidden FAT32",
    0x1C: "Hidden FAT32 (LBA)",
    0x27: "Windows Recovery Environment",
    0x42: "Windows Dynamic Disk",
    0x82: "Linux Swap",
    0x83: "Linux Filesystem",
    0x85: "Linux Extended",
    0x8E: "Linux LVM",
    0xA5: "FreeBSD",
    0xA6: "OpenBSD",
    0xAF: "Apple HFS/HFS+",
    0xEE: "GPT Protective MBR",
    0xEF: "EFI System Partition",
    0xFD: "Linux RAID",
}


@dataclass
class MBRPartitionEntry:
    partition_number: int
    boot_indicator: int
    is_bootable: bool
    partition_type_code: int
    partition_type_name: str
    start_lba: int
    sector_count: int
    end_lba: int
    size_bytes: int
    warnings: List[str] = field(default_factory=list)


@dataclass
class MBRParseResult:
    has_valid_signature: bool
    is_protective_mbr: bool
    disk_signature: Optional[str]
    entries: List[MBRPartitionEntry] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


def parse_mbr(reader: DiskImageReader) -> MBRParseResult:
    """Parse LBA 0 as an MBR sector without modifying the image."""
    sector0 = reader.read_sectors(0, 1)
    if len(sector0) < 512:
        return MBRParseResult(
            has_valid_signature=False,
            is_protective_mbr=False,
            disk_signature=None,
            warnings=["Image is smaller than 512 bytes; cannot read MBR."],
        )

    has_sig = sector0[510:512] == MBR_SIGNATURE
    disk_sig_bytes = sector0[440:444]
    disk_sig = disk_sig_bytes.hex().upper()
    warnings: List[str] = []

    if not has_sig:
        warnings.append("Missing standard MBR boot signature (0x55AA) at offset 510.")
        return MBRParseResult(
            has_valid_signature=False,
            is_protective_mbr=False,
            disk_signature=disk_sig,
            warnings=warnings,
        )

    entries: List[MBRPartitionEntry] = []
    is_protective = False

    for idx in range(4):
        offset = 446 + idx * 16
        raw_entry = sector0[offset : offset + 16]
        boot_ind, _sh, _ss, _sc, ptype, _eh, _es, _ec, start_lba, num_sectors = struct.unpack(
            "<BBBBBBBBII", raw_entry
        )

        if ptype == 0x00 and num_sectors == 0:
            continue

        entry_warnings: List[str] = []
        if boot_ind not in (0x00, 0x80):
            entry_warnings.append(f"Non-standard boot indicator byte: 0x{boot_ind:02X}")

        if ptype == 0xEE:
            is_protective = True

        if num_sectors == 0:
            entry_warnings.append("Partition entry has non-zero type but 0 sectors.")

        end_lba = start_lba + num_sectors - 1 if num_sectors > 0 else start_lba
        size_bytes = num_sectors * reader.sector_size

        if num_sectors > 0 and (start_lba + num_sectors) > reader.total_sectors:
            entry_warnings.append(
                f"Partition end LBA ({end_lba}) exceeds image sector count ({reader.total_sectors})."
            )

        type_name = MBR_TYPE_NAMES.get(ptype, f"Unknown (0x{ptype:02X})")
        entries.append(
            MBRPartitionEntry(
                partition_number=idx + 1,
                boot_indicator=boot_ind,
                is_bootable=(boot_ind == 0x80),
                partition_type_code=ptype,
                partition_type_name=type_name,
                start_lba=start_lba,
                sector_count=num_sectors,
                end_lba=end_lba,
                size_bytes=size_bytes,
                warnings=entry_warnings,
            )
        )

    return MBRParseResult(
        has_valid_signature=True,
        is_protective_mbr=is_protective,
        disk_signature=disk_sig,
        entries=entries,
        warnings=warnings,
    )
