"""GUID Partition Table (GPT) parser with CRC32 header and entry validation."""

import struct
import uuid
import zlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from app.core.image_reader import DiskImageReader

GPT_SIGNATURE = b"EFI PART"
MAX_SAFE_GPT_ENTRIES = 1024

GPT_TYPE_GUIDS: Dict[str, str] = {
    "C12A7328-F81F-11D2-BA4B-00A0C93EC93B": "EFI System Partition",
    "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7": "Microsoft Basic Data",
    "E3C9E316-0B5C-4DB8-817D-F92DF00215AE": "Microsoft Reserved (MSR)",
    "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC": "Windows Recovery Environment",
    "0FC63DAF-8483-4772-8E79-3D69D8477DE4": "Linux Filesystem",
    "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F": "Linux Swap",
    "CA7D7CCB-63ED-4C53-861C-1742536059CC": "Linux LUKS",
    "E6D6D379-F507-44C2-A23C-238F2A3DF928": "Linux LVM",
    "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709": "Linux Root (x86-64)",
    "933AC7E1-2EB4-4F13-B844-0E14E2AEF915": "Linux /home",
    "48465300-0000-11AA-AA11-00306543ECAC": "Apple HFS/HFS+",
    "7C3457EF-0000-11AA-AA11-00306543ECAC": "Apple APFS",
}


def _bytes_to_guid(raw: bytes) -> str:
    """Convert 16-byte mixed-endian Microsoft/UEFI GUID to uppercase string."""
    return str(uuid.UUID(bytes_le=raw)).upper()


@dataclass
class GPTPartitionEntry:
    partition_number: int
    type_guid: str
    type_name: str
    unique_guid: str
    start_lba: int
    end_lba: int
    sector_count: int
    size_bytes: int
    attributes: int
    name: str
    warnings: List[str] = field(default_factory=list)


@dataclass
class GPTParseResult:
    has_gpt: bool
    header_crc_valid: Optional[bool] = None
    entries_crc_valid: Optional[bool] = None
    disk_guid: Optional[str] = None
    first_usable_lba: Optional[int] = None
    last_usable_lba: Optional[int] = None
    entries: List[GPTPartitionEntry] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


def parse_gpt(reader: DiskImageReader, lba: int = 1) -> GPTParseResult:
    """Parse GPT header at LBA 1 and its partition entry array."""
    header_sector = reader.read_sectors(lba, 1)
    if len(header_sector) < 92 or header_sector[0:8] != GPT_SIGNATURE:
        return GPTParseResult(has_gpt=False)

    warnings: List[str] = []
    (
        _sig,
        _rev,
        header_size,
        header_crc32,
        _reserved,
        _current_lba,
        _backup_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid_raw,
        part_entry_lba,
        num_entries,
        sizeof_entry,
        entries_crc32,
    ) = struct.unpack("<8sIIIIQQQQ16sQIII", header_sector[:92])

    disk_guid = _bytes_to_guid(disk_guid_raw)

    # Validate header CRC32
    header_crc_valid = False
    if 92 <= header_size <= len(header_sector):
        header_for_crc = bytearray(header_sector[:header_size])
        header_for_crc[16:20] = b"\x00\x00\x00\x00"
        computed_header_crc = zlib.crc32(header_for_crc) & 0xFFFFFFFF
        header_crc_valid = computed_header_crc == header_crc32
        if not header_crc_valid:
            warnings.append(
                f"GPT Header CRC32 mismatch (stored=0x{header_crc32:08X}, computed=0x{computed_header_crc:08X})."
            )
    else:
        warnings.append(f"Invalid GPT header size: {header_size} bytes.")

    # Guard against malformed / adversarial entry counts
    if sizeof_entry < 128 or sizeof_entry > 4096:
        warnings.append(f"Invalid GPT partition entry size: {sizeof_entry} bytes.")
        return GPTParseResult(
            has_gpt=True,
            header_crc_valid=header_crc_valid,
            entries_crc_valid=False,
            disk_guid=disk_guid,
            first_usable_lba=first_usable_lba,
            last_usable_lba=last_usable_lba,
            warnings=warnings,
        )

    safe_num_entries = min(num_entries, MAX_SAFE_GPT_ENTRIES)
    if num_entries > MAX_SAFE_GPT_ENTRIES:
        warnings.append(
            f"GPT declares {num_entries} entries; capped safely at {MAX_SAFE_GPT_ENTRIES} for analysis."
        )

    array_byte_len = safe_num_entries * sizeof_entry
    entry_offset = part_entry_lba * reader.sector_size
    entry_bytes = reader.read_bytes(entry_offset, array_byte_len)

    entries_crc_valid: Optional[bool] = None
    if len(entry_bytes) == num_entries * sizeof_entry:
        computed_entries_crc = zlib.crc32(entry_bytes) & 0xFFFFFFFF
        entries_crc_valid = computed_entries_crc == entries_crc32
        if not entries_crc_valid:
            warnings.append(
                f"GPT Partition Entry Array CRC32 mismatch (stored=0x{entries_crc32:08X}, computed=0x{computed_entries_crc:08X})."
            )
    else:
        entries_crc_valid = False
        warnings.append("GPT Partition Entry Array is truncated or extends beyond image bounds.")

    entries: List[GPTPartitionEntry] = []
    zero_guid = b"\x00" * 16

    for idx in range(safe_num_entries):
        start = idx * sizeof_entry
        if start + 128 > len(entry_bytes):
            break
        raw = entry_bytes[start : start + 128]
        type_guid_raw = raw[0:16]
        if type_guid_raw == zero_guid:
            continue

        unique_guid_raw = raw[16:32]
        starting_lba, ending_lba, attributes = struct.unpack("<QQQ", raw[32:56])
        raw_name = raw[56:128]
        try:
            name = raw_name.decode("utf-16-le").rstrip("\x00").strip()
        except UnicodeDecodeError:
            name = ""

        type_guid = _bytes_to_guid(type_guid_raw)
        unique_guid = _bytes_to_guid(unique_guid_raw)
        type_name = GPT_TYPE_GUIDS.get(type_guid, f"Unknown ({type_guid})")

        entry_warnings: List[str] = []
        if ending_lba < starting_lba:
            entry_warnings.append(
                f"Invalid LBA range: ending_lba ({ending_lba}) < starting_lba ({starting_lba})."
            )
            sector_count = 0
        else:
            sector_count = ending_lba - starting_lba + 1

        if ending_lba >= reader.total_sectors:
            entry_warnings.append(
                f"Partition ending LBA ({ending_lba}) exceeds image sector count ({reader.total_sectors})."
            )

        entries.append(
            GPTPartitionEntry(
                partition_number=len(entries) + 1,
                type_guid=type_guid,
                type_name=type_name,
                unique_guid=unique_guid,
                start_lba=starting_lba,
                end_lba=ending_lba,
                sector_count=sector_count,
                size_bytes=sector_count * reader.sector_size,
                attributes=attributes,
                name=name or f"Partition {len(entries) + 1}",
                warnings=entry_warnings,
            )
        )

    return GPTParseResult(
        has_gpt=True,
        header_crc_valid=header_crc_valid,
        entries_crc_valid=entries_crc_valid,
        disk_guid=disk_guid,
        first_usable_lba=first_usable_lba,
        last_usable_lba=last_usable_lba,
        entries=entries,
        warnings=warnings,
    )
