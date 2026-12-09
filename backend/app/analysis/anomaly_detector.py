"""Deterministic, rule-based storage anomaly detection engine.

Implements five explicit forensic rules without ML or LLMs.
Never declares an image malicious; all findings are evidence-based.
"""

from dataclasses import dataclass
from typing import List, Optional, Sequence

from app.core.image_reader import DiskImageReader
from app.detection.filesystem_detector import detect_filesystem_from_bytes


@dataclass
class PartitionSnapshot:
    partition_number: int
    start_lba: int
    end_lba: int
    size_bytes: int
    partition_type: str
    filesystem: str
    encryption_detected: str
    encryption_format: Optional[str]
    classification: str
    warnings: List[str]


@dataclass
class UnallocatedRegion:
    start_lba: int
    end_lba: int
    size_bytes: int


@dataclass
class AnomalyFinding:
    finding_id: str
    finding_type: str
    title: str
    severity: str  # INFO | LOW | MEDIUM | HIGH
    description: str
    evidence: str
    affected_range: str
    reason: str
    recommendation: str
    partition_number: Optional[int] = None


def _is_fs_consistent_with_type(partition_type: str, filesystem: str) -> bool:
    """Check whether declared partition type conflicts with detected filesystem."""
    if filesystem == "Unknown":
        return True  # Absence of a recognized FS signature is not by itself a type conflict

    ptype = partition_type.upper()
    fs = filesystem.upper()

    if "LINUX" in ptype and "LUKS" not in ptype and "SWAP" not in ptype:
        if fs in ("NTFS", "FAT32", "FAT16", "FAT12", "EXFAT", "BITLOCKER FVE"):
            return False
    if ("MICROSOFT BASIC DATA" in ptype or "NTFS" in ptype) and fs in ("EXT2", "EXT3", "EXT4", "XFS", "BTRFS", "LUKS CONTAINER"):
        return False
    if "EFI SYSTEM" in ptype and fs not in ("FAT32", "FAT16", "FAT12"):
        return False
    if "SWAP" in ptype and fs != "LINUX SWAP":
        return False
    return True


def detect_anomalies(
    reader: DiskImageReader,
    partitions: Sequence[PartitionSnapshot],
    unallocated_regions: Sequence[UnallocatedRegion],
    table_warnings: Sequence[str],
) -> List[AnomalyFinding]:
    """Run all 5 deterministic forensic anomaly detection rules."""
    findings: List[AnomalyFinding] = []
    counter = 1

    def next_id() -> str:
        nonlocal counter
        fid = f"FND-{counter:03d}"
        counter += 1
        return fid

    # Partition-table level warnings (e.g. GPT CRC mismatch, missing MBR sig)
    for tw in table_warnings:
        severity = "HIGH" if "CRC32" in tw or "exceeds" in tw else "MEDIUM"
        findings.append(
            AnomalyFinding(
                finding_id=next_id(),
                finding_type="METADATA_INCONSISTENCY",
                title="Partition Table Header Anomaly",
                severity=severity,
                description="Partition table metadata validation reported an inconsistency.",
                evidence=tw,
                affected_range="LBA 0-33 (Partition Table)",
                reason="Header signature, CRC32 checksum, or table bounds failed validation.",
                recommendation="Verify backup GPT header at end of disk and inspect raw LBA 0-33 sectors.",
                partition_number=None,
            )
        )

    # Rule 1: Unknown partition type
    for p in partitions:
        if p.classification == "Unknown" or "UNKNOWN" in p.partition_type.upper():
            findings.append(
                AnomalyFinding(
                    finding_id=next_id(),
                    finding_type="UNKNOWN_PARTITION_TYPE",
                    title=f"Unknown Partition Type (Partition {p.partition_number})",
                    severity="MEDIUM",
                    description=f"Partition {p.partition_number} uses an unrecognized partition type identifier.",
                    evidence=f"Declared type: {p.partition_type}; Detected filesystem: {p.filesystem}",
                    affected_range=f"LBA {p.start_lba} - {p.end_lba} ({p.size_bytes} bytes)",
                    reason="Partition type code or GUID is not present in standard MBR/GPT type registries.",
                    recommendation="Inspect raw boot sector and partition contents in read-only hex viewer.",
                    partition_number=p.partition_number,
                )
            )

    # Rule 2: Overlapping partitions
    sorted_parts = sorted(partitions, key=lambda x: x.start_lba)
    for i in range(len(sorted_parts)):
        for j in range(i + 1, len(sorted_parts)):
            p1 = sorted_parts[i]
            p2 = sorted_parts[j]
            if p1.size_bytes == 0 or p2.size_bytes == 0:
                continue
            if p1.start_lba <= p2.end_lba and p2.start_lba <= p1.end_lba:
                overlap_start = max(p1.start_lba, p2.start_lba)
                overlap_end = min(p1.end_lba, p2.end_lba)
                findings.append(
                    AnomalyFinding(
                        finding_id=next_id(),
                        finding_type="OVERLAPPING_PARTITIONS",
                        title=f"Overlapping Partitions ({p1.partition_number} & {p2.partition_number})",
                        severity="HIGH",
                        description=(
                            f"Partition {p1.partition_number} and Partition {p2.partition_number} "
                            "claim overlapping LBA sector ranges."
                        ),
                        evidence=(
                            f"P{p1.partition_number} [{p1.start_lba}..{p1.end_lba}] overlaps "
                            f"P{p2.partition_number} [{p2.start_lba}..{p2.end_lba}] at LBA {overlap_start}..{overlap_end}."
                        ),
                        affected_range=f"LBA {overlap_start} - {overlap_end}",
                        reason="Valid partition tables must define disjoint LBA ranges for primary volumes.",
                        recommendation="Compare partition entry timestamps/headers to determine which entry is stale or corrupted.",
                        partition_number=p2.partition_number,
                    )
                )

    # Rule 3: Metadata inconsistency (partition warnings & type/filesystem mismatch)
    for p in partitions:
        for w in p.warnings:
            findings.append(
                AnomalyFinding(
                    finding_id=next_id(),
                    finding_type="METADATA_INCONSISTENCY",
                    title=f"Partition Metadata Warning (Partition {p.partition_number})",
                    severity="HIGH" if "exceeds" in w or "Invalid LBA" in w else "MEDIUM",
                    description=f"Partition {p.partition_number} metadata failed boundary or structural checks.",
                    evidence=w,
                    affected_range=f"LBA {p.start_lba} - {p.end_lba}",
                    reason="Partition entry fields conflict with image geometry or specification rules.",
                    recommendation="Check whether the disk image was truncated during acquisition or has a damaged entry.",
                    partition_number=p.partition_number,
                )
            )

        if not _is_fs_consistent_with_type(p.partition_type, p.filesystem):
            findings.append(
                AnomalyFinding(
                    finding_id=next_id(),
                    finding_type="METADATA_INCONSISTENCY",
                    title=f"Type vs. Filesystem Mismatch (Partition {p.partition_number})",
                    severity="MEDIUM",
                    description=(
                        f"Partition {p.partition_number} declares type '{p.partition_type}' "
                        f"but contains '{p.filesystem}' filesystem signatures."
                    ),
                    evidence=f"Partition type='{p.partition_type}', Detected FS signature='{p.filesystem}'",
                    affected_range=f"LBA {p.start_lba} - {p.end_lba}",
                    reason="Partition table type identifier does not match the on-disk volume boot record or superblock.",
                    recommendation="Verify if the partition was reformatted without updating the partition table type.",
                    partition_number=p.partition_number,
                )
            )

    # Rule 4 & Rule 5: Unusual unallocated regions + possible deleted partition remnants
    min_notable_gap_bytes = 512 * 1024  # 512 KiB (excludes small 1 MiB alignment padding if <= 512 KiB)
    for gap in unallocated_regions:
        # Ignore standard GPT/MBR alignment gap before LBA 2048 if small
        is_initial_alignment = gap.start_lba < 2048 and gap.size_bytes <= 1024 * 1024
        if gap.size_bytes >= min_notable_gap_bytes and not is_initial_alignment:
            pct = (gap.size_bytes / reader.size_bytes * 100.0) if reader.size_bytes > 0 else 0.0
            severity = "LOW" if pct >= 10.0 else "INFO"
            findings.append(
                AnomalyFinding(
                    finding_id=next_id(),
                    finding_type="UNUSUAL_UNALLOCATED_REGION",
                    title="Significant Unallocated Storage Region",
                    severity=severity,
                    description=(
                        f"Unallocated region of {gap.size_bytes:,} bytes ({pct:.1f}% of image) "
                        "exists outside declared partitions."
                    ),
                    evidence=f"Gap spans LBA {gap.start_lba} to {gap.end_lba} ({gap.size_bytes:,} bytes).",
                    affected_range=f"LBA {gap.start_lba} - {gap.end_lba}",
                    reason="Large unallocated gaps may represent unpartitioned space, over-provisioning, or removed partitions.",
                    recommendation="Review adjacent partitions and check for residual filesystem headers in the gap.",
                    partition_number=None,
                )
            )

        # Rule 5: Scan start and periodic offsets of unallocated region for filesystem remnants
        # Bounded scan (read-only) at start and 1 MiB-aligned offsets up to 32 probes per gap
        if gap.size_bytes >= 4096:
            probe_lbas = [gap.start_lba]
            step_lbas = 2048  # 1 MiB steps
            curr = gap.start_lba + step_lbas
            probes = 1
            while curr + 140 <= gap.end_lba and probes < 32:
                probe_lbas.append(curr)
                curr += step_lbas
                probes += 1

            for probe_lba in probe_lbas:
                buf = reader.read_bytes(probe_lba * reader.sector_size, 70 * 1024)
                remnant_fs = detect_filesystem_from_bytes(buf)
                if remnant_fs is not None:
                    findings.append(
                        AnomalyFinding(
                            finding_id=next_id(),
                            finding_type="DELETED_PARTITION_REMNANT",
                            title=f"Possible Deleted Partition Remnant ({remnant_fs})",
                            severity="MEDIUM",
                            description=(
                                f"Recognizable '{remnant_fs}' metadata signature detected inside "
                                "unallocated disk space."
                            ),
                            evidence=f"Found {remnant_fs} header signature at LBA {probe_lba} (unallocated).",
                            affected_range=f"LBA {probe_lba} (within gap {gap.start_lba}-{gap.end_lba})",
                            reason="Filesystem superblock or VBR signature persists in unallocated sectors after deletion.",
                            recommendation="Document LBA offset for targeted read-only timeline or carving analysis.",
                            partition_number=None,
                        )
                    )
                    break  # One remnant report per gap to avoid noisy duplicates

    return findings
