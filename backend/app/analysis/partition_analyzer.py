"""End-to-end partition & storage analysis orchestrator."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import List

from app.analysis.anomaly_detector import (
    AnomalyFinding,
    PartitionSnapshot,
    UnallocatedRegion,
    detect_anomalies,
)
from app.analysis.classifier import classify_partition
from app.core.image_reader import DiskImageReader
from app.core.local_drives import is_local_device_path
from app.detection.encryption_detector import EncryptionDetectionResult, detect_encryption_metadata
from app.detection.filesystem_detector import detect_filesystem
from app.detection.gpt_parser import parse_gpt
from app.detection.mbr_parser import parse_mbr


@dataclass
class AnalyzedPartition:
    partition_number: int
    start_sector: int
    end_sector: int
    size: int
    partition_type: str
    filesystem: str
    mount_status: str
    encryption_status: str
    encryption_result: EncryptionDetectionResult
    classification: str
    visual_category: str
    classification_explanation: str
    warnings: List[str] = field(default_factory=list)


@dataclass
class DiskAnalysisResult:
    scheme: str  # "GPT" | "MBR" | "UNKNOWN"
    total_sectors: int
    image_size: int
    partitions: List[AnalyzedPartition]
    unallocated_regions: List[UnallocatedRegion]
    findings: List[AnomalyFinding]
    table_warnings: List[str]


def _compute_unallocated_regions(
    total_sectors: int,
    sector_size: int,
    partitions: List[AnalyzedPartition],
    reserved_start_sectors: int = 1,
) -> List[UnallocatedRegion]:
    """Compute unallocated sector intervals across the disk image."""
    if total_sectors <= reserved_start_sectors:
        return []

    intervals = sorted(
        [
            (max(reserved_start_sectors, p.start_sector), min(total_sectors - 1, p.end_sector))
            for p in partitions
            if p.size > 0 and p.end_sector >= p.start_sector and p.start_sector < total_sectors
        ],
        key=lambda x: x[0],
    )

    regions: List[UnallocatedRegion] = []
    cursor = reserved_start_sectors
    for start, end in intervals:
        if start > cursor:
            sectors = start - cursor
            regions.append(
                UnallocatedRegion(
                    start_lba=cursor,
                    end_lba=start - 1,
                    size_bytes=sectors * sector_size,
                )
            )
        cursor = max(cursor, end + 1)

    if cursor < total_sectors:
        sectors = total_sectors - cursor
        regions.append(
            UnallocatedRegion(
                start_lba=cursor,
                end_lba=total_sectors - 1,
                size_bytes=sectors * sector_size,
            )
        )

    return regions


def analyze_disk_image(image_path: Path | str) -> DiskAnalysisResult:
    """Analyze a disk image or local Windows device in read-only mode."""
    is_logical_vol = is_local_device_path(str(image_path)) and str(image_path).endswith(":")
    with DiskImageReader(image_path) as reader:
        mbr = parse_mbr(reader)
        gpt = parse_gpt(reader, lba=1)

        table_warnings: List[str] = []
        analyzed_partitions: List[AnalyzedPartition] = []

        if is_logical_vol and not gpt.has_gpt:
            # Logical volumes (e.g. \\.\C:, \\.\D:) start directly with a Volume Boot Record at LBA 0
            scheme = "LOGICAL_VOLUME"
            reserved_start = 0
            fs = detect_filesystem(reader, 0, reader.size_bytes)
            enc = detect_encryption_metadata(reader, 0, reader.size_bytes, fs)
            classification, visual_cat, explanation = classify_partition(
                partition_type=f"Windows Logical Volume ({fs})",
                filesystem=fs,
                encryption_detected=enc.detected,
                has_warnings=False,
            )
            analyzed_partitions.append(
                AnalyzedPartition(
                    partition_number=1,
                    start_sector=0,
                    end_sector=max(0, reader.total_sectors - 1),
                    size=reader.size_bytes,
                    partition_type=f"Logical Volume ({fs})",
                    filesystem=fs,
                    mount_status="Mounted (Windows Host Volume)",
                    encryption_status=enc.status_classification,
                    encryption_result=enc,
                    classification=classification,
                    visual_category=visual_cat,
                    classification_explanation=explanation,
                    warnings=[],
                )
            )
        elif gpt.has_gpt:
            scheme = "GPT"
            table_warnings.extend(gpt.warnings)
            reserved_start = 34  # Protective MBR + Primary GPT Header + 32 sectors of entries
            for entry in gpt.entries:
                fs = detect_filesystem(reader, entry.start_lba, entry.size_bytes)
                enc = detect_encryption_metadata(reader, entry.start_lba, entry.size_bytes, entry.type_name)
                classification, visual_cat, explanation = classify_partition(
                    partition_type=entry.type_name,
                    filesystem=fs,
                    encryption_detected=enc.detected,
                    has_warnings=len(entry.warnings) > 0,
                )
                analyzed_partitions.append(
                    AnalyzedPartition(
                        partition_number=entry.partition_number,
                        start_sector=entry.start_lba,
                        end_sector=entry.end_lba,
                        size=entry.size_bytes,
                        partition_type=entry.type_name,
                        filesystem=fs,
                        mount_status="Unmounted (Forensic Image)",
                        encryption_status=enc.status_classification,
                        encryption_result=enc,
                        classification=classification,
                        visual_category=visual_cat,
                        classification_explanation=explanation,
                        warnings=entry.warnings,
                    )
                )
        elif mbr.has_valid_signature:
            scheme = "MBR"
            table_warnings.extend(mbr.warnings)
            reserved_start = 1
            for entry in mbr.entries:
                if entry.partition_type_code == 0xEE:
                    # Protective MBR without valid GPT header
                    table_warnings.append("Protective MBR (0xEE) present, but no valid GPT header found at LBA 1.")
                fs = detect_filesystem(reader, entry.start_lba, entry.size_bytes)
                enc = detect_encryption_metadata(
                    reader, entry.start_lba, entry.size_bytes, entry.partition_type_name
                )
                classification, visual_cat, explanation = classify_partition(
                    partition_type=entry.partition_type_name,
                    filesystem=fs,
                    encryption_detected=enc.detected,
                    has_warnings=len(entry.warnings) > 0,
                )
                analyzed_partitions.append(
                    AnalyzedPartition(
                        partition_number=entry.partition_number,
                        start_sector=entry.start_lba,
                        end_sector=entry.end_lba,
                        size=entry.size_bytes,
                        partition_type=entry.partition_type_name,
                        filesystem=fs,
                        mount_status="Unmounted (Forensic Image)",
                        encryption_status=enc.status_classification,
                        encryption_result=enc,
                        classification=classification,
                        visual_category=visual_cat,
                        classification_explanation=explanation,
                        warnings=entry.warnings,
                    )
                )
        else:
            scheme = "UNKNOWN"
            table_warnings.extend(mbr.warnings)
            reserved_start = 0

        unallocated = _compute_unallocated_regions(
            total_sectors=reader.total_sectors,
            sector_size=reader.sector_size,
            partitions=analyzed_partitions,
            reserved_start_sectors=reserved_start,
        )

        snapshots = [
            PartitionSnapshot(
                partition_number=p.partition_number,
                start_lba=p.start_sector,
                end_lba=p.end_sector,
                size_bytes=p.size,
                partition_type=p.partition_type,
                filesystem=p.filesystem,
                encryption_detected=p.encryption_result.detected,
                encryption_format=p.encryption_result.encryption_format,
                classification=p.classification,
                warnings=p.warnings,
            )
            for p in analyzed_partitions
        ]

        findings = detect_anomalies(
            reader=reader,
            partitions=snapshots,
            unallocated_regions=unallocated,
            table_warnings=table_warnings,
        )

        return DiskAnalysisResult(
            scheme=scheme,
            total_sectors=reader.total_sectors,
            image_size=reader.size_bytes,
            partitions=analyzed_partitions,
            unallocated_regions=unallocated,
            findings=findings,
            table_warnings=table_warnings,
        )
