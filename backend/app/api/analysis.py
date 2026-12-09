"""Background forensic analysis and query endpoints."""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.analysis.partition_analyzer import analyze_disk_image
from app.core.image_reader import DiskImageReader
from app.core.integrity import verify_integrity
from app.core.local_drives import is_local_device_path
from app.database.database import SessionLocal, get_db
from app.database.models import AnalysisLog, Finding, Investigation, Partition
from app.schemas.responses import (
    AnalysisLogResponse,
    FindingResponse,
    PartitionResponse,
    SectorHexRow,
    SectorViewResponse,
    StatusResponse,
)

logger = logging.getLogger("sentinelfs.analysis")
router = APIRouter(prefix="/api/investigations", tags=["analysis"])


def _run_analysis_task(investigation_id: str) -> None:
    """Execute read-only disk analysis in a background worker with its own DB session."""
    db = SessionLocal()
    try:
        inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
        if not inv:
            return

        inv.analysis_status = "RUNNING"
        inv.error_message = None
        db.add(
            AnalysisLog(
                investigation_id=investigation_id,
                event="ANALYSIS_STARTED",
                status="INFO",
                details=f"Started read-only analysis of {inv.image_filename}.",
            )
        )
        db.commit()

        is_live_device = is_local_device_path(inv.internal_path)
        image_target = inv.internal_path if is_live_device else Path(inv.internal_path)
        result = analyze_disk_image(image_target)

        # Clear any prior analysis rows if re-running
        db.query(Finding).filter(Finding.investigation_id == investigation_id).delete()
        db.query(Partition).filter(Partition.investigation_id == investigation_id).delete()
        db.commit()

        part_id_map: Dict[int, int] = {}
        for p in result.partitions:
            part_row = Partition(
                investigation_id=investigation_id,
                partition_number=p.partition_number,
                start_sector=p.start_sector,
                end_sector=p.end_sector,
                size=p.size,
                partition_type=p.partition_type,
                filesystem=p.filesystem,
                mount_status=p.mount_status,
                encryption_status=p.encryption_status,
                encryption_format=p.encryption_result.encryption_format,
                encryption_signature=p.encryption_result.signature,
                encryption_confidence=p.encryption_result.confidence,
                encryption_evidence=p.encryption_result.evidence,
                classification=p.classification,
                visual_category=p.visual_category,
                classification_explanation=p.classification_explanation,
                warnings_json=json.dumps(p.warnings),
            )
            db.add(part_row)
            db.flush()
            part_id_map[p.partition_number] = part_row.id

        for f in result.findings:
            db.add(
                Finding(
                    investigation_id=investigation_id,
                    partition_id=part_id_map.get(f.partition_number) if f.partition_number else None,
                    finding_code=f.finding_id,
                    finding_type=f.finding_type,
                    title=f.title,
                    severity=f.severity,
                    description=f.description,
                    evidence=f.evidence,
                    affected_range=f.affected_range,
                    reason=f.reason,
                    recommendation=f.recommendation,
                )
            )

        inv.partition_scheme = result.scheme
        inv.unallocated_regions_json = json.dumps(
            [
                {"start_lba": r.start_lba, "end_lba": r.end_lba, "size_bytes": r.size_bytes}
                for r in result.unallocated_regions
            ]
        )
        db.add(
            AnalysisLog(
                investigation_id=investigation_id,
                event="PARTITION_AND_ANOMALY_SCAN",
                status="SUCCESS",
                details=(
                    f"Scheme={result.scheme}, Partitions={len(result.partitions)}, "
                    f"Findings={len(result.findings)}, UnallocatedRegions={len(result.unallocated_regions)}"
                ),
            )
        )

        # Post-analysis SHA-256 verification (skip full-disk hashing on live mounted drives)
        if is_live_device:
            integrity_status = "LIVE_DEVICE_READ_ONLY"
            actual_sha256 = "N/A (Live Local Drive)"
        else:
            integrity_status, actual_sha256 = verify_integrity(Path(inv.internal_path), inv.sha256_hash)
        inv.post_analysis_sha256 = actual_sha256
        inv.integrity_status = integrity_status
        inv.analysis_status = "COMPLETED"
        inv.completion_timestamp = datetime.now(timezone.utc)

        db.add(
            AnalysisLog(
                investigation_id=investigation_id,
                event="INTEGRITY_VERIFICATION",
                status="SUCCESS" if integrity_status == "VERIFIED" else "ERROR",
                details=f"Integrity={integrity_status}, Post-SHA256={actual_sha256}",
            )
        )
        db.add(
            AnalysisLog(
                investigation_id=investigation_id,
                event="ANALYSIS_COMPLETED",
                status="SUCCESS",
                details="Forensic analysis pipeline completed.",
            )
        )
        db.commit()
    except Exception as exc:
        logger.exception("Analysis failed for %s", investigation_id)
        db.rollback()
        inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
        if inv:
            inv.analysis_status = "FAILED"
            inv.error_message = str(exc)
            inv.completion_timestamp = datetime.now(timezone.utc)
            db.add(
                AnalysisLog(
                    investigation_id=investigation_id,
                    event="ANALYSIS_FAILED",
                    status="ERROR",
                    details=str(exc),
                )
            )
            db.commit()
    finally:
        db.close()


@router.post("/{investigation_id}/analyze", status_code=status.HTTP_202_ACCEPTED)
def start_analysis(
    investigation_id: str,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """Trigger background forensic analysis for an uploaded disk image."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    if inv.analysis_status == "RUNNING":
        raise HTTPException(status_code=409, detail="Analysis is already running.")

    inv.analysis_status = "QUEUED"
    db.add(
        AnalysisLog(
            investigation_id=investigation_id,
            event="ANALYSIS_QUEUED",
            status="INFO",
            details="Analysis job queued for background execution.",
        )
    )
    db.commit()

    background_tasks.add_task(_run_analysis_task, investigation_id)
    return {"investigation_id": investigation_id, "analysis_status": "QUEUED"}


@router.get("/{investigation_id}/status", response_model=StatusResponse)
def get_analysis_status(investigation_id: str, db: Session = Depends(get_db)):
    """Return current analysis status, integrity state, and execution logs."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    logs = (
        db.query(AnalysisLog)
        .filter(AnalysisLog.investigation_id == investigation_id)
        .order_by(AnalysisLog.id.asc())
        .all()
    )
    return StatusResponse(
        investigation_id=inv.id,
        analysis_status=inv.analysis_status,
        integrity_status=inv.integrity_status,
        completion_timestamp=inv.completion_timestamp,
        error_message=inv.error_message,
        logs=[
            AnalysisLogResponse(
                id=log.id,
                investigation_id=log.investigation_id,
                event=log.event,
                timestamp=log.timestamp,
                status=log.status,
                details=log.details,
            )
            for log in logs
        ],
    )


@router.get("/{investigation_id}/partitions", response_model=List[PartitionResponse])
def get_partitions(investigation_id: str, db: Session = Depends(get_db)):
    """Return discovered partitions for an investigation."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    rows = (
        db.query(Partition)
        .filter(Partition.investigation_id == investigation_id)
        .order_by(Partition.partition_number.asc())
        .all()
    )
    return [
        PartitionResponse(
            id=r.id,
            investigation_id=r.investigation_id,
            partition_number=r.partition_number,
            start_sector=r.start_sector,
            end_sector=r.end_sector,
            size=r.size,
            partition_type=r.partition_type,
            filesystem=r.filesystem,
            mount_status=r.mount_status,
            encryption_status=r.encryption_status,
            encryption_format=r.encryption_format,
            encryption_signature=r.encryption_signature,
            encryption_confidence=r.encryption_confidence,
            encryption_evidence=r.encryption_evidence,
            classification=r.classification,
            visual_category=r.visual_category,
            classification_explanation=r.classification_explanation,
            warnings=json.loads(r.warnings_json) if r.warnings_json else [],
        )
        for r in rows
    ]


@router.get("/{investigation_id}/findings", response_model=List[FindingResponse])
def get_findings(investigation_id: str, db: Session = Depends(get_db)):
    """Return rule-based anomaly findings for an investigation."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    rows = (
        db.query(Finding)
        .filter(Finding.investigation_id == investigation_id)
        .order_by(Finding.id.asc())
        .all()
    )
    return [
        FindingResponse(
            id=r.id,
            investigation_id=r.investigation_id,
            partition_id=r.partition_id,
            finding_code=r.finding_code,
            finding_type=r.finding_type,
            title=r.title,
            severity=r.severity,
            description=r.description,
            evidence=r.evidence,
            affected_range=r.affected_range,
            reason=r.reason,
            recommendation=r.recommendation,
        )
        for r in rows
    ]


@router.get("/{investigation_id}/sector", response_model=SectorViewResponse)
def read_raw_sector(
    investigation_id: str,
    lba: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """Read a single 512-byte sector in read-only mode and return Hex + ASCII rows."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    target = inv.internal_path if is_local_device_path(inv.internal_path) else Path(inv.internal_path)
    try:
        with DiskImageReader(target) as reader:
            if reader.total_sectors == 0 or lba >= reader.total_sectors:
                raise HTTPException(
                    status_code=400,
                    detail=f"LBA {lba} is out of bounds (total sectors: {reader.total_sectors}).",
                )
            data = reader.read_sectors(lba, 1)
            total_sectors = reader.total_sectors
            sector_size = reader.sector_size
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to read sector {lba}: {exc}") from exc

    rows: List[SectorHexRow] = []
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]
        hex_str = " ".join(f"{b:02X}" for b in chunk)
        ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        rows.append(
            SectorHexRow(
                offset=f"0x{offset:04X}",
                hex_bytes=hex_str,
                ascii_text=ascii_str,
            )
        )

    return SectorViewResponse(
        investigation_id=inv.id,
        lba=lba,
        sector_size=sector_size,
        total_sectors=total_sectors,
        byte_offset=lba * sector_size,
        rows=rows,
    )
