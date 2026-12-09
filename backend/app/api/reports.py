"""Forensic PDF report download and SHA-256 integrity endpoints."""

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.config import settings
from app.core.integrity import verify_integrity
from app.core.local_drives import is_local_device_path
from app.database.database import get_db
from app.database.models import Finding, Investigation, Partition
from app.reports.pdf_generator import generate_forensic_pdf
from app.schemas.responses import IntegrityResponse

router = APIRouter(prefix="/api/investigations", tags=["reports"])


@router.get("/{investigation_id}/report")
def download_forensic_report(investigation_id: str, db: Session = Depends(get_db)):
    """Generate and return a forensic PDF report for a completed investigation."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    if inv.analysis_status != "COMPLETED":
        raise HTTPException(
            status_code=400,
            detail=f"Report is only available after analysis completes (current status: {inv.analysis_status}).",
        )

    partitions = (
        db.query(Partition)
        .filter(Partition.investigation_id == investigation_id)
        .order_by(Partition.partition_number.asc())
        .all()
    )
    findings = (
        db.query(Finding)
        .filter(Finding.investigation_id == investigation_id)
        .order_by(Finding.id.asc())
        .all()
    )

    report_path = settings.REPORT_DIR / f"{investigation_id}.pdf"
    generate_forensic_pdf(report_path, inv, partitions, findings)

    return FileResponse(
        path=str(report_path),
        media_type="application/pdf",
        filename=f"SentinelFS_Report_{investigation_id}.pdf",
    )


@router.get("/{investigation_id}/integrity", response_model=IntegrityResponse)
def check_integrity(investigation_id: str, db: Session = Depends(get_db)):
    """Perform a live read-only SHA-256 verification against the stored upload hash."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    if is_local_device_path(inv.internal_path):
        return IntegrityResponse(
            investigation_id=inv.id,
            image_filename=inv.image_filename,
            pre_analysis_sha256=inv.sha256_hash,
            post_analysis_sha256="N/A (Live Local Drive)",
            integrity_status="LIVE_DEVICE_READ_ONLY",
            note=(
                "Live Windows drives are actively modified by the OS and are inspected strictly "
                "read-only without full-disk SHA-256 hashing."
            ),
        )

    image_path = Path(inv.internal_path)
    if not image_path.exists():
        raise HTTPException(status_code=404, detail="Evidence image file is missing from storage.")

    status_str, actual_hash = verify_integrity(image_path, inv.sha256_hash)
    inv.post_analysis_sha256 = actual_hash
    inv.integrity_status = status_str
    db.commit()

    return IntegrityResponse(
        investigation_id=inv.id,
        image_filename=inv.image_filename,
        pre_analysis_sha256=inv.sha256_hash,
        post_analysis_sha256=actual_hash,
        integrity_status=status_str,
        note=(
            "SHA-256 verification confirms the stored image file matches its ingestion digest; "
            "hashing alone does not establish external chain of custody or source authenticity."
        ),
    )
