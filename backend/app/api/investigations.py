"""Evidence management and investigation CRUD endpoints."""

import hashlib
import json
import uuid
from pathlib import Path
from typing import List

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.config import settings
from app.core.local_drives import (
    check_device_readable,
    get_device_length_bytes,
    is_local_device_path,
    is_user_admin,
    list_local_drives,
)
from app.core.validators import (
    ValidationError,
    generate_internal_storage_path,
    sanitize_filename,
    validate_extension,
    validate_image_size,
)
from app.database.database import get_db
from app.database.models import AnalysisLog, Investigation
from app.schemas.responses import InvestigationResponse, UnallocatedRegionResponse

router = APIRouter(prefix="/api/investigations", tags=["investigations"])


def _to_investigation_response(inv: Investigation) -> InvestigationResponse:
    unalloc_raw = json.loads(inv.unallocated_regions_json) if inv.unallocated_regions_json else []
    unalloc = [UnallocatedRegionResponse(**item) for item in unalloc_raw]
    encrypted_count = sum(1 for p in inv.partitions if p.encryption_status == "Encryption metadata detected")
    unknown_count = sum(1 for p in inv.partitions if p.classification == "Unknown")
    return InvestigationResponse(
        id=inv.id,
        image_filename=inv.image_filename,
        image_size=inv.image_size,
        sha256_hash=inv.sha256_hash,
        post_analysis_sha256=inv.post_analysis_sha256,
        integrity_status=inv.integrity_status,
        partition_scheme=inv.partition_scheme,
        upload_timestamp=inv.upload_timestamp,
        analysis_status=inv.analysis_status,
        completion_timestamp=inv.completion_timestamp,
        error_message=inv.error_message,
        unallocated_regions=unalloc,
        partition_count=len(inv.partitions),
        finding_count=len(inv.findings),
        encrypted_count=encrypted_count,
        unknown_count=unknown_count,
    )


@router.post("/upload", response_model=InvestigationResponse, status_code=status.HTTP_201_CREATED)
async def upload_disk_image(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    """Upload a RAW/DD disk image using streaming chunked I/O and compute SHA-256."""
    if not file.filename:
        raise HTTPException(status_code=400, detail="Missing filename.")

    display_name = sanitize_filename(file.filename)
    try:
        ext = validate_extension(display_name)
        storage_path = generate_internal_storage_path(ext)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    hasher = hashlib.sha256()
    total_size = 0

    try:
        with open(storage_path, "wb") as out_fp:
            while True:
                chunk = await file.read(settings.HASH_CHUNK_SIZE)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > settings.MAX_UPLOAD_SIZE_BYTES:
                    raise ValidationError(
                        f"Image exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE_BYTES} bytes."
                    )
                hasher.update(chunk)
                out_fp.write(chunk)

        validate_image_size(total_size)
    except ValidationError as exc:
        if storage_path.exists():
            storage_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        if storage_path.exists():
            storage_path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail=f"Failed to store uploaded image: {exc}") from exc
    finally:
        await file.close()

    inv_id = f"INV-{uuid.uuid4().hex[:10].upper()}"
    sha256_digest = hasher.hexdigest()

    investigation = Investigation(
        id=inv_id,
        image_filename=display_name,
        internal_path=str(storage_path),
        image_size=total_size,
        sha256_hash=sha256_digest,
        integrity_status="VERIFIED",
        analysis_status="UPLOADED",
    )
    db.add(investigation)
    db.add(
        AnalysisLog(
            investigation_id=inv_id,
            event="EVIDENCE_UPLOADED",
            status="SUCCESS",
            details=f"Stored {display_name} ({total_size} bytes), SHA-256={sha256_digest}",
        )
    )
    db.commit()
    db.refresh(investigation)
    return _to_investigation_response(investigation)


@router.get("/local-drives")
def get_local_drives():
    """List available Windows physical disks and logical volumes (C:, D:, etc.)."""
    drives = list_local_drives()
    return {
        "is_admin": is_user_admin(),
        "drives": [
            {
                "device_path": d.device_path,
                "label": d.label,
                "kind": d.kind,
                "size_bytes": d.size_bytes,
                "readable": d.readable,
                "access_error": d.access_error,
            }
            for d in drives
        ],
    }


class LocalDriveRequest(BaseModel):
    device_path: str
    label: str | None = None


@router.post("/local-drive", response_model=InvestigationResponse, status_code=status.HTTP_201_CREATED)
def register_local_drive(payload: LocalDriveRequest, db: Session = Depends(get_db)):
    """Create a read-only forensic investigation targeting a local Windows disk or volume."""
    if not is_local_device_path(payload.device_path):
        raise HTTPException(status_code=400, detail="Invalid Windows device path.")

    readable, err = check_device_readable(payload.device_path)
    if not readable:
        raise HTTPException(
            status_code=403,
            detail=err or "Cannot open device. Restart SentinelFS backend as Administrator.",
        )

    try:
        size_bytes = get_device_length_bytes(payload.device_path)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Could not query device size: {exc}") from exc

    inv_id = f"INV-{uuid.uuid4().hex[:10].upper()}"
    display_name = payload.label or payload.device_path

    investigation = Investigation(
        id=inv_id,
        image_filename=display_name,
        internal_path=payload.device_path,
        image_size=size_bytes,
        sha256_hash="N/A (Live Local Drive)",
        integrity_status="LIVE_DEVICE_READ_ONLY",
        analysis_status="UPLOADED",
    )
    db.add(investigation)
    db.add(
        AnalysisLog(
            investigation_id=inv_id,
            event="LOCAL_DRIVE_ATTACHED",
            status="SUCCESS",
            details=f"Attached read-only local target {payload.device_path} ({size_bytes} bytes).",
        )
    )
    db.commit()
    db.refresh(investigation)
    return _to_investigation_response(investigation)


@router.get("", response_model=List[InvestigationResponse])
def list_investigations(db: Session = Depends(get_db)):
    """List all forensic investigations ordered by most recent upload."""
    items = db.query(Investigation).order_by(Investigation.upload_timestamp.desc()).all()
    return [_to_investigation_response(inv) for inv in items]


@router.get("/{investigation_id}", response_model=InvestigationResponse)
def get_investigation(investigation_id: str, db: Session = Depends(get_db)):
    """Get metadata and summary counts for a single investigation."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    return _to_investigation_response(inv)


@router.delete("/{investigation_id}", status_code=status.HTTP_200_OK)
def delete_investigation(investigation_id: str, db: Session = Depends(get_db)):
    """Delete an investigation record and its stored disk image and report."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    if not is_local_device_path(inv.internal_path):
        image_path = Path(inv.internal_path)
        if image_path.exists():
            image_path.unlink(missing_ok=True)

    report_path = settings.REPORT_DIR / f"{investigation_id}.pdf"
    if report_path.exists():
        report_path.unlink(missing_ok=True)

    db.delete(inv)
    db.commit()
    return {"deleted": True, "investigation_id": investigation_id}
