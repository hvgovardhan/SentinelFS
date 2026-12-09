"""Upload and input validation utilities for untrusted disk images."""

import re
import uuid
from pathlib import Path

from app.config import settings


class ValidationError(Exception):
    """Raised when an uploaded image fails security or format validation."""


def sanitize_filename(filename: str) -> str:
    """Extract basename and strip unsafe characters for display purposes only."""
    basename = Path(filename).name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", basename)
    return cleaned or "unnamed_image.img"


def validate_extension(filename: str) -> str:
    """Ensure the uploaded file has a supported forensic disk image extension."""
    ext = Path(filename).suffix.lower()
    if ext not in settings.ALLOWED_EXTENSIONS:
        allowed = ", ".join(settings.ALLOWED_EXTENSIONS)
        raise ValidationError(f"Unsupported file extension '{ext}'. Allowed: {allowed}")
    return ext


def validate_image_size(size_bytes: int) -> None:
    """Validate disk image file size is within safe operational limits."""
    if size_bytes < settings.MIN_IMAGE_SIZE_BYTES:
        raise ValidationError(
            f"Image too small ({size_bytes} bytes). Minimum size is {settings.MIN_IMAGE_SIZE_BYTES} bytes."
        )
    if size_bytes > settings.MAX_UPLOAD_SIZE_BYTES:
        raise ValidationError(
            f"Image exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE_BYTES} bytes."
        )


def generate_internal_storage_path(extension: str) -> Path:
    """Generate a collision-free internal storage path independent of user filename."""
    safe_ext = extension.lower() if extension.lower() in settings.ALLOWED_EXTENSIONS else ".img"
    internal_name = f"{uuid.uuid4().hex}{safe_ext}"
    resolved = (settings.UPLOAD_DIR / internal_name).resolve()
    upload_root = settings.UPLOAD_DIR.resolve()
    if upload_root not in resolved.parents:
        raise ValidationError("Invalid storage path resolution.")
    return resolved
