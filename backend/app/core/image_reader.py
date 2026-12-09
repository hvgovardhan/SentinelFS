"""Read-only random-access disk image reader.

Never loads an entire disk image into RAM. All reads are bounds-checked
and performed via seek + read on a read-only binary file descriptor.
"""

from pathlib import Path
from typing import Optional

from app.core.local_drives import get_device_length_bytes, is_local_device_path


class ImageReadError(Exception):
    """Raised when a disk image cannot be opened or read safely."""


class DiskImageReader:
    """Random-access, read-only reader for RAW/DD disk images and Windows local devices."""

    def __init__(self, image_path: Path | str, sector_size: int = 512) -> None:
        if sector_size <= 0 or sector_size % 512 != 0:
            raise ValueError(f"Invalid sector size: {sector_size}")

        self.sector_size = sector_size
        raw_str = str(image_path)
        self.is_raw_device = is_local_device_path(raw_str)

        if self.is_raw_device:
            self.image_path = raw_str
            try:
                self.size_bytes = get_device_length_bytes(raw_str)
            except Exception as exc:
                raise ImageReadError(str(exc)) from exc
        else:
            path_obj = Path(image_path)
            if not path_obj.is_file():
                raise ImageReadError(f"Disk image not found: {path_obj}")
            self.image_path = path_obj
            self.size_bytes = path_obj.stat().st_size

        self.total_sectors = self.size_bytes // self.sector_size
        self._fp: Optional[object] = None

    def __enter__(self) -> "DiskImageReader":
        self._fp = open(self.image_path, "rb")
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if self._fp is not None:
            self._fp.close()
            self._fp = None

    def read_bytes(self, offset: int, length: int) -> bytes:
        """Read up to `length` bytes starting at `offset` without loading the image."""
        if self._fp is None:
            raise ImageReadError("DiskImageReader must be used as a context manager.")
        if offset < 0 or length < 0:
            raise ValueError("Offset and length must be non-negative.")
        if offset >= self.size_bytes or length == 0:
            return b""

        clamped_length = min(length, self.size_bytes - offset)

        if self.is_raw_device:
            # Windows raw device handles require sector-aligned offsets and lengths
            aligned_offset = (offset // self.sector_size) * self.sector_size
            delta = offset - aligned_offset
            total_to_read = delta + clamped_length
            aligned_length = ((total_to_read + self.sector_size - 1) // self.sector_size) * self.sector_size
            self._fp.seek(aligned_offset)
            raw = self._fp.read(aligned_length)
            return raw[delta : delta + clamped_length]

        self._fp.seek(offset)
        return self._fp.read(clamped_length)

    def read_sectors(self, start_lba: int, sector_count: int = 1) -> bytes:
        """Read `sector_count` sectors starting at `start_lba`."""
        if start_lba < 0 or sector_count < 0:
            raise ValueError("LBA and sector_count must be non-negative.")
        offset = start_lba * self.sector_size
        length = sector_count * self.sector_size
        return self.read_bytes(offset, length)
