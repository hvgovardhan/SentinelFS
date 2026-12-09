"""Windows local physical disk and logical volume enumeration (read-only)."""

import ctypes
import json
import re
import subprocess
from dataclasses import dataclass
from typing import List


IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C
GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

LOCAL_DEVICE_PATTERN = re.compile(r"^\\\\\.\\(PhysicalDrive\d+|[A-Za-z]:)$")


@dataclass
class LocalDriveInfo:
    device_path: str
    label: str
    kind: str  # "physical" | "volume"
    size_bytes: int
    readable: bool
    access_error: str | None = None


def is_local_device_path(path_str: str) -> bool:
    """Return True if path_str is a validated Windows raw device path."""
    return bool(LOCAL_DEVICE_PATTERN.match(path_str))


def is_user_admin() -> bool:
    """Check if the current Python process has Windows Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_device_length_bytes(device_path: str) -> int:
    """Query exact byte length of a Windows raw disk or volume via DeviceIoControl."""
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.CreateFileW(
        device_path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None,
    )
    if handle == INVALID_HANDLE_VALUE or handle is None:
        err = ctypes.get_last_error()
        raise PermissionError(f"Cannot open {device_path} for read-only inspection (WinError {err}).")

    try:
        out_buf = ctypes.c_ulonglong(0)
        bytes_returned = ctypes.c_ulong(0)
        ok = kernel32.DeviceIoControl(
            handle,
            IOCTL_DISK_GET_LENGTH_INFO,
            None,
            0,
            ctypes.byref(out_buf),
            ctypes.sizeof(out_buf),
            ctypes.byref(bytes_returned),
            None,
        )
        if not ok:
            err = ctypes.get_last_error()
            raise OSError(f"IOCTL_DISK_GET_LENGTH_INFO failed on {device_path} (WinError {err}).")
        return int(out_buf.value)
    finally:
        kernel32.CloseHandle(handle)


def check_device_readable(device_path: str) -> tuple[bool, str | None]:
    """Test if the first 512-byte sector of a Windows device can be opened read-only."""
    try:
        with open(device_path, "rb") as fp:
            fp.read(512)
        return True, None
    except PermissionError:
        return False, "Administrator privileges required to read raw sectors."
    except OSError as exc:
        return False, str(exc)


def list_local_drives() -> List[LocalDriveInfo]:
    """Enumerate Windows physical disks and logical drive letters."""
    ps_script = (
        "$disks = Get-CimInstance Win32_DiskDrive | ForEach-Object { "
        "[PSCustomObject]@{ Path = $_.DeviceID; Label = ($_.Model + ' (' + $_.InterfaceType + ')'); Kind = 'physical'; Size = [int64]$_.Size } }; "
        "$vols = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2 OR DriveType=3' | ForEach-Object { "
        "[PSCustomObject]@{ Path = ('\\\\.\\' + $_.DeviceID); Label = ('Local Volume ' + $_.DeviceID + $(if($_.VolumeName){' ['+$_.VolumeName+']'}else{''})); Kind = 'volume'; Size = [int64]$_.Size } }; "
        "@($disks) + @($vols) | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        raw = proc.stdout.strip()
        if not raw:
            return []
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            parsed = [parsed]
    except Exception:
        return []

    results: List[LocalDriveInfo] = []
    for item in parsed:
        dev_path = str(item.get("Path", ""))
        if not is_local_device_path(dev_path):
            continue
        size = int(item.get("Size") or 0)
        readable, err = check_device_readable(dev_path)
        results.append(
            LocalDriveInfo(
                device_path=dev_path,
                label=str(item.get("Label") or dev_path),
                kind=str(item.get("Kind") or "physical"),
                size_bytes=size,
                readable=readable,
                access_error=err,
            )
        )
    return results
