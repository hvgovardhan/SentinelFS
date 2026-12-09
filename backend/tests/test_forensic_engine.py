"""Unit & integration tests for SentinelFS forensic engine and FastAPI endpoints."""

import sys
from pathlib import Path

from fastapi.testclient import TestClient

# Ensure backend/ and test_images/ are importable
ROOT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT_DIR / "backend"))
sys.path.insert(0, str(ROOT_DIR / "test_images"))

from app.analysis.partition_analyzer import analyze_disk_image  # noqa: E402
from app.core.integrity import compute_sha256, verify_integrity  # noqa: E402
from app.core.local_drives import is_local_device_path  # noqa: E402
from app.main import app  # noqa: E402
from generate_test_images import generate_all  # noqa: E402


def test_forensic_engine_on_synthetic_images(tmp_path: Path):
    images = {p.name: p for p in generate_all(tmp_path)}

    # 1. Valid MBR multi-partition + deleted remnant
    mbr_res = analyze_disk_image(images["mbr_multi_with_remnant.img"])
    assert mbr_res.scheme == "MBR"
    assert len(mbr_res.partitions) == 2
    assert mbr_res.partitions[0].filesystem == "NTFS"
    assert mbr_res.partitions[1].filesystem == "ext4"
    finding_types = {f.finding_type for f in mbr_res.findings}
    assert "UNUSUAL_UNALLOCATED_REGION" in finding_types
    assert "DELETED_PARTITION_REMNANT" in finding_types

    # 2. Valid GPT + BitLocker + LUKS1 + Unknown
    gpt_res = analyze_disk_image(images["gpt_encrypted_and_unknown.dd"])
    assert gpt_res.scheme == "GPT"
    assert len(gpt_res.partitions) == 4
    assert gpt_res.partitions[0].classification == "EFI System"
    assert gpt_res.partitions[1].encryption_result.encryption_format == "BitLocker"
    assert gpt_res.partitions[2].encryption_result.encryption_format == "LUKS1"
    assert gpt_res.partitions[3].classification == "Unknown"
    assert any(f.finding_type == "UNKNOWN_PARTITION_TYPE" for f in gpt_res.findings)

    # 3. Corrupted GPT CRC32
    bad_gpt = analyze_disk_image(images["gpt_corrupted_crc.dd"])
    assert bad_gpt.scheme == "GPT"
    assert any("CRC32" in w for w in bad_gpt.table_warnings)

    # 4. Overlapping partitions + type/FS mismatch
    overlap_res = analyze_disk_image(images["mbr_overlapping_mismatch.img"])
    ftypes = {f.finding_type for f in overlap_res.findings}
    assert "OVERLAPPING_PARTITIONS" in ftypes
    assert "METADATA_INCONSISTENCY" in ftypes

    # 5. Corrupted image without partition table
    corrupt_res = analyze_disk_image(images["corrupted_no_table.img"])
    assert corrupt_res.scheme == "UNKNOWN"
    assert len(corrupt_res.partitions) == 0


def test_sha256_integrity_verification(tmp_path: Path):
    img = tmp_path / "sample.img"
    img.write_bytes(b"\x00" * 1024)
    digest = compute_sha256(img)
    status, actual = verify_integrity(img, digest)
    assert status == "VERIFIED"
    assert actual == digest

    # Modify 1 byte -> must fail verification
    img.write_bytes(b"\x01" + b"\x00" * 1023)
    bad_status, _ = verify_integrity(img, digest)
    assert bad_status == "VERIFICATION FAILED"


def test_end_to_end_api_workflow(tmp_path: Path):
    images = {p.name: p for p in generate_all(tmp_path)}
    gpt_file = images["gpt_encrypted_and_unknown.dd"]

    with TestClient(app) as client:
        # Health
        h = client.get("/api/health")
        assert h.status_code == 200
        assert h.json()["read_only_mode"] is True

        # Reject invalid extension
        bad_up = client.post(
            "/api/investigations/upload",
            files={"file": ("malware.exe", b"MZ" + b"\x00" * 1024, "application/octet-stream")},
        )
        assert bad_up.status_code == 400

        # Upload valid GPT image
        with open(gpt_file, "rb") as fp:
            up = client.post(
                "/api/investigations/upload",
                files={"file": ("gpt_encrypted_and_unknown.dd", fp, "application/octet-stream")},
            )
        assert up.status_code == 201
        inv = up.json()
        inv_id = inv["id"]
        assert inv["analysis_status"] == "UPLOADED"

        # Trigger analysis (TestClient runs BackgroundTasks synchronously before returning)
        an = client.post(f"/api/investigations/{inv_id}/analyze")
        assert an.status_code == 202

        st = client.get(f"/api/investigations/{inv_id}/status")
        assert st.status_code == 200
        assert st.json()["analysis_status"] == "COMPLETED"
        assert st.json()["integrity_status"] == "VERIFIED"

        parts = client.get(f"/api/investigations/{inv_id}/partitions").json()
        assert len(parts) == 4

        fnds = client.get(f"/api/investigations/{inv_id}/findings").json()
        assert len(fnds) >= 1

        # Integrity check
        integ = client.get(f"/api/investigations/{inv_id}/integrity")
        assert integ.status_code == 200
        assert integ.json()["integrity_status"] == "VERIFIED"

        # Sector hex viewer check (LBA 1 = GPT header)
        sec = client.get(f"/api/investigations/{inv_id}/sector?lba=1")
        assert sec.status_code == 200
        sec_data = sec.json()
        assert sec_data["sector_size"] == 512
        assert len(sec_data["rows"]) == 32
        assert "EFI PART" in sec_data["rows"][0]["ascii_text"]

        # PDF report download
        pdf = client.get(f"/api/investigations/{inv_id}/report")
        assert pdf.status_code == 200
        assert pdf.headers["content-type"] == "application/pdf"
        assert pdf.content[:4] == b"%PDF"

        # Cleanup
        dl = client.delete(f"/api/investigations/{inv_id}")
        assert dl.status_code == 200


def test_local_drive_path_validation_and_endpoint():
    assert is_local_device_path(r"\\.\PhysicalDrive0") is True
    assert is_local_device_path(r"\\.\C:") is True
    assert is_local_device_path(r"\\.\D:") is True
    assert is_local_device_path(r"C:\Windows\System32") is False
    assert is_local_device_path(r"\\.\PhysicalDrive0\..\evil") is False

    with TestClient(app) as client:
        res = client.get("/api/investigations/local-drives")
        assert res.status_code == 200
        body = res.json()
        assert "is_admin" in body
        assert isinstance(body["drives"], list)

