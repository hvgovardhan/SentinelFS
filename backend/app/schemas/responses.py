"""Pydantic response schemas for SentinelFS REST API."""

from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel


class UnallocatedRegionResponse(BaseModel):
    start_lba: int
    end_lba: int
    size_bytes: int


class PartitionResponse(BaseModel):
    id: int
    investigation_id: str
    partition_number: int
    start_sector: int
    end_sector: int
    size: int
    partition_type: str
    filesystem: str
    mount_status: str
    encryption_status: str
    encryption_format: Optional[str] = None
    encryption_signature: Optional[str] = None
    encryption_confidence: Optional[str] = None
    encryption_evidence: Optional[str] = None
    classification: str
    visual_category: str
    classification_explanation: Optional[str] = None
    warnings: List[str] = []


class FindingResponse(BaseModel):
    id: int
    investigation_id: str
    partition_id: Optional[int] = None
    finding_code: str
    finding_type: str
    title: str
    severity: str
    description: str
    evidence: str
    affected_range: str
    reason: str
    recommendation: str


class AnalysisLogResponse(BaseModel):
    id: int
    investigation_id: str
    event: str
    timestamp: datetime
    status: str
    details: Optional[str] = None


class InvestigationResponse(BaseModel):
    id: str
    image_filename: str
    image_size: int
    sha256_hash: str
    post_analysis_sha256: Optional[str] = None
    integrity_status: str
    partition_scheme: Optional[str] = None
    upload_timestamp: datetime
    analysis_status: str
    completion_timestamp: Optional[datetime] = None
    error_message: Optional[str] = None
    unallocated_regions: List[UnallocatedRegionResponse] = []
    partition_count: int = 0
    finding_count: int = 0
    encrypted_count: int = 0
    unknown_count: int = 0


class StatusResponse(BaseModel):
    investigation_id: str
    analysis_status: str
    integrity_status: str
    completion_timestamp: Optional[datetime] = None
    error_message: Optional[str] = None
    logs: List[AnalysisLogResponse] = []


class IntegrityResponse(BaseModel):
    investigation_id: str
    image_filename: str
    pre_analysis_sha256: str
    post_analysis_sha256: Optional[str] = None
    integrity_status: str
    note: str


class SectorHexRow(BaseModel):
    offset: str
    hex_bytes: str
    ascii_text: str


class SectorViewResponse(BaseModel):
    investigation_id: str
    lba: int
    sector_size: int
    total_sectors: int
    byte_offset: int
    rows: List[SectorHexRow]
