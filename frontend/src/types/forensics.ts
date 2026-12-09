export interface UnallocatedRegion {
  start_lba: number;
  end_lba: number;
  size_bytes: number;
}

export interface Investigation {
  id: string;
  image_filename: string;
  image_size: number;
  sha256_hash: string;
  post_analysis_sha256: string | null;
  integrity_status: string;
  partition_scheme: string | null;
  upload_timestamp: string;
  analysis_status: 'UPLOADED' | 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED';
  completion_timestamp: string | null;
  error_message: string | null;
  unallocated_regions: UnallocatedRegion[];
  partition_count: number;
  finding_count: number;
  encrypted_count: number;
  unknown_count: number;
}

export interface Partition {
  id: number;
  investigation_id: string;
  partition_number: number;
  start_sector: number;
  end_sector: number;
  size: number;
  partition_type: string;
  filesystem: string;
  mount_status: string;
  encryption_status: string;
  encryption_format: string | null;
  encryption_signature: string | null;
  encryption_confidence: string | null;
  encryption_evidence: string | null;
  classification: string;
  visual_category: 'normal' | 'system' | 'encrypted' | 'anomaly' | 'unknown';
  classification_explanation: string | null;
  warnings: string[];
}

export interface Finding {
  id: number;
  investigation_id: string;
  partition_id: number | null;
  finding_code: string;
  finding_type: string;
  title: string;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH';
  description: string;
  evidence: string;
  affected_range: string;
  reason: string;
  recommendation: string;
}

export interface AnalysisLog {
  id: number;
  investigation_id: string;
  event: string;
  timestamp: string;
  status: string;
  details: string | null;
}

export interface AnalysisStatusResponse {
  investigation_id: string;
  analysis_status: string;
  integrity_status: string;
  completion_timestamp: string | null;
  error_message: string | null;
  logs: AnalysisLog[];
}

export interface IntegrityResponse {
  investigation_id: string;
  image_filename: string;
  pre_analysis_sha256: string;
  post_analysis_sha256: string | null;
  integrity_status: string;
  note: string;
}

export interface LocalDrive {
  device_path: string;
  label: string;
  kind: 'physical' | 'volume';
  size_bytes: number;
  readable: boolean;
  access_error: string | null;
}

export interface LocalDrivesResponse {
  is_admin: boolean;
  drives: LocalDrive[];
}

export interface SectorHexRow {
  offset: string;
  hex_bytes: string;
  ascii_text: string;
}

export interface SectorViewResponse {
  investigation_id: string;
  lba: number;
  sector_size: number;
  total_sectors: number;
  byte_offset: number;
  rows: SectorHexRow[];
}
