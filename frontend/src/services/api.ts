import type {
  AnalysisStatusResponse,
  Finding,
  IntegrityResponse,
  Investigation,
  LocalDrivesResponse,
  Partition,
  SectorViewResponse,
} from '../types/forensics';

const API_BASE = '/api';

async function handleResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || `Request failed (${res.status})`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  async listInvestigations(): Promise<Investigation[]> {
    const res = await fetch(`${API_BASE}/investigations`);
    return handleResponse<Investigation[]>(res);
  },

  async getInvestigation(id: string): Promise<Investigation> {
    const res = await fetch(`${API_BASE}/investigations/${encodeURIComponent(id)}`);
    return handleResponse<Investigation>(res);
  },

  uploadImage(
    file: File,
    onProgress?: (percent: number) => void
  ): Promise<Investigation> {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', `${API_BASE}/investigations/upload`);

      xhr.upload.onprogress = (event) => {
        if (event.lengthComputable && onProgress) {
          onProgress(Math.round((event.loaded / event.total) * 100));
        }
      };

      xhr.onload = () => {
        try {
          const data = JSON.parse(xhr.responseText);
          if (xhr.status >= 200 && xhr.status < 300) {
            resolve(data as Investigation);
          } else {
            reject(new Error(data.detail || `Upload failed (${xhr.status})`));
          }
        } catch {
          reject(new Error(`Upload failed (${xhr.status})`));
        }
      };

      xhr.onerror = () => reject(new Error('Network error during upload.'));

      const formData = new FormData();
      formData.append('file', file);
      xhr.send(formData);
    });
  },

  async deleteInvestigation(id: string): Promise<void> {
    const res = await fetch(`${API_BASE}/investigations/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    await handleResponse(res);
  },

  async startAnalysis(id: string): Promise<{ investigation_id: string; analysis_status: string }> {
    const res = await fetch(`${API_BASE}/investigations/${encodeURIComponent(id)}/analyze`, {
      method: 'POST',
    });
    return handleResponse(res);
  },

  async getStatus(id: string): Promise<AnalysisStatusResponse> {
    const res = await fetch(`${API_BASE}/investigations/${encodeURIComponent(id)}/status`);
    return handleResponse<AnalysisStatusResponse>(res);
  },

  async getPartitions(id: string): Promise<Partition[]> {
    const res = await fetch(`${API_BASE}/investigations/${encodeURIComponent(id)}/partitions`);
    return handleResponse<Partition[]>(res);
  },

  async getFindings(id: string): Promise<Finding[]> {
    const res = await fetch(`${API_BASE}/investigations/${encodeURIComponent(id)}/findings`);
    return handleResponse<Finding[]>(res);
  },

  async checkIntegrity(id: string): Promise<IntegrityResponse> {
    const res = await fetch(`${API_BASE}/investigations/${encodeURIComponent(id)}/integrity`);
    return handleResponse<IntegrityResponse>(res);
  },

  getReportDownloadUrl(id: string): string {
    return `${API_BASE}/investigations/${encodeURIComponent(id)}/report`;
  },

  async getLocalDrives(): Promise<LocalDrivesResponse> {
    const res = await fetch(`${API_BASE}/investigations/local-drives`);
    return handleResponse<LocalDrivesResponse>(res);
  },

  async attachLocalDrive(devicePath: string, label?: string): Promise<Investigation> {
    const res = await fetch(`${API_BASE}/investigations/local-drive`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ device_path: devicePath, label }),
    });
    return handleResponse<Investigation>(res);
  },

  async getSector(id: string, lba: number): Promise<SectorViewResponse> {
    const res = await fetch(
      `${API_BASE}/investigations/${encodeURIComponent(id)}/sector?lba=${encodeURIComponent(lba)}`
    );
    return handleResponse<SectorViewResponse>(res);
  },
};

export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, i);
  return `${val.toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
}
