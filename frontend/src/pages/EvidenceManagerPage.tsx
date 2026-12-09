import React, { useEffect, useRef, useState } from 'react';
import { UploadCloud, Play, Trash2, Eye, Copy, Check, HardDrive, ShieldAlert } from 'lucide-react';
import type { Investigation, LocalDrive } from '../types/forensics';
import { api, formatBytes } from '../services/api';
import { AnalysisStatusBadge, IntegrityBadge } from '../components/StatusBadge';

interface EvidenceManagerPageProps {
  investigations: Investigation[];
  onRefresh: () => Promise<void>;
  onOpenInvestigation: (id: string) => void;
}

export const EvidenceManagerPage: React.FC<EvidenceManagerPageProps> = ({
  investigations,
  onRefresh,
  onOpenInvestigation,
}) => {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [localDrives, setLocalDrives] = useState<LocalDrive[]>([]);
  const [isAdmin, setIsAdmin] = useState<boolean>(true);
  const [scanningDrive, setScanningDrive] = useState<string | null>(null);

  useEffect(() => {
    api
      .getLocalDrives()
      .then((res) => {
        setLocalDrives(res.drives);
        setIsAdmin(res.is_admin);
      })
      .catch(() => {
        setLocalDrives([]);
      });
  }, []);

  const handleScanLocalDrive = async (drive: LocalDrive) => {
    setErrorMsg(null);
    setScanningDrive(drive.device_path);
    try {
      const inv = await api.attachLocalDrive(drive.device_path, drive.label);
      await api.startAnalysis(inv.id);
      await onRefresh();
      onOpenInvestigation(inv.id);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to scan local drive.');
    } finally {
      setScanningDrive(null);
    }
  };

  const handleFile = async (file: File) => {
    setErrorMsg(null);
    setUploading(true);
    setUploadProgress(0);
    try {
      await api.uploadImage(file, setUploadProgress);
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Upload failed.');
    } finally {
      setUploading(false);
    }
  };

  const handleStartAnalysis = async (id: string) => {
    setErrorMsg(null);
    try {
      await api.startAnalysis(id);
      await onRefresh();
      onOpenInvestigation(id);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to start analysis.');
    }
  };

  const handleDelete = async (id: string) => {
    setErrorMsg(null);
    try {
      await api.deleteInvestigation(id);
      await onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to delete investigation.');
    }
  };

  const copyHash = (id: string, hash: string) => {
    navigator.clipboard.writeText(hash);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-semibold text-zinc-100 tracking-tight">Evidence Manager</h1>
        <p className="text-sm text-zinc-400 mt-1">
          Ingest disk images or attach local Windows drives in strict read-only mode.
        </p>
      </div>

      {errorMsg && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 backdrop-blur-md px-4 py-3 text-sm text-rose-200">
          {errorMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left Column: Ingestion Sources */}
        <div className="lg:col-span-5 space-y-5">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setIsDragging(false);
              const file = e.dataTransfer.files?.[0];
              if (file) handleFile(file);
            }}
            onClick={() => !uploading && fileInputRef.current?.click()}
            className={`rounded-2xl border-2 border-dashed p-7 text-center transition-all duration-200 cursor-pointer ${
              isDragging
                ? 'border-emerald-400 bg-emerald-500/10 scale-[1.01]'
                : 'border-white/15 glass-card hover:border-emerald-400/40'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".img,.dd,.raw"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) handleFile(file);
                e.target.value = '';
              }}
            />
            <div className="h-11 w-11 rounded-2xl bg-emerald-500/15 border border-emerald-400/25 flex items-center justify-center mx-auto mb-3">
              <UploadCloud className="h-5 w-5 text-emerald-300" />
            </div>
            <p className="text-sm font-medium text-zinc-100">
              {uploading ? `Streaming & hashing... ${uploadProgress}%` : 'Drop .img, .dd, or .raw image'}
            </p>
            <p className="text-xs text-zinc-400 mt-1">Click to browse local files</p>
            {uploading && (
              <div className="mt-4 h-1.5 rounded-full bg-white/10 overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-emerald-400 to-teal-400 transition-all duration-200"
                  style={{ width: `${uploadProgress}%` }}
                />
              </div>
            )}
          </div>

          {/* Local Windows Storage */}
          <div className="rounded-2xl glass-card p-5 space-y-3.5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
                <HardDrive className="h-4 w-4 text-emerald-400" />
                Local Windows Drives
              </h2>
              {!isAdmin && (
                <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/10 border border-amber-400/25 px-2.5 py-0.5 text-[10px] text-amber-300">
                  <ShieldAlert className="h-3 w-3" />
                  Admin required
                </span>
              )}
            </div>

            {localDrives.length === 0 ? (
              <p className="text-xs text-zinc-400">No local drives detected.</p>
            ) : (
              <div className="space-y-2 max-h-[300px] overflow-y-auto pr-1">
                {localDrives.map((d) => (
                  <div
                    key={d.device_path}
                    className="rounded-xl border border-white/[0.07] bg-black/25 p-3 flex items-center justify-between gap-2.5"
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-zinc-100 truncate">{d.label}</div>
                      <div className="text-[11px] text-zinc-400 font-mono truncate">
                        {d.device_path} · {formatBytes(d.size_bytes)}
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={!d.readable || scanningDrive === d.device_path}
                      onClick={() => handleScanLocalDrive(d)}
                      title={d.access_error || 'Scan drive read-only'}
                      className="shrink-0 inline-flex items-center gap-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-400/20 disabled:opacity-40 disabled:cursor-not-allowed text-emerald-300 px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer"
                    >
                      <Play className="h-3 w-3" />
                      {scanningDrive === d.device_path ? '...' : 'Scan'}
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Right Column: Evidence Queue Cards */}
        <div className="lg:col-span-7 rounded-2xl glass-card p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-zinc-100">
              Evidence Queue ({investigations.length})
            </h2>
          </div>

          {investigations.length === 0 ? (
            <div className="rounded-xl border border-dashed border-white/10 bg-black/20 p-10 text-center text-sm text-zinc-400">
              No evidence targets ingested yet.
            </div>
          ) : (
            <div className="space-y-3">
              {investigations.map((inv) => (
                <div
                  key={inv.id}
                  className="rounded-xl border border-white/[0.07] bg-black/25 hover:bg-white/[0.03] transition-colors p-4 flex flex-wrap items-center justify-between gap-4"
                >
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-zinc-100 truncate">
                        {inv.image_filename}
                      </span>
                      <span className="text-[11px] font-mono text-zinc-500">{inv.id}</span>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
                      <span>{formatBytes(inv.image_size)}</span>
                      <span>·</span>
                      <span className="inline-flex items-center gap-1 font-mono text-[11px] text-zinc-300">
                        {inv.sha256_hash.length > 20
                          ? `${inv.sha256_hash.slice(0, 14)}...`
                          : inv.sha256_hash}
                        <button
                          type="button"
                          onClick={() => copyHash(inv.id, inv.sha256_hash)}
                          className="text-zinc-400 hover:text-zinc-200 cursor-pointer"
                          title="Copy SHA-256"
                        >
                          {copiedId === inv.id ? (
                            <Check className="h-3 w-3 text-emerald-400" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                        </button>
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 pt-0.5">
                      <AnalysisStatusBadge status={inv.analysis_status} />
                      <IntegrityBadge status={inv.integrity_status} />
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    {inv.analysis_status !== 'RUNNING' && inv.analysis_status !== 'QUEUED' && (
                      <button
                        type="button"
                        onClick={() => handleStartAnalysis(inv.id)}
                        className="inline-flex items-center gap-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-400/20 text-emerald-300 px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer"
                      >
                        <Play className="h-3.5 w-3.5" />
                        {inv.analysis_status === 'COMPLETED' ? 'Re-scan' : 'Analyze'}
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => onOpenInvestigation(inv.id)}
                      className="inline-flex items-center gap-1 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] border border-white/10 text-zinc-200 px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer"
                    >
                      <Eye className="h-3.5 w-3.5" />
                      Inspect
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDelete(inv.id)}
                      title="Delete Investigation"
                      className="inline-flex items-center rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-400/20 text-rose-300 p-1.5 transition-colors cursor-pointer"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
