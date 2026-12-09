import React, { useEffect, useState } from 'react';
import { Play, Download, ShieldCheck, AlertCircle, Lock, Info, HardDrive, ChevronLeft, ChevronRight } from 'lucide-react';
import type {
  Finding,
  Investigation,
  Partition,
  SectorViewResponse,
  UnallocatedRegion,
} from '../types/forensics';
import { api, formatBytes } from '../services/api';
import { DiskMap } from '../components/DiskMap';
import { AnalysisStatusBadge, IntegrityBadge, SeverityBadge } from '../components/StatusBadge';

interface DiskAnalyzerPageProps {
  investigations: Investigation[];
  selectedId: string | null;
  onSelectInvestigation: (id: string) => void;
  onRefresh: () => Promise<void>;
}

type InspectorTab = 'properties' | 'encryption' | 'findings' | 'hex';

const ACCENT_BORDER: Record<string, string> = {
  normal: 'border-l-emerald-400',
  system: 'border-l-blue-400',
  encrypted: 'border-l-amber-400',
  anomaly: 'border-l-rose-400',
  unknown: 'border-l-violet-400',
};

export const DiskAnalyzerPage: React.FC<DiskAnalyzerPageProps> = ({
  investigations,
  selectedId,
  onSelectInvestigation,
  onRefresh,
}) => {
  const currentInv = investigations.find((i) => i.id === selectedId) || investigations[0] || null;
  const [partitions, setPartitions] = useState<Partition[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedPartition, setSelectedPartition] = useState<Partition | null>(null);
  const [selectedUnallocated, setSelectedUnallocated] = useState<UnallocatedRegion | null>(null);
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('properties');
  const [loading, setLoading] = useState(false);
  const [hexLba, setHexLba] = useState<number>(0);
  const [sectorData, setSectorData] = useState<SectorViewResponse | null>(null);
  const [hexError, setHexError] = useState<string | null>(null);
  const [hexLoading, setHexLoading] = useState(false);

  const loadSector = async (invId: string, lba: number) => {
    setHexLoading(true);
    setHexError(null);
    try {
      const res = await api.getSector(invId, Math.max(0, lba));
      setSectorData(res);
      setHexLba(res.lba);
    } catch (err) {
      setHexError(err instanceof Error ? err.message : 'Unable to read sector.');
    } finally {
      setHexLoading(false);
    }
  };

  const loadDetails = async (invId: string) => {
    setLoading(true);
    try {
      const [parts, fnds] = await Promise.all([
        api.getPartitions(invId),
        api.getFindings(invId),
      ]);
      setPartitions(parts);
      setFindings(fnds);
      setSelectedPartition(parts[0] || null);
      setSelectedUnallocated(null);
      setInspectorTab('properties');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (currentInv?.id) {
      loadDetails(currentInv.id);
    } else {
      setPartitions([]);
      setFindings([]);
      setSelectedPartition(null);
    }
  }, [currentInv?.id, currentInv?.analysis_status]);

  useEffect(() => {
    if (!currentInv) return;
    if (currentInv.analysis_status !== 'QUEUED' && currentInv.analysis_status !== 'RUNNING') {
      return;
    }
    const timer = setInterval(async () => {
      await onRefresh();
    }, 1500);
    return () => clearInterval(timer);
  }, [currentInv?.id, currentInv?.analysis_status]);

  useEffect(() => {
    if (currentInv?.id && inspectorTab === 'hex') {
      const targetLba = selectedPartition
        ? selectedPartition.start_sector
        : selectedUnallocated
        ? selectedUnallocated.start_lba
        : hexLba;
      loadSector(currentInv.id, targetLba);
    }
  }, [currentInv?.id, inspectorTab, selectedPartition?.id, selectedUnallocated?.start_lba]);

  const handleRunAnalysis = async () => {
    if (!currentInv) return;
    await api.startAnalysis(currentInv.id);
    await onRefresh();
  };

  if (!currentInv) {
    return (
      <div className="rounded-3xl glass-card border-dashed p-12 text-center">
        <HardDrive className="h-10 w-10 text-zinc-500 mx-auto mb-3" />
        <p className="text-base font-medium text-zinc-200">No investigation selected</p>
        <p className="text-sm text-zinc-400 mt-1">
          Open Evidence to upload a `.img`/`.dd` file or scan a local Windows drive.
        </p>
      </div>
    );
  }

  const isScanning =
    currentInv.analysis_status === 'QUEUED' || currentInv.analysis_status === 'RUNNING';

  const partitionFindings = selectedPartition
    ? findings.filter((f) => f.partition_id === selectedPartition.id)
    : [];

  return (
    <div className="space-y-5">
      {/* Top Workbench Header */}
      <div className="rounded-2xl glass-panel px-5 py-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <select
            value={currentInv.id}
            onChange={(e) => onSelectInvestigation(e.target.value)}
            className="rounded-xl border border-white/10 bg-[#141418] px-3.5 py-2 text-sm font-medium text-zinc-100 focus:outline-none focus:border-emerald-400"
          >
            {investigations.map((inv) => (
              <option key={inv.id} value={inv.id}>
                {inv.image_filename} ({inv.id})
              </option>
            ))}
          </select>
          <IntegrityBadge status={currentInv.integrity_status} />
          <AnalysisStatusBadge status={currentInv.analysis_status} />
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <span className="hidden md:inline text-xs font-mono text-zinc-400 mr-2">
            {currentInv.partition_scheme || 'Unscanned'} · {formatBytes(currentInv.image_size)}
          </span>
          <button
            type="button"
            onClick={handleRunAnalysis}
            disabled={isScanning}
            className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-emerald-400 to-teal-400 hover:from-emerald-300 hover:to-teal-300 disabled:opacity-50 text-zinc-950 font-semibold text-xs px-4 py-2 shadow-md shadow-emerald-500/20 transition-all cursor-pointer"
          >
            <Play className="h-3.5 w-3.5" />
            {currentInv.analysis_status === 'COMPLETED' ? 'Re-run Scan' : 'Start Scan'}
          </button>
          {currentInv.analysis_status === 'COMPLETED' && (
            <a
              href={api.getReportDownloadUrl(currentInv.id)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-white/10 bg-white/[0.04] hover:bg-white/[0.08] text-zinc-200 text-xs font-medium px-3.5 py-2 transition-colors"
            >
              <Download className="h-3.5 w-3.5" />
              Export PDF
            </a>
          )}
        </div>
      </div>

      {/* Full-Width Visual Disk Map */}
      <DiskMap
        imageSize={currentInv.image_size}
        partitions={partitions}
        unallocatedRegions={currentInv.unallocated_regions}
        selectedPartitionId={selectedPartition?.id ?? null}
        onSelectPartition={(p) => {
          setSelectedPartition(p);
          setSelectedUnallocated(null);
        }}
        selectedUnallocated={selectedUnallocated}
        onSelectUnallocated={(r) => {
          setSelectedUnallocated(r);
          setSelectedPartition(null);
        }}
        isScanning={isScanning}
      />

      {/* Master-Detail Split Workbench */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left Master Navigator (5 cols) */}
        <div className="lg:col-span-5 rounded-2xl glass-card p-4 space-y-3">
          <div className="flex items-center justify-between px-1">
            <h2 className="text-sm font-semibold text-zinc-100">
              Regions ({partitions.length + currentInv.unallocated_regions.length})
            </h2>
            <span className="text-[11px] text-zinc-400">Select to inspect</span>
          </div>

          {partitions.length === 0 && currentInv.unallocated_regions.length === 0 ? (
            <div className="p-8 text-center text-xs text-zinc-400">
              {currentInv.analysis_status === 'COMPLETED'
                ? 'No partitions detected in this target.'
                : 'Click "Start Scan" above to map partitions.'}
            </div>
          ) : (
            <div className="space-y-2 max-h-[420px] overflow-y-auto pr-1">
              {partitions.map((p) => {
                const active = selectedPartition?.id === p.id;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => {
                      setSelectedPartition(p);
                      setSelectedUnallocated(null);
                    }}
                    className={`w-full text-left rounded-xl border border-l-4 p-3 transition-all cursor-pointer ${
                      ACCENT_BORDER[p.visual_category] || 'border-l-violet-400'
                    } ${
                      active
                        ? 'bg-emerald-500/12 border-emerald-400/30 shadow-sm'
                        : 'bg-white/[0.02] border-white/[0.06] hover:bg-white/[0.05]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-zinc-100">
                        Partition {p.partition_number} · {p.classification}
                      </span>
                      <span className="text-xs font-mono text-zinc-300">
                        {formatBytes(p.size)}
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2 mt-1.5 text-[11px] text-zinc-400">
                      <span className="font-mono">
                        LBA {p.start_sector.toLocaleString()}–{p.end_sector.toLocaleString()}
                      </span>
                      <span className="flex items-center gap-1.5">
                        {p.encryption_format && (
                          <span className="text-amber-300 inline-flex items-center gap-0.5">
                            <Lock className="h-3 w-3" /> {p.encryption_format}
                          </span>
                        )}
                        <span className="px-1.5 py-0.5 rounded bg-white/[0.06] text-zinc-200">
                          {p.filesystem}
                        </span>
                      </span>
                    </div>
                  </button>
                );
              })}

              {currentInv.unallocated_regions.map((r, idx) => {
                const active =
                  selectedUnallocated?.start_lba === r.start_lba &&
                  selectedUnallocated?.end_lba === r.end_lba;
                return (
                  <button
                    key={`unalloc-${idx}-${r.start_lba}`}
                    type="button"
                    onClick={() => {
                      setSelectedUnallocated(r);
                      setSelectedPartition(null);
                    }}
                    className={`w-full text-left rounded-xl border border-l-4 border-l-zinc-500 p-3 transition-all cursor-pointer ${
                      active
                        ? 'bg-emerald-500/12 border-emerald-400/30'
                        : 'bg-white/[0.015] border-white/[0.05] hover:bg-white/[0.04]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-zinc-300">
                        Unallocated Space
                      </span>
                      <span className="text-xs font-mono text-zinc-400">
                        {formatBytes(r.size_bytes)}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-zinc-500 mt-1">
                      LBA {r.start_lba.toLocaleString()}–{r.end_lba.toLocaleString()}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Right Tabbed Deep Inspector (7 cols) */}
        <div className="lg:col-span-7 rounded-2xl glass-card p-5 flex flex-col justify-between">
          {loading ? (
            <div className="p-10 text-center text-sm text-zinc-400">Loading region details...</div>
          ) : selectedPartition ? (
            <div key={selectedPartition.id} className="space-y-5 animate-page-enter">
              <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-white/[0.06]">
                <div>
                  <h2 className="text-lg font-semibold text-zinc-100">
                    Partition {selectedPartition.partition_number}
                  </h2>
                  <p className="text-xs text-zinc-400 mt-0.5">{selectedPartition.partition_type}</p>
                </div>

                <div className="flex items-center gap-1 bg-black/35 p-1 rounded-xl border border-white/[0.06]">
                  {(['properties', 'encryption', 'findings', 'hex'] as InspectorTab[]).map((tab) => (
                    <button
                      key={tab}
                      type="button"
                      onClick={() => setInspectorTab(tab)}
                      className={`px-3 py-1 rounded-lg text-xs font-medium capitalize transition-colors cursor-pointer ${
                        inspectorTab === tab
                          ? 'bg-emerald-500/20 text-emerald-200 border border-emerald-400/30'
                          : 'text-zinc-400 hover:text-zinc-200 border border-transparent'
                      }`}
                    >
                      {tab === 'hex' ? 'Hex View' : tab}
                      {tab === 'findings' && partitionFindings.length > 0 && (
                        <span className="ml-1.5 px-1.5 py-0.2 rounded-full bg-rose-500/20 text-rose-300 text-[10px]">
                          {partitionFindings.length}
                        </span>
                      )}
                    </button>
                  ))}
                </div>
              </div>

              {inspectorTab === 'properties' && (
                <div className="space-y-4">
                  {selectedPartition.classification_explanation && (
                    <div className="rounded-xl bg-white/[0.03] border border-white/[0.07] p-3.5 text-xs text-zinc-300 flex gap-2.5">
                      <Info className="h-4 w-4 text-emerald-400 shrink-0 mt-0.5" />
                      <span>{selectedPartition.classification_explanation}</span>
                    </div>
                  )}

                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
                    {[
                      { label: 'Classification', value: selectedPartition.classification },
                      { label: 'Filesystem', value: selectedPartition.filesystem },
                      { label: 'Size', value: formatBytes(selectedPartition.size) },
                      {
                        label: 'Start LBA',
                        value: selectedPartition.start_sector.toLocaleString(),
                        mono: true,
                      },
                      {
                        label: 'End LBA',
                        value: selectedPartition.end_sector.toLocaleString(),
                        mono: true,
                      },
                      { label: 'Mount Status', value: selectedPartition.mount_status },
                    ].map((cell) => (
                      <div
                        key={cell.label}
                        className="rounded-xl bg-black/25 border border-white/[0.06] p-3"
                      >
                        <div className="text-[10px] uppercase tracking-wider text-zinc-400">
                          {cell.label}
                        </div>
                        <div
                          className={`text-xs font-medium text-zinc-100 mt-1 truncate ${
                            cell.mono ? 'font-mono' : ''
                          }`}
                        >
                          {cell.value}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {inspectorTab === 'encryption' && (
                <div className="rounded-2xl border border-white/[0.07] bg-black/25 p-5 space-y-3">
                  <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
                    {selectedPartition.encryption_status === 'Encryption metadata detected' ? (
                      <Lock className="h-4 w-4 text-amber-400" />
                    ) : (
                      <ShieldCheck className="h-4 w-4 text-emerald-400" />
                    )}
                    <span>{selectedPartition.encryption_status}</span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                    <div className="rounded-xl bg-white/[0.03] p-3 border border-white/[0.05]">
                      <div className="text-zinc-400">Format</div>
                      <div className="text-zinc-100 font-medium mt-1">
                        {selectedPartition.encryption_format || 'None'}
                      </div>
                    </div>
                    <div className="rounded-xl bg-white/[0.03] p-3 border border-white/[0.05]">
                      <div className="text-zinc-400">Signature</div>
                      <div className="text-zinc-100 font-mono mt-1">
                        {selectedPartition.encryption_signature || 'None'}
                      </div>
                    </div>
                    <div className="rounded-xl bg-white/[0.03] p-3 border border-white/[0.05]">
                      <div className="text-zinc-400">Confidence</div>
                      <div className="text-zinc-100 font-medium mt-1">
                        {selectedPartition.encryption_confidence || 'N/A'}
                      </div>
                    </div>
                  </div>
                  {selectedPartition.encryption_evidence && (
                    <p className="text-xs text-zinc-300 leading-relaxed">
                      {selectedPartition.encryption_evidence}
                    </p>
                  )}
                </div>
              )}

              {inspectorTab === 'findings' && (
                <div className="space-y-3">
                  {partitionFindings.length === 0 ? (
                    <div className="rounded-xl bg-black/25 border border-white/[0.06] p-8 text-center">
                      <ShieldCheck className="h-8 w-8 text-emerald-400 mx-auto mb-2" />
                      <p className="text-xs text-zinc-300">
                        No structural anomalies flagged for this partition.
                      </p>
                    </div>
                  ) : (
                    partitionFindings.map((f) => (
                      <div
                        key={f.id}
                        className="rounded-xl border border-white/[0.07] bg-black/25 p-4 space-y-2"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-sm font-medium text-zinc-100 flex items-center gap-2">
                            <AlertCircle className="h-4 w-4 text-rose-400" />
                            {f.title}
                          </span>
                          <SeverityBadge severity={f.severity} />
                        </div>
                        <p className="text-xs text-zinc-300">{f.description}</p>
                        <p className="text-[11px] text-zinc-400">
                          <strong className="text-zinc-300">Next Step:</strong> {f.recommendation}
                        </p>
                      </div>
                    ))
                  )}
                </div>
              )}

              {inspectorTab === 'hex' && (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => loadSector(currentInv.id, 0)}
                        className="px-2 py-1 rounded-lg bg-white/[0.05] hover:bg-white/[0.1] border border-white/10 text-[11px] text-zinc-300 cursor-pointer"
                      >
                        MBR (0)
                      </button>
                      <button
                        type="button"
                        onClick={() => loadSector(currentInv.id, 1)}
                        className="px-2 py-1 rounded-lg bg-white/[0.05] hover:bg-white/[0.1] border border-white/10 text-[11px] text-zinc-300 cursor-pointer"
                      >
                        GPT (1)
                      </button>
                      <button
                        type="button"
                        onClick={() => loadSector(currentInv.id, selectedPartition.start_sector)}
                        className="px-2 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-400/20 text-[11px] text-emerald-300 cursor-pointer"
                      >
                        Part Start ({selectedPartition.start_sector})
                      </button>
                    </div>

                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        onClick={() => loadSector(currentInv.id, Math.max(0, hexLba - 1))}
                        className="p-1 rounded-lg bg-white/[0.05] hover:bg-white/[0.1] border border-white/10 text-zinc-300 cursor-pointer"
                        title="Previous Sector"
                      >
                        <ChevronLeft className="h-3.5 w-3.5" />
                      </button>
                      <input
                        type="number"
                        min={0}
                        value={hexLba}
                        onChange={(e) => setHexLba(Math.max(0, Number(e.target.value) || 0))}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') loadSector(currentInv.id, hexLba);
                        }}
                        className="w-24 rounded-lg border border-white/10 bg-black/40 px-2 py-1 text-xs font-mono text-zinc-100 focus:outline-none focus:border-emerald-400"
                      />
                      <button
                        type="button"
                        onClick={() => loadSector(currentInv.id, hexLba)}
                        className="px-2 py-1 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] border border-white/10 text-[11px] text-zinc-200 cursor-pointer"
                      >
                        Go
                      </button>
                      <button
                        type="button"
                        onClick={() => loadSector(currentInv.id, hexLba + 1)}
                        className="p-1 rounded-lg bg-white/[0.05] hover:bg-white/[0.1] border border-white/10 text-zinc-300 cursor-pointer"
                        title="Next Sector"
                      >
                        <ChevronRight className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  {hexError ? (
                    <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
                      {hexError}
                    </div>
                  ) : hexLoading ? (
                    <div className="p-6 text-center text-xs text-zinc-400">Reading raw sector...</div>
                  ) : sectorData ? (
                    <div className="rounded-xl border border-white/[0.07] bg-black/45 p-3 font-mono text-[11px] overflow-x-auto max-h-[300px] overflow-y-auto">
                      <div className="text-zinc-500 mb-2 flex justify-between">
                        <span>LBA {sectorData.lba.toLocaleString()} (Offset 0x{sectorData.byte_offset.toString(16).toUpperCase()})</span>
                        <span>512 bytes</span>
                      </div>
                      <div className="space-y-0.5">
                        {sectorData.rows.map((r) => (
                          <div key={r.offset} className="flex gap-4 whitespace-pre leading-5 hover:bg-white/[0.03] px-1 rounded">
                            <span className="text-emerald-400/80 select-none">{r.offset}</span>
                            <span className="text-zinc-300">{r.hex_bytes.padEnd(47, ' ')}</span>
                            <span className="text-amber-300/85 border-l border-white/10 pl-3">{r.ascii_text}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : null}
                </div>
              )}
            </div>
          ) : selectedUnallocated ? (
            <div className="space-y-4 animate-page-enter">
              <h2 className="text-lg font-semibold text-zinc-100">Unallocated Storage Region</h2>
              <p className="text-xs text-zinc-400">
                This sector range is not assigned to any partition in the partition table.
              </p>
              <div className="grid grid-cols-3 gap-3">
                <div className="rounded-xl bg-black/25 border border-white/[0.06] p-3">
                  <div className="text-[10px] uppercase text-zinc-400">Size</div>
                  <div className="text-xs font-medium text-zinc-100 mt-1">
                    {formatBytes(selectedUnallocated.size_bytes)}
                  </div>
                </div>
                <div className="rounded-xl bg-black/25 border border-white/[0.06] p-3">
                  <div className="text-[10px] uppercase text-zinc-400">Start LBA</div>
                  <div className="text-xs font-mono text-zinc-100 mt-1">
                    {selectedUnallocated.start_lba.toLocaleString()}
                  </div>
                </div>
                <div className="rounded-xl bg-black/25 border border-white/[0.06] p-3">
                  <div className="text-[10px] uppercase text-zinc-400">End LBA</div>
                  <div className="text-xs font-mono text-zinc-100 mt-1">
                    {selectedUnallocated.end_lba.toLocaleString()}
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="p-10 text-center text-xs text-zinc-400">
              Select a partition or unallocated block from the left list or disk map.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
