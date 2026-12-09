import React, { useMemo } from 'react';
import type { Partition, UnallocatedRegion } from '../types/forensics';
import { formatBytes } from '../services/api';

interface DiskMapProps {
  imageSize: number;
  partitions: Partition[];
  unallocatedRegions: UnallocatedRegion[];
  selectedPartitionId: number | null;
  onSelectPartition: (partition: Partition) => void;
  selectedUnallocated?: UnallocatedRegion | null;
  onSelectUnallocated?: (region: UnallocatedRegion) => void;
  isScanning?: boolean;
}

type DiskSegment =
  | {
      kind: 'partition';
      key: string;
      startLba: number;
      sizeBytes: number;
      partition: Partition;
    }
  | {
      kind: 'unallocated';
      key: string;
      startLba: number;
      sizeBytes: number;
      region: UnallocatedRegion;
    };

const CATEGORY_COLORS: Record<string, string> = {
  normal:
    'bg-gradient-to-b from-emerald-500/85 to-emerald-600/85 hover:from-emerald-400/90 hover:to-emerald-500/90 border-emerald-300/35',
  system:
    'bg-gradient-to-b from-blue-500/85 to-blue-600/85 hover:from-blue-400/90 hover:to-blue-500/90 border-blue-300/35',
  encrypted:
    'bg-gradient-to-b from-amber-500/85 to-amber-600/85 hover:from-amber-400/90 hover:to-amber-500/90 border-amber-300/35',
  anomaly:
    'bg-gradient-to-b from-rose-500/85 to-rose-600/85 hover:from-rose-400/90 hover:to-rose-500/90 border-rose-300/35',
  unknown:
    'bg-gradient-to-b from-violet-500/85 to-violet-600/85 hover:from-violet-400/90 hover:to-violet-500/90 border-violet-300/35',
  unallocated:
    'bg-zinc-700/55 hover:bg-zinc-600/70 border-white/10',
};

export const DiskMap: React.FC<DiskMapProps> = ({
  imageSize,
  partitions,
  unallocatedRegions,
  selectedPartitionId,
  onSelectPartition,
  selectedUnallocated,
  onSelectUnallocated,
  isScanning = false,
}) => {
  const segments = useMemo(() => {
    const items: DiskSegment[] = [
      ...partitions.map((p) => ({
        kind: 'partition' as const,
        key: `p-${p.id}`,
        startLba: p.start_sector,
        sizeBytes: p.size,
        partition: p,
      })),
      ...unallocatedRegions.map((r, idx) => ({
        kind: 'unallocated' as const,
        key: `u-${idx}-${r.start_lba}`,
        startLba: r.start_lba,
        sizeBytes: r.size_bytes,
        region: r,
      })),
    ];
    return items.sort((a, b) => a.startLba - b.startLba);
  }, [partitions, unallocatedRegions]);

  const totalBytes = Math.max(
    imageSize,
    segments.reduce((acc, s) => acc + s.sizeBytes, 0),
    1
  );

  return (
    <div className="rounded-2xl glass-card p-5">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <div>
          <h3 className="text-sm font-semibold text-zinc-100">Interactive Disk Layout</h3>
          <p className="text-xs text-zinc-400 mt-0.5">
            Proportional sector map — click any block to inspect its metadata and findings.
          </p>
        </div>
        <span className="text-xs font-mono text-zinc-300 bg-white/[0.04] px-3 py-1 rounded-full border border-white/[0.08]">
          Capacity: {formatBytes(imageSize)}
        </span>
      </div>

      {/* Subtle LBA Ruler */}
      <div className="flex justify-between text-[10px] font-mono text-zinc-500 px-1 mb-1.5">
        <span>LBA 0</span>
        <span>25%</span>
        <span>50%</span>
        <span>75%</span>
        <span>End ({Math.floor(imageSize / 512).toLocaleString()} sectors)</span>
      </div>

      {isScanning ? (
        <div className="h-18 rounded-xl border border-emerald-400/25 animate-shimmer flex items-center justify-center text-xs font-medium text-emerald-300">
          Scanning partition tables and volume headers...
        </div>
      ) : segments.length === 0 ? (
        <div className="h-18 rounded-xl border border-dashed border-white/10 bg-black/25 flex items-center justify-center text-xs text-zinc-400">
          No partition or unallocated regions mapped yet.
        </div>
      ) : (
        <div className="flex w-full h-18 rounded-xl overflow-hidden border border-white/[0.08] bg-black/40 gap-1 p-1 shadow-inner">
          {segments.map((seg) => {
            const pct = Math.max((seg.sizeBytes / totalBytes) * 100, 3);
            if (seg.kind === 'partition') {
              const p = seg.partition;
              const isSelected = selectedPartitionId === p.id;
              const colorClass = CATEGORY_COLORS[p.visual_category] || CATEGORY_COLORS.unknown;
              return (
                <button
                  key={seg.key}
                  type="button"
                  onClick={() => onSelectPartition(p)}
                  style={{ width: `${pct}%` }}
                  title={`Partition ${p.partition_number}: ${p.classification} (${formatBytes(p.size)})`}
                  className={`relative min-w-[44px] h-full rounded-lg border transition-all duration-200 flex flex-col items-center justify-center px-1.5 text-left cursor-pointer shadow-[inset_0_1px_0_rgba(255,255,255,0.22)] ${colorClass} ${
                    isSelected
                      ? 'ring-2 ring-white/90 ring-offset-2 ring-offset-[#09090B] scale-[1.01] z-10'
                      : 'opacity-90 hover:opacity-100'
                  }`}
                >
                  <span className="text-[11px] font-semibold text-white truncate max-w-full drop-shadow-sm">
                    P{p.partition_number}
                  </span>
                  <span className="text-[10px] text-white/90 truncate max-w-full">
                    {p.filesystem !== 'Unknown' ? p.filesystem : formatBytes(p.size)}
                  </span>
                </button>
              );
            } else {
              const r = seg.region;
              const isSelected =
                selectedUnallocated?.start_lba === r.start_lba &&
                selectedUnallocated?.end_lba === r.end_lba;
              return (
                <button
                  key={seg.key}
                  type="button"
                  onClick={() => onSelectUnallocated?.(r)}
                  style={{ width: `${pct}%` }}
                  title={`Unallocated Space: LBA ${r.start_lba}–${r.end_lba} (${formatBytes(r.size_bytes)})`}
                  className={`relative min-w-[34px] h-full rounded-lg border transition-all duration-200 flex flex-col items-center justify-center px-1 cursor-pointer ${
                    CATEGORY_COLORS.unallocated
                  } ${
                    isSelected
                      ? 'ring-2 ring-white/90 ring-offset-2 ring-offset-[#09090B] z-10'
                      : 'opacity-85 hover:opacity-100'
                  }`}
                >
                  <span className="text-[10px] font-medium text-zinc-200 truncate max-w-full">
                    Free
                  </span>
                  <span className="text-[10px] text-zinc-400 truncate max-w-full">
                    {formatBytes(r.size_bytes)}
                  </span>
                </button>
              );
            }
          })}
        </div>
      )}

      {/* Clean Legend */}
      <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-zinc-400">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-emerald-500" /> Normal Partition
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-blue-500" /> System / Recovery
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-amber-500" /> Encryption Metadata
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-rose-500" /> Structural Anomaly
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-violet-500" /> Unknown Type
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-zinc-600" /> Unallocated Space
        </span>
      </div>
    </div>
  );
};
