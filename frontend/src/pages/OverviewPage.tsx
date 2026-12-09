import React from 'react';
import {
  Upload,
  HardDrive,
  ArrowUpRight,
  Lock,
  AlertTriangle,
  Layers,
  CheckCircle2,
  ScanSearch,
} from 'lucide-react';
import { ResponsiveContainer, PieChart, Pie, Cell, Tooltip } from 'recharts';
import type { Investigation } from '../types/forensics';
import { formatBytes } from '../services/api';
import { AnalysisStatusBadge, IntegrityBadge } from '../components/StatusBadge';
import type { PageId } from '../components/TopNav';

interface OverviewPageProps {
  investigations: Investigation[];
  onNavigate: (page: PageId) => void;
  onOpenInvestigation: (id: string) => void;
}

export const OverviewPage: React.FC<OverviewPageProps> = ({
  investigations,
  onNavigate,
  onOpenInvestigation,
}) => {
  const totalInvestigations = investigations.length;
  const totalPartitions = investigations.reduce((s, i) => s + i.partition_count, 0);
  const encryptedCount = investigations.reduce((s, i) => s + i.encrypted_count, 0);
  const unknownCount = investigations.reduce((s, i) => s + i.unknown_count, 0);
  const totalFindings = investigations.reduce((s, i) => s + i.finding_count, 0);
  const normalCount = Math.max(0, totalPartitions - encryptedCount - unknownCount);

  const donutData = [
    { name: 'Recognized', value: normalCount, color: '#10B981' },
    { name: 'Encrypted', value: encryptedCount, color: '#F59E0B' },
    { name: 'Unknown', value: unknownCount, color: '#8B5CF6' },
    { name: 'Anomalies', value: totalFindings, color: '#EF4444' },
  ].filter((d) => d.value > 0);

  return (
    <div className="space-y-6">
      {/* Top Asymmetric Bento Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Hero Command Card (7 cols) */}
        <div className="lg:col-span-7 rounded-3xl glass-card p-7 flex flex-col justify-between relative overflow-hidden">
          <div className="pointer-events-none absolute -right-16 -top-16 h-56 w-56 rounded-full bg-emerald-500/10 blur-3xl" />

          <div>
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/10 border border-emerald-400/20 px-3 py-1 text-[11px] font-medium text-emerald-300">
              Every Byte Has a Story
            </span>
            <h1 className="text-2xl sm:text-3xl font-semibold text-zinc-100 tracking-tight mt-4">
              Forensic Storage Intelligence, Simplified.
            </h1>
            <p className="text-sm text-zinc-400 mt-2 max-w-xl leading-relaxed">
              Inspect RAW/DD disk images or local Windows drives in strict read-only mode.
              Identify MBR/GPT partitions, BitLocker &amp; LUKS headers, and structural anomalies in seconds.
            </p>

            <div className="mt-6 flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => onNavigate('evidence')}
                className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-emerald-400 to-teal-400 hover:from-emerald-300 hover:to-teal-300 text-zinc-950 font-semibold text-sm px-4 py-2.5 shadow-lg shadow-emerald-500/20 transition-all hover:-translate-y-0.5 cursor-pointer"
              >
                <Upload className="h-4 w-4" />
                Upload Disk Image
              </button>
              <button
                type="button"
                onClick={() => onNavigate('evidence')}
                className="inline-flex items-center gap-2 rounded-xl border border-white/10 bg-white/[0.04] hover:bg-white/[0.08] text-zinc-200 text-sm font-medium px-4 py-2.5 transition-colors cursor-pointer"
              >
                <HardDrive className="h-4 w-4 text-emerald-400" />
                Scan Local C: / D:
              </button>
            </div>
          </div>

          {/* Inline Compact Metrics Strip */}
          <div className="mt-8 pt-5 border-t border-white/[0.07] grid grid-cols-2 sm:grid-cols-4 gap-4">
            <div>
              <div className="text-[11px] text-zinc-400">Cases</div>
              <div className="text-xl font-semibold text-zinc-100 mt-0.5">{totalInvestigations}</div>
            </div>
            <div>
              <div className="text-[11px] text-zinc-400 flex items-center gap-1">
                <Layers className="h-3 w-3 text-emerald-400" /> Partitions
              </div>
              <div className="text-xl font-semibold text-zinc-100 mt-0.5">{totalPartitions}</div>
            </div>
            <div>
              <div className="text-[11px] text-zinc-400 flex items-center gap-1">
                <Lock className="h-3 w-3 text-amber-400" /> Encrypted
              </div>
              <div className="text-xl font-semibold text-zinc-100 mt-0.5">{encryptedCount}</div>
            </div>
            <div>
              <div className="text-[11px] text-zinc-400 flex items-center gap-1">
                <AlertTriangle className="h-3 w-3 text-rose-400" /> Findings
              </div>
              <div className="text-xl font-semibold text-zinc-100 mt-0.5">{totalFindings}</div>
            </div>
          </div>
        </div>

        {/* Storage Composition Donut Card (5 cols) */}
        <div className="lg:col-span-5 rounded-3xl glass-card p-6 flex flex-col justify-between">
          <div>
            <h2 className="text-base font-semibold text-zinc-100">Storage &amp; Risk Composition</h2>
            <p className="text-xs text-zinc-400 mt-0.5">
              Distribution of discovered partitions and flagged anomalies.
            </p>
          </div>

          {donutData.length === 0 ? (
            <div className="h-52 flex flex-col items-center justify-center text-center">
              <CheckCircle2 className="h-9 w-9 text-zinc-600 mb-2" />
              <p className="text-xs text-zinc-400 max-w-[220px]">
                Run a scan on an image or local drive to visualize partition health here.
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 items-center gap-2 my-2">
              <div className="h-48 relative">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={donutData}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={52}
                      outerRadius={76}
                      paddingAngle={4}
                      stroke="none"
                    >
                      {donutData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: 'rgba(24, 24, 27, 0.94)',
                        backdropFilter: 'blur(12px)',
                        borderColor: 'rgba(255,255,255,0.1)',
                        borderRadius: '10px',
                        fontSize: '12px',
                        color: '#F4F4F5',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
                <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                  <span className="text-xl font-semibold text-zinc-100">{totalPartitions}</span>
                  <span className="text-[10px] text-zinc-400 uppercase tracking-wider">Volumes</span>
                </div>
              </div>

              <div className="space-y-2.5 px-2">
                {donutData.map((d) => (
                  <div key={d.name} className="flex items-center justify-between text-xs">
                    <span className="inline-flex items-center gap-2 text-zinc-300">
                      <span
                        className="h-2.5 w-2.5 rounded-full"
                        style={{ backgroundColor: d.color }}
                      />
                      {d.name}
                    </span>
                    <span className="font-mono font-semibold text-zinc-100">{d.value}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="pt-3 border-t border-white/[0.06] flex items-center justify-between text-xs text-zinc-400">
            <span>Read-only SHA-256 verification</span>
            <button
              type="button"
              onClick={() => onNavigate('reports')}
              className="text-emerald-400 hover:text-emerald-300 font-medium cursor-pointer"
            >
              View Reports →
            </button>
          </div>
        </div>
      </div>

      {/* Bottom Case Cards Grid */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-semibold text-zinc-100">Active Investigation Cases</h2>
          <button
            type="button"
            onClick={() => onNavigate('evidence')}
            className="text-xs text-emerald-400 hover:text-emerald-300 cursor-pointer"
          >
            Manage Evidence →
          </button>
        </div>

        {investigations.length === 0 ? (
          <div className="rounded-2xl glass-card border-dashed p-10 text-center">
            <ScanSearch className="h-9 w-9 text-zinc-500 mx-auto mb-2.5" />
            <p className="text-sm font-medium text-zinc-200">No active cases yet</p>
            <p className="text-xs text-zinc-400 mt-1">
              Click “New Scan” in the top bar to upload a `.img`/`.dd` file or scan a local drive.
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {investigations.slice(0, 6).map((inv) => (
              <div
                key={inv.id}
                onClick={() => onOpenInvestigation(inv.id)}
                className="rounded-2xl glass-card glass-card-interactive p-5 flex flex-col justify-between gap-4 cursor-pointer group"
              >
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <h3 className="text-sm font-semibold text-zinc-100 group-hover:text-emerald-300 transition-colors truncate">
                        {inv.image_filename}
                      </h3>
                      <p className="text-[11px] font-mono text-zinc-500 mt-0.5">{inv.id}</p>
                    </div>
                    <ArrowUpRight className="h-4 w-4 text-zinc-500 group-hover:text-emerald-300 group-hover:translate-x-0.5 group-hover:-translate-y-0.5 transition-all shrink-0" />
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <AnalysisStatusBadge status={inv.analysis_status} />
                    <IntegrityBadge status={inv.integrity_status} />
                  </div>
                </div>

                <div className="pt-3 border-t border-white/[0.06] grid grid-cols-3 gap-2 text-xs">
                  <div>
                    <div className="text-[10px] text-zinc-500 uppercase">Size</div>
                    <div className="text-zinc-200 font-medium mt-0.5">
                      {formatBytes(inv.image_size)}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-zinc-500 uppercase">Scheme</div>
                    <div className="text-zinc-200 font-medium mt-0.5">
                      {inv.partition_scheme || '—'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-zinc-500 uppercase">Parts / Alerts</div>
                    <div className="text-zinc-200 font-medium mt-0.5">
                      {inv.partition_count} / {inv.finding_count}
                    </div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
