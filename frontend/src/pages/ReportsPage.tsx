import React, { useState } from 'react';
import { Download, RefreshCw, FileText } from 'lucide-react';
import type { IntegrityResponse, Investigation } from '../types/forensics';
import { api, formatBytes } from '../services/api';
import { AnalysisStatusBadge, IntegrityBadge } from '../components/StatusBadge';

interface ReportsPageProps {
  investigations: Investigation[];
  onRefresh: () => Promise<void>;
}

export const ReportsPage: React.FC<ReportsPageProps> = ({ investigations, onRefresh }) => {
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [liveCheck, setLiveCheck] = useState<Record<string, IntegrityResponse>>({});

  const handleVerify = async (id: string) => {
    setVerifyingId(id);
    try {
      const res = await api.checkIntegrity(id);
      setLiveCheck((prev) => ({ ...prev, [id]: res }));
      await onRefresh();
    } finally {
      setVerifyingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-zinc-100 tracking-tight">
          Investigation Reports &amp; Integrity
        </h1>
        <p className="text-sm text-zinc-400 mt-1">
          Verify SHA-256 evidence integrity and export structured forensic PDF reports.
        </p>
      </div>

      {investigations.length === 0 ? (
        <div className="rounded-2xl glass-card border-dashed p-10 text-center">
          <FileText className="h-9 w-9 text-zinc-600 mx-auto mb-2" />
          <p className="text-sm text-zinc-300">No investigations available for reporting yet.</p>
        </div>
      ) : (
        <div className="space-y-4">
          {investigations.map((inv) => {
            const check = liveCheck[inv.id];
            return (
              <div
                key={inv.id}
                className="rounded-2xl glass-card glass-card-interactive p-5 space-y-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-2.5">
                      <h3 className="text-base font-semibold text-zinc-100">
                        {inv.image_filename}
                      </h3>
                      <span className="text-xs font-mono text-zinc-500">{inv.id}</span>
                    </div>
                    <p className="text-xs text-zinc-400 mt-1">
                      Size: {formatBytes(inv.image_size)} · Partitions: {inv.partition_count} ·
                      Findings: {inv.finding_count}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5">
                    <IntegrityBadge status={inv.integrity_status} />
                    <AnalysisStatusBadge status={inv.analysis_status} />
                    <button
                      type="button"
                      onClick={() => handleVerify(inv.id)}
                      disabled={verifyingId === inv.id}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-white/10 bg-white/[0.04] hover:bg-white/[0.08] px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors cursor-pointer"
                    >
                      <RefreshCw
                        className={`h-3.5 w-3.5 ${verifyingId === inv.id ? 'animate-spin' : ''}`}
                      />
                      Verify Hash
                    </button>
                    {inv.analysis_status === 'COMPLETED' && (
                      <a
                        href={api.getReportDownloadUrl(inv.id)}
                        className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-emerald-400 to-teal-400 hover:from-emerald-300 hover:to-teal-300 text-zinc-950 font-semibold text-xs px-3.5 py-1.5 shadow-md shadow-emerald-500/20 transition-all"
                      >
                        <Download className="h-3.5 w-3.5" />
                        Download PDF
                      </a>
                    )}
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                  <div className="rounded-xl bg-black/25 border border-white/[0.06] p-3">
                    <div className="text-zinc-400 mb-1">Pre-Analysis SHA-256</div>
                    <div className="font-mono text-zinc-200 break-all">{inv.sha256_hash}</div>
                  </div>
                  <div className="rounded-xl bg-black/25 border border-white/[0.06] p-3">
                    <div className="text-zinc-400 mb-1">Post-Analysis SHA-256</div>
                    <div className="font-mono text-zinc-200 break-all">
                      {check?.post_analysis_sha256 || inv.post_analysis_sha256 || 'Not verified yet'}
                    </div>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
