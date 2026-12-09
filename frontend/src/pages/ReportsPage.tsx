import React, { useState } from 'react';
import { Download, RefreshCw, FileText, History, ChevronDown, ChevronUp } from 'lucide-react';
import type { AnalysisLog, IntegrityResponse, Investigation } from '../types/forensics';
import { api, formatBytes } from '../services/api';
import { AnalysisStatusBadge, IntegrityBadge } from '../components/StatusBadge';

interface ReportsPageProps {
  investigations: Investigation[];
  onRefresh: () => Promise<void>;
}

export const ReportsPage: React.FC<ReportsPageProps> = ({ investigations, onRefresh }) => {
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [liveCheck, setLiveCheck] = useState<Record<string, IntegrityResponse>>({});
  const [openLogsId, setOpenLogsId] = useState<string | null>(null);
  const [logsMap, setLogsMap] = useState<Record<string, AnalysisLog[]>>({});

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

  const toggleAuditTrail = async (id: string) => {
    if (openLogsId === id) {
      setOpenLogsId(null);
      return;
    }
    setOpenLogsId(id);
    if (!logsMap[id]) {
      try {
        const statusRes = await api.getStatus(id);
        setLogsMap((prev) => ({ ...prev, [id]: statusRes.logs }));
      } catch {
        setLogsMap((prev) => ({ ...prev, [id]: [] }));
      }
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-zinc-100 tracking-tight">
          Investigation Reports &amp; Integrity
        </h1>
        <p className="text-sm text-zinc-400 mt-1">
          Verify SHA-256 evidence integrity, inspect audit timelines, and export forensic PDF reports.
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
            const logsOpen = openLogsId === inv.id;
            const logs = logsMap[inv.id] || [];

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
                      onClick={() => toggleAuditTrail(inv.id)}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-white/10 bg-white/[0.04] hover:bg-white/[0.08] px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors cursor-pointer"
                    >
                      <History className="h-3.5 w-3.5 text-emerald-400" />
                      Audit Trail
                      {logsOpen ? (
                        <ChevronUp className="h-3.5 w-3.5" />
                      ) : (
                        <ChevronDown className="h-3.5 w-3.5" />
                      )}
                    </button>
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

                {/* Forensic Audit Log Timeline */}
                {logsOpen && (
                  <div className="rounded-xl bg-black/30 border border-white/[0.07] p-4 space-y-2.5 animate-page-enter">
                    <div className="text-xs font-semibold text-zinc-200">
                      Forensic Execution Audit Trail
                    </div>
                    {logs.length === 0 ? (
                      <p className="text-xs text-zinc-400">No audit log entries recorded.</p>
                    ) : (
                      <div className="space-y-2 border-l border-emerald-500/30 pl-3.5 ml-1">
                        {logs.map((log) => (
                          <div key={log.id} className="relative text-xs">
                            <span className="absolute -left-[19px] top-1.5 h-2 w-2 rounded-full bg-emerald-400" />
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-mono font-medium text-zinc-200">
                                {log.event}
                              </span>
                              <span className="text-[11px] font-mono text-zinc-500">
                                {new Date(log.timestamp).toLocaleString()}
                              </span>
                            </div>
                            {log.details && (
                              <p className="text-[11px] text-zinc-400 mt-0.5">{log.details}</p>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
