import React, { useEffect, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import type { Finding, Investigation } from '../types/forensics';
import { api } from '../services/api';
import { SeverityBadge } from '../components/StatusBadge';

interface FindingsPageProps {
  investigations: Investigation[];
  selectedId: string | null;
  onSelectInvestigation: (id: string) => void;
}

export const FindingsPage: React.FC<FindingsPageProps> = ({
  investigations,
  selectedId,
  onSelectInvestigation,
}) => {
  const currentInv = investigations.find((i) => i.id === selectedId) || investigations[0] || null;
  const [findings, setFindings] = useState<Finding[]>([]);
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');

  useEffect(() => {
    if (currentInv?.id) {
      api.getFindings(currentInv.id).then(setFindings).catch(() => setFindings([]));
    } else {
      setFindings([]);
    }
  }, [currentInv?.id, currentInv?.analysis_status]);

  const filtered =
    severityFilter === 'ALL'
      ? findings
      : findings.filter((f) => f.severity === severityFilter);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-zinc-100 tracking-tight">
            Findings &amp; Intelligence
          </h1>
          <p className="text-sm text-zinc-400 mt-1">
            Evidence-based structural anomalies detected by deterministic forensic rules.
          </p>
        </div>

        {investigations.length > 0 && currentInv && (
          <select
            value={currentInv.id}
            onChange={(e) => onSelectInvestigation(e.target.value)}
            className="rounded-xl border border-white/10 bg-[#141418] px-3.5 py-2 text-sm text-zinc-100 focus:outline-none focus:border-emerald-400"
          >
            {investigations.map((inv) => (
              <option key={inv.id} value={inv.id}>
                {inv.image_filename} ({inv.id})
              </option>
            ))}
          </select>
        )}
      </div>

      {/* Severity Filter Pills */}
      <div className="flex flex-wrap items-center gap-2">
        {['ALL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map((sev) => (
          <button
            key={sev}
            type="button"
            onClick={() => setSeverityFilter(sev)}
            className={`px-3.5 py-1.5 rounded-full text-xs font-medium border transition-all duration-150 cursor-pointer ${
              severityFilter === sev
                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-400/30 shadow-sm'
                : 'bg-white/[0.03] text-zinc-400 border-white/[0.08] hover:text-zinc-200 hover:bg-white/[0.06]'
            }`}
          >
            {sev}
          </button>
        ))}
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-2xl glass-card p-10 text-center">
          <ShieldCheck className="h-9 w-9 text-emerald-400 mx-auto mb-2" />
          <p className="text-sm font-medium text-zinc-200">
            No {severityFilter === 'ALL' ? '' : severityFilter.toLowerCase()} findings to display
          </p>
          <p className="text-xs text-zinc-400 mt-1">
            {currentInv?.analysis_status === 'COMPLETED'
              ? 'No structural anomalies matched this filter.'
              : 'Select a completed investigation or run an analysis first.'}
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {filtered.map((f) => (
            <div
              key={f.id}
              className="rounded-2xl glass-card glass-card-interactive p-5 space-y-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <SeverityBadge severity={f.severity} />
                  <span className="text-xs font-mono text-zinc-500">{f.finding_code}</span>
                  <h3 className="text-base font-semibold text-zinc-100">{f.title}</h3>
                </div>
                <span className="text-xs font-mono text-zinc-300 bg-black/30 px-2.5 py-1 rounded-lg border border-white/[0.07]">
                  {f.affected_range}
                </span>
              </div>

              <p className="text-sm text-zinc-300">{f.description}</p>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-1">
                <div className="rounded-xl bg-black/25 border border-white/[0.06] p-3">
                  <div className="text-[11px] font-semibold uppercase text-zinc-400">Evidence</div>
                  <p className="text-xs text-zinc-200 mt-1 leading-relaxed">{f.evidence}</p>
                </div>
                <div className="rounded-xl bg-black/25 border border-white/[0.06] p-3">
                  <div className="text-[11px] font-semibold uppercase text-zinc-400">
                    Why It Matters
                  </div>
                  <p className="text-xs text-zinc-200 mt-1 leading-relaxed">{f.reason}</p>
                </div>
                <div className="rounded-xl bg-black/25 border border-white/[0.06] p-3">
                  <div className="text-[11px] font-semibold uppercase text-zinc-400">
                    Recommended Next Step
                  </div>
                  <p className="text-xs text-zinc-200 mt-1 leading-relaxed">
                    {f.recommendation}
                  </p>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
