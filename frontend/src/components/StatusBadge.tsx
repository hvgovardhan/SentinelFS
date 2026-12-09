import React from 'react';
import { CheckCircle2, Clock, AlertTriangle, XCircle, Loader2 } from 'lucide-react';

export const AnalysisStatusBadge: React.FC<{ status: string }> = ({ status }) => {
  switch (status) {
    case 'COMPLETED':
      return (
        <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-300 border border-emerald-400/20 backdrop-blur-sm">
          <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
          Completed
        </span>
      );
    case 'RUNNING':
    case 'QUEUED':
      return (
        <span className="inline-flex items-center gap-1.5 rounded-full bg-amber-500/10 px-2.5 py-1 text-xs font-medium text-amber-300 border border-amber-400/25 backdrop-blur-sm">
          <Loader2 className="h-3.5 w-3.5 animate-spin text-amber-400" />
          {status === 'RUNNING' ? 'Analyzing' : 'Queued'}
        </span>
      );
    case 'FAILED':
      return (
        <span className="inline-flex items-center gap-1.5 rounded-full bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-300 border border-rose-400/25 backdrop-blur-sm">
          <XCircle className="h-3.5 w-3.5 text-rose-400" />
          Failed
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1.5 rounded-full bg-white/[0.05] px-2.5 py-1 text-xs font-medium text-zinc-300 border border-white/10 backdrop-blur-sm">
          <Clock className="h-3.5 w-3.5 text-zinc-400" />
          Ready to Scan
        </span>
      );
  }
};

export const IntegrityBadge: React.FC<{ status: string }> = ({ status }) => {
  if (status === 'VERIFIED') {
    return (
      <span
        title="Pre- and post-analysis SHA-256 digests match (evidence unmodified)"
        className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-300 border border-emerald-400/20 backdrop-blur-sm"
      >
        <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
        Hash Verified
      </span>
    );
  }
  if (status === 'VERIFICATION FAILED') {
    return (
      <span
        title="Post-analysis SHA-256 digest does not match ingestion digest"
        className="inline-flex items-center gap-1.5 rounded-full bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-300 border border-rose-400/25 backdrop-blur-sm"
      >
        <AlertTriangle className="h-3.5 w-3.5 text-rose-400" />
        Hash Mismatch
      </span>
    );
  }
  if (status === 'LIVE_DEVICE_READ_ONLY') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-teal-500/10 px-2.5 py-1 text-xs font-medium text-teal-300 border border-teal-400/20 backdrop-blur-sm">
        <CheckCircle2 className="h-3.5 w-3.5 text-teal-400" />
        Live Read-Only
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full bg-white/[0.05] px-2.5 py-1 text-xs font-medium text-zinc-400 border border-white/10">
      Pending
    </span>
  );
};

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const styles: Record<string, string> = {
    HIGH: 'bg-rose-500/15 text-rose-300 border-rose-400/30',
    MEDIUM: 'bg-amber-500/15 text-amber-300 border-amber-400/30',
    LOW: 'bg-teal-500/15 text-teal-300 border-teal-400/30',
    INFO: 'bg-white/[0.06] text-zinc-300 border-white/15',
  };
  return (
    <span
      className={`inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-semibold tracking-wide border ${
        styles[severity] || styles.INFO
      }`}
    >
      {severity}
    </span>
  );
};
