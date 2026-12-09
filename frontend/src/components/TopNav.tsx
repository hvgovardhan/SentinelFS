import React from 'react';
import {
  Compass,
  HardDriveUpload,
  ScanSearch,
  ShieldAlert,
  FileCheck2,
  SlidersHorizontal,
  Lock,
  Plus,
} from 'lucide-react';

export type PageId =
  | 'overview'
  | 'evidence'
  | 'analyzer'
  | 'findings'
  | 'reports'
  | 'settings';

interface TopNavProps {
  activePage: PageId;
  onNavigate: (page: PageId) => void;
  investigationCount: number;
  activeCaseName: string | null;
}

const NAV_ITEMS: { id: PageId; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'overview', label: 'Overview', icon: Compass },
  { id: 'evidence', label: 'Evidence', icon: HardDriveUpload },
  { id: 'analyzer', label: 'Analyzer', icon: ScanSearch },
  { id: 'findings', label: 'Findings', icon: ShieldAlert },
  { id: 'reports', label: 'Reports', icon: FileCheck2 },
  { id: 'settings', label: 'Policy', icon: SlidersHorizontal },
];

export const TopNav: React.FC<TopNavProps> = ({
  activePage,
  onNavigate,
  investigationCount,
  activeCaseName,
}) => {
  return (
    <header className="sticky top-0 z-30 pt-4 pb-2 px-4 sm:px-6 lg:px-8 bg-gradient-to-b from-[#09090B] via-[#09090B]/90 to-transparent">
      <div className="max-w-[1400px] mx-auto rounded-2xl glass-panel px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
        {/* Brand */}
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => onNavigate('overview')}
            className="flex items-center gap-2.5 cursor-pointer group"
          >
            <div className="h-9 w-9 rounded-xl bg-gradient-to-br from-emerald-400/25 to-teal-500/20 border border-emerald-400/30 shadow-[inset_0_1px_0_rgba(255,255,255,0.22)] flex items-center justify-center text-emerald-300 font-bold text-sm tracking-tight group-hover:scale-105 transition-transform">
              SF
            </div>
            <div className="text-left">
              <div className="text-sm font-semibold tracking-tight text-zinc-100 leading-none">
                SentinelFS
              </div>
              <div className="text-[10px] text-zinc-400 mt-1 flex items-center gap-1">
                <Lock className="h-2.5 w-2.5 text-emerald-400" />
                <span>Read-Only Forensics</span>
              </div>
            </div>
          </button>
        </div>

        {/* Center Segmented Glass Nav */}
        <nav className="flex items-center gap-1 bg-black/35 p-1 rounded-xl border border-white/[0.06] overflow-x-auto max-w-full">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onNavigate(item.id)}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-all duration-200 cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-emerald-500/18 text-emerald-200 border border-emerald-400/30 shadow-sm'
                    : 'text-zinc-400 hover:text-zinc-100 hover:bg-white/[0.05] border border-transparent'
                }`}
              >
                <Icon className={`h-3.5 w-3.5 ${active ? 'text-emerald-300' : ''}`} />
                <span>{item.label}</span>
                {item.id === 'evidence' && investigationCount > 0 && (
                  <span className="ml-0.5 text-[10px] font-mono px-1.5 py-0.2 rounded-full bg-white/10 text-zinc-200">
                    {investigationCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Right Quick Action */}
        <div className="flex items-center gap-2.5">
          {activeCaseName && (
            <button
              type="button"
              onClick={() => onNavigate('analyzer')}
              className="hidden xl:inline-flex items-center gap-2 rounded-xl bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.08] px-3 py-1.5 text-xs text-zinc-300 transition-colors cursor-pointer"
              title="Jump to active case in Analyzer"
            >
              <span className="relative flex h-2 w-2">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-60" />
                <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-400" />
              </span>
              <span className="truncate max-w-[140px]">{activeCaseName}</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => onNavigate('evidence')}
            className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-emerald-400 to-teal-400 hover:from-emerald-300 hover:to-teal-300 text-zinc-950 font-semibold text-xs px-3.5 py-2 shadow-md shadow-emerald-500/20 transition-all hover:-translate-y-0.5 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            New Scan
          </button>
        </div>
      </div>
    </header>
  );
};
