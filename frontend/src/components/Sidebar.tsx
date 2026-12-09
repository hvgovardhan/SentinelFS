import React from 'react';
import {
  LayoutDashboard,
  HardDriveUpload,
  Cpu,
  ShieldAlert,
  FileText,
  Settings,
  Lock,
} from 'lucide-react';

export type PageId =
  | 'overview'
  | 'evidence'
  | 'analyzer'
  | 'findings'
  | 'reports'
  | 'settings';

interface SidebarProps {
  activePage: PageId;
  onNavigate: (page: PageId) => void;
  investigationCount: number;
}

const NAV_ITEMS: { id: PageId; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'evidence', label: 'Evidence Manager', icon: HardDriveUpload },
  { id: 'analyzer', label: 'Disk Analyzer', icon: Cpu },
  { id: 'findings', label: 'Findings', icon: ShieldAlert },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export const Sidebar: React.FC<SidebarProps> = ({
  activePage,
  onNavigate,
  investigationCount,
}) => {
  return (
    <aside className="w-64 shrink-0 border-r border-white/[0.06] bg-[#090E18]/85 backdrop-blur-xl flex flex-col justify-between min-h-screen sticky top-0 h-screen">
      <div>
        {/* Brand */}
        <div className="px-5 py-5 border-b border-white/[0.06]">
          <div className="flex items-center gap-3">
            <div className="h-9 w-9 rounded-xl bg-gradient-to-br from-sky-400/25 to-indigo-500/20 border border-sky-400/30 shadow-[inset_0_1px_0_rgba(255,255,255,0.2)] flex items-center justify-center text-sky-300 font-bold text-sm tracking-tight">
              SF
            </div>
            <div>
              <div className="text-[15px] font-semibold tracking-tight text-slate-100">
                SentinelFS
              </div>
              <div className="text-[11px] text-slate-400">Digital Storage Forensics</div>
            </div>
          </div>
        </div>

        {/* Navigation */}
        <nav className="p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onNavigate(item.id)}
                className={`group relative w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-sm font-medium transition-all duration-200 cursor-pointer ${
                  active
                    ? 'bg-sky-500/12 text-sky-300 border border-sky-400/20 shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-white/[0.04] border border-transparent'
                }`}
              >
                <span className="flex items-center gap-3">
                  {active && (
                    <span className="absolute left-0 top-2 bottom-2 w-0.5 rounded-r bg-sky-400" />
                  )}
                  <Icon
                    className={`h-4 w-4 shrink-0 transition-transform duration-200 ${
                      active ? 'text-sky-400' : 'group-hover:scale-105'
                    }`}
                  />
                  <span>{item.label}</span>
                </span>
                {item.id === 'evidence' && investigationCount > 0 && (
                  <span className="text-[11px] font-mono px-1.5 py-0.5 rounded-md bg-white/[0.06] text-slate-300">
                    {investigationCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Read-only integrity notice */}
      <div className="p-4 m-3 rounded-xl glass-panel">
        <div className="flex items-center gap-2 text-xs font-medium text-emerald-400">
          <span className="relative flex h-2 w-2">
            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-60" />
            <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-400" />
          </span>
          <Lock className="h-3.5 w-3.5 shrink-0" />
          <span>Read-Only Custody</span>
        </div>
        <p className="text-[11px] text-slate-400 mt-1.5 leading-relaxed">
          Evidence images &amp; local drives are never modified, mounted, or decrypted.
        </p>
      </div>
    </aside>
  );
};
