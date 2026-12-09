import React, { useCallback, useEffect, useState } from 'react';
import { TopNav, type PageId } from './components/TopNav';
import type { Investigation } from './types/forensics';
import { api } from './services/api';
import { OverviewPage } from './pages/OverviewPage';
import { EvidenceManagerPage } from './pages/EvidenceManagerPage';
import { DiskAnalyzerPage } from './pages/DiskAnalyzerPage';
import { FindingsPage } from './pages/FindingsPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';

export const App: React.FC = () => {
  const [activePage, setActivePage] = useState<PageId>('overview');
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [backendError, setBackendError] = useState<string | null>(null);

  const refreshInvestigations = useCallback(async () => {
    try {
      const list = await api.listInvestigations();
      setInvestigations(list);
      setBackendError(null);
      if (list.length > 0 && !selectedId) {
        setSelectedId(list[0].id);
      }
    } catch (err) {
      setBackendError(
        err instanceof Error ? err.message : 'Unable to reach SentinelFS backend API.'
      );
    }
  }, [selectedId]);

  useEffect(() => {
    refreshInvestigations();
  }, [refreshInvestigations]);

  const handleOpenInvestigation = (id: string) => {
    setSelectedId(id);
    setActivePage('analyzer');
  };

  const activeInv = investigations.find((i) => i.id === selectedId) || null;

  return (
    <div className="min-h-screen flex flex-col bg-[#09090B] text-zinc-100 relative">
      {/* Restrained warm emerald & stone ambient glow */}
      <div className="pointer-events-none fixed inset-0 overflow-hidden z-0">
        <div className="absolute -top-48 left-1/3 h-[460px] w-[720px] rounded-full bg-emerald-500/[0.06] blur-[140px]" />
        <div className="absolute bottom-0 right-1/4 h-[380px] w-[540px] rounded-full bg-amber-500/[0.03] blur-[140px]" />
      </div>

      <div className="relative z-10 flex flex-col min-h-screen">
        <TopNav
          activePage={activePage}
          onNavigate={setActivePage}
          investigationCount={investigations.length}
          activeCaseName={activeInv?.image_filename ?? null}
        />

        <main className="flex-1 px-4 sm:px-6 lg:px-8 py-6">
          <div
            key={activePage}
            className="max-w-[1400px] mx-auto space-y-6 animate-page-enter"
          >
            {backendError && (
              <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 backdrop-blur-md px-4 py-3 text-xs text-rose-200">
                Backend connection notice: {backendError}
              </div>
            )}

            {activePage === 'overview' && (
              <OverviewPage
                investigations={investigations}
                onNavigate={setActivePage}
                onOpenInvestigation={handleOpenInvestigation}
              />
            )}

            {activePage === 'evidence' && (
              <EvidenceManagerPage
                investigations={investigations}
                onRefresh={refreshInvestigations}
                onOpenInvestigation={handleOpenInvestigation}
              />
            )}

            {activePage === 'analyzer' && (
              <DiskAnalyzerPage
                investigations={investigations}
                selectedId={selectedId}
                onSelectInvestigation={setSelectedId}
                onRefresh={refreshInvestigations}
              />
            )}

            {activePage === 'findings' && (
              <FindingsPage
                investigations={investigations}
                selectedId={selectedId}
                onSelectInvestigation={setSelectedId}
              />
            )}

            {activePage === 'reports' && (
              <ReportsPage investigations={investigations} onRefresh={refreshInvestigations} />
            )}

            {activePage === 'settings' && <SettingsPage />}
          </div>
        </main>
      </div>
    </div>
  );
};

export default App;
