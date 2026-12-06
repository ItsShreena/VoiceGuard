import { useEffect, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  FileSearch,
  FlaskConical,
  Gauge,
  LayoutDashboard,
  Menu,
  Mic,
  PlusCircle,
  RotateCcw,
  ShieldCheck,
  X,
} from 'lucide-react';
import { fetchHealth, formatDatabaseDialect } from './lib/api';
import {
  buildPathForRoute,
  resolveRouteFromPath,
  type AppRouteState,
  type AppView,
  type NavTab,
} from './lib/navigation';
import type { ApiHealthResponse, DatabaseDialect } from './types/voiceguard';
import { AdversarialLabModule } from './components/AdversarialLabModule';
import { AuditDetailDrawer } from './components/AuditDetailDrawer';
import { AuditExplorerModule } from './components/AuditExplorerModule';
import { BTN_PRIMARY_CLS } from './components/ConsolePrimitives';
import { IngestionModule } from './components/IngestionModule';
import { LandingPage } from './components/LandingPage';
import { LiveVoiceAgentModule } from './components/LiveVoiceAgentModule';
import { OverviewModule } from './components/OverviewModule';
import { PerformanceModule } from './components/PerformanceModule';
import { ReplayEvidenceModule } from './components/ReplayEvidenceModule';
import { SafetyInvariantsModule } from './components/SafetyInvariantsModule';
import { getServiceHealthPresentation, sanitizeSafeErrorMessage } from './components/StatusIndicator';

type NavSection = 'Operations' | 'Verification' | 'Infrastructure';

interface NavItem {
  id: NavTab;
  label: string;
  section: NavSection;
  icon: typeof LayoutDashboard;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', section: 'Operations', icon: LayoutDashboard },
  { id: 'voice-agent', label: 'Live Voice Agent', section: 'Operations', icon: Mic },
  { id: 'ingest', label: 'Event Ingestion', section: 'Operations', icon: PlusCircle },
  { id: 'explorer', label: 'Audit Explorer', section: 'Operations', icon: FileSearch },
  { id: 'replay', label: 'Replay & Evidence', section: 'Verification', icon: RotateCcw },
  { id: 'safety', label: 'Invariant Verification', section: 'Verification', icon: ShieldCheck },
  { id: 'adversarial', label: 'Adversarial Lab', section: 'Verification', icon: FlaskConical },
  { id: 'performance', label: 'Performance', section: 'Infrastructure', icon: Gauge },
];

const NAV_SECTIONS: NavSection[] = ['Operations', 'Verification', 'Infrastructure'];

interface AppProps {
  initialDatabaseDialect?: DatabaseDialect | null;
  initialPath?: string;
}

export default function App({
  initialDatabaseDialect = null,
  initialPath,
}: AppProps) {
  const [routeState, setRouteState] = useState<AppRouteState>(() => {
    if (typeof initialPath === 'string') {
      return resolveRouteFromPath(initialPath);
    }
    if (typeof window !== 'undefined') {
      return resolveRouteFromPath(window.location.pathname);
    }
    return { view: 'landing', tab: 'overview' };
  });

  const activeView = routeState.view;
  const activeTab = routeState.tab;

  const [selectedAuditId, setSelectedAuditId] = useState<string | null>(null);
  const [replayFocusAuditId, setReplayFocusAuditId] = useState<string | null>(null);
  const [refreshSignal, setRefreshSignal] = useState(0);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [databaseDialect, setDatabaseDialect] = useState<DatabaseDialect | null>(
    initialDatabaseDialect,
  );
  const [health, setHealth] = useState<ApiHealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const onPopState = () => {
      setRouteState(resolveRouteFromPath(window.location.pathname));
      setMobileMenuOpen(false);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    if (activeView !== 'console') return;
    let cancelled = false;
    fetchHealth()
      .then((res) => {
        if (cancelled) return;
        setHealth(res);
        setHealthError(null);
        if (res.database === 'sqlite' || res.database === 'postgresql') {
          setDatabaseDialect(res.database);
        }
      })
      .catch((err) => {
        if (cancelled) return;
        setHealth(null);
        setHealthError(
          sanitizeSafeErrorMessage(
            err instanceof Error ? err.message : 'Service check unavailable',
          ),
        );
      });
    return () => {
      cancelled = true;
    };
  }, [activeView, refreshSignal]);

  useEffect(() => {
    if (!mobileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileMenuOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileMenuOpen]);

  const navigateRoute = (view: AppView, tab: NavTab = 'overview') => {
    const nextPath = buildPathForRoute(view, tab);
    if (typeof window !== 'undefined' && window.location.pathname !== nextPath) {
      window.history.pushState({ view, tab }, '', nextPath);
    }
    const switchingView = view !== activeView;
    setRouteState({ view, tab });
    setMobileMenuOpen(false);
    if (switchingView && typeof window !== 'undefined' && typeof window.scrollTo === 'function') {
      window.scrollTo({ top: 0 });
    }
  };

  if (activeView === 'landing') {
    return (
      <LandingPage
        onOpenConsole={(targetTab = 'overview') => navigateRoute('console', targetTab)}
      />
    );
  }

  const triggerRefresh = () => setRefreshSignal((n) => n + 1);
  const activeItem = NAV_ITEMS.find((item) => item.id === activeTab) ?? NAV_ITEMS[0];
  const dialectLabel = formatDatabaseDialect(databaseDialect);

  const selectTab = (tab: NavTab) => {
    navigateRoute('console', tab);
  };

  const healthStatus = getServiceHealthPresentation(health, healthError);
  const healthText = healthStatus.label;
  const healthTone = healthStatus.toneClass;
  const isCheckingHealth = healthText === 'Checking';

  const renderSidebarNav = () => (
    <nav className="flex-1 px-2.5 py-4 space-y-5 overflow-y-auto" aria-label="Primary navigation">
      {NAV_SECTIONS.map((section) => {
        const items = NAV_ITEMS.filter((item) => item.section === section);
        return (
          <div key={section} className="space-y-1">
            <p className="px-2.5 pb-1 text-[11px] font-medium text-zinc-500">{section}</p>
            <div className="space-y-0.5">
              {items.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => selectTab(item.id)}
                    aria-current={active ? 'page' : undefined}
                    className={`group relative w-full flex items-center gap-2.5 px-2.5 py-2 rounded text-[13px] font-medium transition-all duration-150 motion-reduce:transition-none active:scale-[0.99] whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 ${
                      active
                        ? 'bg-[#181C26] text-zinc-50 border border-[#2B3040]'
                        : 'text-zinc-400 hover:text-zinc-100 hover:bg-[#141720] active:bg-[#181C26] border border-transparent'
                    }`}
                  >
                    <span
                      aria-hidden="true"
                      className={`w-[2.5px] h-4 rounded-full transition-colors duration-150 motion-reduce:transition-none shrink-0 ${
                        active ? 'bg-blue-400' : 'bg-transparent group-hover:bg-zinc-700'
                      }`}
                    />
                    <Icon
                      className={`w-4 h-4 shrink-0 transition-colors duration-150 motion-reduce:transition-none ${
                        active ? 'text-blue-400' : 'text-zinc-500 group-hover:text-zinc-300'
                      }`}
                    />
                    <span className="truncate">{item.label}</span>
                  </button>
                );
              })}
            </div>
          </div>
        );
      })}
    </nav>
  );

  return (
    <div className="min-h-screen bg-[#0B0C10] text-zinc-100 flex">
      {/* Compact Enterprise Sidebar */}
      <aside className="hidden lg:flex w-60 shrink-0 flex-col bg-[#0E1015] border-r border-[#20232D] sticky top-0 h-screen">
        <div className="h-14 px-4 border-b border-[#20232D] flex items-center justify-between gap-2 shrink-0">
          <button
            type="button"
            onClick={() => navigateRoute('landing')}
            title="Return to VoiceGuard public landing page"
            className="flex items-center gap-2.5 min-w-0 text-left rounded hover:opacity-90 transition-opacity duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60"
          >
            <div className="w-7 h-7 rounded bg-[#161922] border border-[#282C38] flex items-center justify-center shrink-0">
              <Activity className="w-4 h-4 text-blue-400" />
            </div>
            <div className="min-w-0">
              <span className="block font-sans text-[13px] font-semibold tracking-tight text-zinc-50 whitespace-nowrap">
                VOICEGUARD
              </span>
              <span className="block text-[11px] text-zinc-500 truncate">
                Safety &amp; Invariant Console
              </span>
            </div>
          </button>
          <button
            type="button"
            onClick={() => navigateRoute('landing')}
            aria-label="Back to landing page"
            title="Back to landing page"
            className="p-1 rounded text-zinc-500 hover:text-zinc-200 hover:bg-[#161922] transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 shrink-0"
          >
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>

        {renderSidebarNav()}

        <div className="p-3.5 border-t border-[#20232D] text-xs space-y-2 shrink-0 bg-[#0C0E13]">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-medium text-zinc-300">Service Status</span>
            <span className={`inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold ${healthTone}`}>
              {isCheckingHealth && (
                <span
                  aria-hidden="true"
                  className="inline-block w-1.5 h-1.5 rounded-full bg-amber-400 vg-active-dot"
                />
              )}
              {healthText}
            </span>
          </div>
          <p className="text-[11px] text-zinc-400 leading-relaxed">
            Deterministic safety verification with tamper-evident SHA-256 audit evidence.
          </p>
          <details className="pt-1 border-t border-[#1B1E27]">
            <summary className="text-[11px] text-zinc-500 hover:text-zinc-300 cursor-pointer select-none transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-blue-500/60 rounded">
              Technical Diagnostics
            </summary>
            <div className="vg-details-body mt-1.5 space-y-1 text-[11px] font-mono text-zinc-400">
              <div>
                Storage: {dialectLabel ? `${dialectLabel} persistence` : 'Pending detection'}
              </div>
              {health?.service && <div>Service ID: {health.service}</div>}
            </div>
          </details>
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-40 lg:hidden flex bg-black/75 vg-backdrop-enter"
          onClick={() => setMobileMenuOpen(false)}
        >
          <aside
            className="w-64 bg-[#0E1015] border-r border-[#20232D] h-full flex flex-col vg-sidebar-enter"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="h-14 px-4 border-b border-[#20232D] flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="w-7 h-7 rounded bg-[#161922] border border-[#282C38] flex items-center justify-center shrink-0">
                  <Activity className="w-4 h-4 text-blue-400" />
                </div>
                <span className="font-sans text-[13px] font-semibold tracking-tight text-zinc-50">
                  VOICEGUARD
                </span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation"
                className="p-1.5 rounded text-zinc-400 hover:text-zinc-100 hover:bg-[#171A23] active:scale-[0.97] transition-all duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            {renderSidebarNav()}
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar: Breadcrumb + Live System Status + Primary Action */}
        <header className="h-14 px-5 lg:px-7 border-b border-[#20232D] bg-[#0B0C10]/95 sticky top-0 z-30 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden p-1.5 rounded text-zinc-300 hover:bg-[#161922] active:scale-[0.97] border border-[#222530] transition-all duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-xs truncate">
              <button
                type="button"
                onClick={() => navigateRoute('landing')}
                className="font-mono text-zinc-500 hover:text-zinc-200 whitespace-nowrap transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded"
              >
                VOICEGUARD
              </button>
              <span className="text-zinc-700" aria-hidden="true">
                /
              </span>
              <span className="hidden sm:inline text-zinc-400 whitespace-nowrap">
                {activeItem.section}
              </span>
              <span className="hidden sm:inline text-zinc-700" aria-hidden="true">
                /
              </span>
              <span className="font-medium text-zinc-100 whitespace-nowrap truncate">
                {activeItem.label}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-4 shrink-0">
            <div className="hidden md:flex items-center gap-2 text-[11px] font-mono text-zinc-400 whitespace-nowrap">
              <span className="inline-flex items-center gap-1.5">
                Service{' '}
                {isCheckingHealth && (
                  <span
                    aria-hidden="true"
                    className="inline-block w-1.5 h-1.5 rounded-full bg-amber-400 vg-active-dot"
                  />
                )}
                <span className={`font-semibold ${healthTone}`}>{healthText}</span>
              </span>
            </div>

            <button
              type="button"
              onClick={() => selectTab(activeTab === 'ingest' ? 'explorer' : 'ingest')}
              className={BTN_PRIMARY_CLS}
            >
              {activeTab === 'ingest' ? 'View Audit Explorer' : 'Ingest Conversation'}
            </button>
          </div>
        </header>

        <main className="flex-1 px-5 py-5 lg:px-7 lg:py-6 max-w-[1480px] w-full mx-auto">
          <div key={activeTab} className="vg-view-enter">
          {activeTab === 'overview' && (
            <OverviewModule
              onSelectAudit={setSelectedAuditId}
              onNavigate={selectTab}
              refreshSignal={refreshSignal}
              databaseDialect={databaseDialect}
              health={health}
              healthError={healthError}
            />
          )}
          {activeTab === 'voice-agent' && (
            <LiveVoiceAgentModule
              onAuditCommitted={triggerRefresh}
              onSelectAudit={setSelectedAuditId}
            />
          )}
          {activeTab === 'ingest' && (
            <IngestionModule
              onAuditCommitted={triggerRefresh}
              onSelectAudit={setSelectedAuditId}
            />
          )}
          {activeTab === 'explorer' && (
            <AuditExplorerModule
              onSelectAudit={setSelectedAuditId}
              refreshSignal={refreshSignal}
              selectedAuditId={selectedAuditId}
            />
          )}
          {activeTab === 'replay' && (
            <ReplayEvidenceModule
              refreshSignal={refreshSignal}
              databaseDialect={databaseDialect}
              health={health}
              healthError={healthError}
              initialAuditId={replayFocusAuditId}
              onMutated={triggerRefresh}
            />
          )}
          {activeTab === 'safety' && <SafetyInvariantsModule onPolicyCreated={triggerRefresh} />}
          {activeTab === 'adversarial' && (
            <AdversarialLabModule
              onSelectAudit={setSelectedAuditId}
              onRunCompleted={triggerRefresh}
            />
          )}
          {activeTab === 'performance' && (
            <PerformanceModule
              onWorkloadCompleted={triggerRefresh}
              refreshSignal={refreshSignal}
              databaseDialect={databaseDialect}
            />
          )}
          </div>
        </main>
      </div>

      <AuditDetailDrawer
        auditId={selectedAuditId}
        onClose={() => setSelectedAuditId(null)}
        onMutated={triggerRefresh}
        onOpenReplayConsole={(id) => {
          setReplayFocusAuditId(id);
          setSelectedAuditId(null);
          navigateRoute('console', 'replay');
        }}
      />
    </div>
  );
}
