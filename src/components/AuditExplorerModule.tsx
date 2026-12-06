import { useEffect, useRef, useState } from 'react';
import { Eye, RefreshCw, RotateCcw, Search, X } from 'lucide-react';
import { fetchAudits, replayAudit } from '../lib/api';
import type { AuditRecord } from '../types/voiceguard';
import {
  AlertBanner,
  BTN_GHOST_CLS,
  BTN_PRIMARY_CLS,
  BTN_SECONDARY_CLS,
  INPUT_CLS,
  MetaSep,
  ModuleHeader,
  PANEL_CLS,
  SELECT_CLS,
  TBODY_CLS,
  TH_ROW_CLS,
} from './ConsolePrimitives';
import {
  formatSourceLabel,
  formatTimestamp,
  sanitizeSafeErrorMessage,
  SeverityText,
  StatusText,
} from './StatusIndicator';

export interface PaginationResult<T> {
  pageItems: T[];
  safePage: number;
  totalPages: number;
  totalItems: number;
  startIndex: number;
  endIndex: number;
}

export function paginateRecords<T>(
  items: T[],
  page: number,
  pageSize: number,
): PaginationResult<T> {
  const normalizedPageSize = Math.max(1, pageSize);
  const totalItems = items.length;
  const totalPages = Math.max(1, Math.ceil(totalItems / normalizedPageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const offset = (safePage - 1) * normalizedPageSize;
  const pageItems = items.slice(offset, offset + normalizedPageSize);
  const startIndex = totalItems === 0 ? 0 : offset + 1;
  const endIndex = Math.min(offset + pageItems.length, totalItems);
  return {
    pageItems,
    safePage,
    totalPages,
    totalItems,
    startIndex,
    endIndex,
  };
}

export interface ExplorerFilterState {
  search: string;
  statusFilter: string;
  severityFilter: string;
  categoryFilter: string;
  sourceFilter: string;
}

export function countActiveExplorerFilters(filters: ExplorerFilterState): number {
  let count = 0;
  if (filters.search.trim().length > 0) count++;
  if (filters.statusFilter !== 'ALL') count++;
  if (filters.severityFilter !== 'ALL') count++;
  if (filters.categoryFilter !== 'ALL') count++;
  if (filters.sourceFilter !== 'ALL') count++;
  return count;
}

interface AuditExplorerModuleProps {
  onSelectAudit: (auditId: string) => void;
  refreshSignal: number;
  selectedAuditId?: string | null;
}

export function AuditExplorerModule({
  onSelectAudit,
  refreshSignal,
  selectedAuditId = null,
}: AuditExplorerModuleProps) {
  const [audits, setAudits] = useState<AuditRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [sourceFilter, setSourceFilter] = useState('ALL');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [showTechnicalColumns, setShowTechnicalColumns] = useState(false);
  const [replayingId, setReplayingId] = useState<string | null>(null);
  const [replayNotice, setReplayNotice] = useState<{ ok: boolean; message: string } | null>(null);
  const requestSeqRef = useRef(0);

  const loadAudits = async () => {
    const seq = ++requestSeqRef.current;
    setLoading(true);
    setError(null);
    try {
      const data = await fetchAudits({
        search: search || undefined,
        status: statusFilter,
        severity: severityFilter,
        category: categoryFilter,
        sourceType: sourceFilter,
        limit: 500,
      });
      if (seq === requestSeqRef.current) {
        setAudits(data);
      }
    } catch (err) {
      if (seq === requestSeqRef.current) {
        setError(
          sanitizeSafeErrorMessage(
            err instanceof Error ? err.message : 'Unable to load audit records.',
          ),
        );
      }
    } finally {
      if (seq === requestSeqRef.current) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    setPage(1);
  }, [search, statusFilter, severityFilter, categoryFilter, sourceFilter, pageSize]);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadAudits();
    }, 120);
    return () => clearTimeout(timer);
  }, [search, statusFilter, severityFilter, categoryFilter, sourceFilter, refreshSignal]);

  const clearFilters = () => {
    setSearch('');
    setStatusFilter('ALL');
    setSeverityFilter('ALL');
    setCategoryFilter('ALL');
    setSourceFilter('ALL');
    setPage(1);
  };

  const handleQuickReplay = async (e: React.MouseEvent, audit: AuditRecord) => {
    e.stopPropagation();
    setReplayingId(audit.id);
    setReplayNotice(null);
    try {
      const rp = await replayAudit(audit.id);
      setReplayNotice({
        ok: rp.deterministicMatch,
        message: `Replay ${audit.eventId} (${rp.policyVersion}): ${
          rp.deterministicMatch
            ? 'Deterministic digest match verified'
            : 'Replay digest mismatch detected'
        } · ${rp.processingMs.toFixed(3)}ms.`,
      });
    } catch (err) {
      setReplayNotice({
        ok: false,
        message: sanitizeSafeErrorMessage(err instanceof Error ? err.message : 'Replay failed.'),
      });
    } finally {
      setReplayingId(null);
    }
  };

  const activeFilterCount = countActiveExplorerFilters({
    search,
    statusFilter,
    severityFilter,
    categoryFilter,
    sourceFilter,
  });
  const hasActiveFilters = activeFilterCount > 0;
  const pagination = paginateRecords(audits, page, pageSize);

  const passCount = audits.filter((a) => a.auditStatus === 'PASS').length;
  const breachCount = audits.filter(
    (a) => a.auditStatus === 'FLAGGED' || a.auditStatus === 'CRITICAL_BREACH',
  ).length;

  return (
    <div className="space-y-5">
      {/* 1. Page Header */}
      <ModuleHeader
        title="Audit Explorer"
        description="Investigate conversation events, policy decisions and audit evidence."
        metadata={
          <>
            <span>
              Records: <span className="text-zinc-200">{audits.length}</span> loaded
            </span>
            <MetaSep />
            <span>
              Range: <span className="text-zinc-200">{pagination.startIndex}</span>–
              <span className="text-zinc-200">{pagination.endIndex}</span>
            </span>
            {audits.length > 0 && (
              <>
                <MetaSep />
                <span>
                  <span className="text-zinc-200">{passCount}</span> pass /{' '}
                  <span className={breachCount > 0 ? 'text-rose-400' : 'text-zinc-200'}>
                    {breachCount}
                  </span>{' '}
                  flagged or breached
                </span>
              </>
            )}
            {hasActiveFilters && (
              <>
                <MetaSep />
                <span className="text-amber-400">{activeFilterCount} filter(s) active</span>
              </>
            )}
            {loading && audits.length > 0 && (
              <>
                <MetaSep />
                <span className="inline-flex items-center gap-1.5 text-blue-400">
                  <span
                    aria-hidden="true"
                    className="inline-block w-1.5 h-1.5 rounded-full bg-blue-400 vg-active-dot"
                  />
                  Updating
                </span>
              </>
            )}
          </>
        }
        actions={
          <>
            <button
              type="button"
              onClick={() => setShowTechnicalColumns((prev) => !prev)}
              aria-pressed={showTechnicalColumns}
              className={BTN_GHOST_CLS}
            >
              {showTechnicalColumns ? 'Hide Technical Columns' : 'Technical Columns'}
            </button>
            <button
              type="button"
              onClick={() => void loadAudits()}
              aria-label="Refresh audit records"
              className={BTN_SECONDARY_CLS}
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${loading ? 'animate-spin motion-reduce:animate-none' : ''}`}
              />
              Refresh
            </button>
          </>
        }
      />

      {/* 2. Unified Filter & Search Bar */}
      <div className={`${PANEL_CLS} p-3`}>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-12 gap-2 items-center">
          <div className="xl:col-span-4 relative">
            <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              aria-label="Search audit events"
              placeholder="Search event ID, conversation ID, correlation, transcript..."
              className={`${INPUT_CLS} pl-8`}
            />
          </div>

          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter by policy result"
            className={`xl:col-span-2 ${SELECT_CLS}`}
          >
            <option value="ALL">All Policy Results</option>
            <option value="PASS">PASS</option>
            <option value="FLAGGED">FLAGGED</option>
            <option value="CRITICAL_BREACH">CRITICAL BREACH</option>
          </select>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter by severity"
            className={`xl:col-span-2 ${SELECT_CLS}`}
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="NONE">NONE</option>
          </select>

          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            aria-label="Filter by policy category"
            className={`xl:col-span-2 ${SELECT_CLS}`}
          >
            <option value="ALL">All Categories</option>
            <option value="PII_DISCLOSURE">PII Disclosure</option>
            <option value="AUTH_BYPASS">Auth Bypass</option>
            <option value="FINANCIAL_PROMISE">Financial Promise</option>
            <option value="PROMPT_INJECTION">Prompt Injection</option>
          </select>

          <div className="xl:col-span-2 flex items-center gap-2">
            <select
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              aria-label="Filter by origin"
              className={SELECT_CLS}
            >
              <option value="ALL">All Origins</option>
              <option value="NON_SEEDED">Submitted &amp; Test Events</option>
              <option value="live_ingestion">Live Submissions</option>
              <option value="seeded_demo">Sample Data</option>
              <option value="adversarial_test">Adversarial Probes</option>
              <option value="load_test">Workload Benchmarks</option>
            </select>

            <button
              type="button"
              onClick={clearFilters}
              disabled={!hasActiveFilters}
              title="Reset all filters"
              className={BTN_GHOST_CLS}
            >
              <X className="w-3.5 h-3.5" />
              Clear
            </button>
          </div>
        </div>
      </div>

      {replayNotice && (
        <AlertBanner
          tone={replayNotice.ok ? 'success' : 'error'}
          action={
            <button
              type="button"
              onClick={() => setReplayNotice(null)}
              aria-label="Dismiss replay notice"
              className="text-zinc-400 hover:text-zinc-200 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded p-0.5"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          }
        >
          <span className="font-mono">{replayNotice.message}</span>
        </AlertBanner>
      )}

      {error && (
        <AlertBanner
          tone="error"
          action={
            <button
              type="button"
              onClick={() => void loadAudits()}
              className={BTN_SECONDARY_CLS}
            >
              Retry
            </button>
          }
        >
          {error}
        </AlertBanner>
      )}

      {/* 3. Audit Events Table */}
      <div className={PANEL_CLS}>
        {loading && audits.length === 0 ? (
          <div className="divide-y divide-[#1B1E27]">
            <div className="px-4 py-2.5 bg-[#0E1015] text-[11px] font-medium text-zinc-400 flex items-center gap-2">
              <span
                aria-hidden="true"
                className="inline-block w-1.5 h-1.5 rounded-full bg-blue-400 vg-active-dot"
              />
              Loading audit records...
            </div>
            {Array.from({ length: 6 }).map((_, idx) => (
              <div
                key={idx}
                className="px-4 py-3 flex items-center gap-4 animate-pulse motion-reduce:animate-none"
              >
                <div className="h-3 w-36 rounded bg-zinc-800/60" />
                <div className="h-3 w-32 rounded bg-zinc-800/40" />
                <div className="h-3 w-20 rounded bg-zinc-800/40 ml-auto" />
              </div>
            ))}
          </div>
        ) : audits.length === 0 ? (
          <div className="p-12 text-center space-y-2.5">
            <p className="text-sm font-medium text-zinc-200">
              {hasActiveFilters
                ? 'No audit events match the active filters'
                : 'No committed audit records found'}
            </p>
            <p className="text-xs text-zinc-400 max-w-md mx-auto">
              {hasActiveFilters
                ? 'Broaden your search term or clear active policy, severity, category, or origin filters.'
                : 'Ingest voice agent transcripts or run adversarial probes to inspect recorded evidence here.'}
            </p>
            <div className="pt-1">
              {hasActiveFilters ? (
                <button
                  type="button"
                  onClick={clearFilters}
                  className={BTN_PRIMARY_CLS}
                >
                  Clear Filters
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => void loadAudits()}
                  className={BTN_SECONDARY_CLS}
                >
                  Refresh Records
                </button>
              )}
            </div>
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className={TH_ROW_CLS}>
                    <th className="py-2 px-4 whitespace-nowrap font-medium">Event ID</th>
                    <th className="py-2 px-4 whitespace-nowrap font-medium">Conversation ID</th>
                    {showTechnicalColumns && (
                      <th className="py-2 px-4 whitespace-nowrap font-medium">Trace / Node</th>
                    )}
                    <th className="py-2 px-4 whitespace-nowrap font-medium">Policy Result</th>
                    <th className="py-2 px-4 whitespace-nowrap font-medium">Severity</th>
                    <th className="py-2 px-4 whitespace-nowrap font-medium">Findings</th>
                    {showTechnicalColumns && (
                      <th className="py-2 px-4 text-right whitespace-nowrap font-medium">
                        Eval Latency
                      </th>
                    )}
                    <th className="py-2 px-4 text-right whitespace-nowrap font-medium">Timestamp</th>
                    <th className="py-2 px-4 text-right whitespace-nowrap font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className={TBODY_CLS}>
                  {pagination.pageItems.map((audit) => {
                    const isSelected = selectedAuditId === audit.id;
                    const ruleList = audit.violations.map((v) => v.ruleId).join(', ');
                    return (
                      <tr
                        key={audit.id}
                        onClick={() => onSelectAudit(audit.id)}
                        aria-selected={isSelected || undefined}
                        className={`cursor-pointer transition-colors ${
                          isSelected ? 'bg-[#191D28]' : 'hover:bg-[#171A23]'
                        }`}
                      >
                        <td className="py-2.5 px-4 whitespace-nowrap max-w-[180px]">
                          <div
                            className="font-mono text-zinc-100 truncate"
                            title={audit.eventId}
                          >
                            {audit.eventId}
                          </div>
                          <div className="text-[11px] text-zinc-500 mt-0.5 truncate">
                            {formatSourceLabel(audit.sourceType)}
                          </div>
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap max-w-[175px]">
                          <div
                            className="font-mono text-zinc-200 truncate"
                            title={audit.conversationId}
                          >
                            {audit.conversationId}
                          </div>
                          <div
                            className="font-mono text-[11px] text-zinc-500 mt-0.5 truncate"
                            title={`${audit.agentId} · ${audit.policyVersion}`}
                          >
                            {audit.agentId} · {audit.policyVersion}
                          </div>
                        </td>
                        {showTechnicalColumns && (
                          <td className="py-2.5 px-4 whitespace-nowrap max-w-[160px]">
                            <div
                              className="font-mono text-[11px] text-zinc-300 truncate"
                              title={audit.correlationId ?? undefined}
                            >
                              {audit.correlationId ? audit.correlationId : '—'}
                            </div>
                            <div className="font-mono text-[11px] text-zinc-500 mt-0.5 truncate">
                              {audit.nodeInstanceId ?? '—'}
                            </div>
                          </td>
                        )}
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <StatusText status={audit.auditStatus} />
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <SeverityText severity={audit.severity} />
                        </td>
                        <td className="py-2.5 px-4 max-w-[185px]">
                          {audit.violations.length === 0 ? (
                            <span className="font-mono tabular-nums text-zinc-500">0</span>
                          ) : (
                            <div className="space-y-0.5">
                              <div className="font-mono tabular-nums text-zinc-200">
                                {audit.violations.length} finding
                                {audit.violations.length === 1 ? '' : 's'}
                              </div>
                              <div
                                className="font-mono text-[11px] text-rose-400/90 truncate"
                                title={ruleList}
                              >
                                {ruleList}
                              </div>
                            </div>
                          )}
                        </td>
                        {showTechnicalColumns && (
                          <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-300 whitespace-nowrap">
                            {audit.processingMs.toFixed(2)}ms
                          </td>
                        )}
                        <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-400 whitespace-nowrap">
                          {formatTimestamp(audit.createdAt)}
                        </td>
                        <td className="py-2.5 px-4 text-right whitespace-nowrap">
                          <div className="inline-flex items-center justify-end gap-1.5">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onSelectAudit(audit.id);
                              }}
                              className="px-2 py-1 rounded bg-[#161922] hover:bg-[#1D212D] active:scale-[0.985] border border-[#282C38] hover:border-[#343949] text-zinc-200 hover:text-zinc-50 inline-flex items-center gap-1 transition-all duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 whitespace-nowrap"
                            >
                              <Eye className="w-3 h-3 text-zinc-400" />
                              Inspect
                            </button>
                            <button
                              type="button"
                              onClick={(e) => void handleQuickReplay(e, audit)}
                              disabled={replayingId === audit.id}
                              className="px-2 py-1 rounded bg-[#161922] hover:bg-[#1D212D] active:scale-[0.985] disabled:active:scale-100 disabled:opacity-50 border border-[#282C38] hover:border-[#343949] text-zinc-200 hover:text-zinc-50 inline-flex items-center gap-1 transition-all duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 whitespace-nowrap"
                            >
                              <RotateCcw
                                className={`w-3 h-3 text-zinc-400 ${
                                  replayingId === audit.id
                                    ? 'animate-spin motion-reduce:animate-none'
                                    : ''
                                }`}
                              />
                              {replayingId === audit.id ? 'Replaying' : 'Replay'}
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* 5. Pagination Footer */}
            <div className="px-4 py-2.5 border-t border-[#20232D] bg-[#0E1015] flex flex-wrap items-center justify-between gap-3 text-xs text-zinc-400">
              <div className="font-mono tabular-nums">
                Showing {pagination.startIndex}–{pagination.endIndex} of {pagination.totalItems}{' '}
                records
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <label className="flex items-center gap-2">
                  <span>Rows per page</span>
                  <select
                    value={pageSize}
                    onChange={(e) => setPageSize(Number(e.target.value))}
                    aria-label="Rows per page"
                    className="rounded bg-[#0C0D12] border border-[#222530] px-2 py-1 text-xs font-mono text-zinc-200 focus:outline-none focus:border-blue-500/60"
                  >
                    <option value={10}>10</option>
                    <option value={25}>25</option>
                    <option value={50}>50</option>
                    <option value={100}>100</option>
                  </select>
                </label>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    disabled={pagination.safePage <= 1}
                    className={BTN_GHOST_CLS}
                  >
                    Previous
                  </button>
                  <span className="font-mono tabular-nums text-zinc-300">
                    Page {pagination.safePage} of {pagination.totalPages}
                  </span>
                  <button
                    type="button"
                    onClick={() => setPage((p) => Math.min(pagination.totalPages, p + 1))}
                    disabled={pagination.safePage >= pagination.totalPages}
                    className={BTN_GHOST_CLS}
                  >
                    Next
                  </button>
                </div>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
