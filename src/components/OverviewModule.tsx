import { useEffect, useRef, useState } from 'react';
import { ArrowRight, RefreshCw } from 'lucide-react';
import { fetchHealth, fetchOverview, fetchPolicies, formatDatabaseDialect } from '../lib/api';
import type {
  ApiHealthResponse,
  AuditRecord,
  DatabaseDialect,
  InvariantCheckResult,
  OverviewMetrics,
  PolicyVersionRecord,
} from '../types/voiceguard';
import {
  AlertBanner,
  BoundedPercentBar,
  BTN_PRIMARY_CLS,
  BTN_SECONDARY_CLS,
  MetaSep,
  MetricCell,
  ModuleHeader,
  PANEL_CLS,
  PanelHeader,
  TBODY_CLS,
  TechnicalDiagnostics,
  TH_ROW_CLS,
} from './ConsolePrimitives';
import {
  formatCategoryLabel,
  formatSourceLabel,
  formatTimestamp,
  getServiceHealthPresentation,
  sanitizeSafeErrorMessage,
  SeverityText,
  StatusText,
} from './StatusIndicator';

export type AggregatedInvariantStatus = 'PASS' | 'FAIL' | 'UNVERIFIED';

export interface OverviewInvariantSummaryItem {
  invariantId: InvariantCheckResult['invariantId'];
  name: string;
  status: AggregatedInvariantStatus;
  verifiedCount: number;
  failedCount: number;
  unverifiedCount: number;
  observedCount: number;
  latestDetail: string;
}

const INVARIANT_DEFINITIONS: Array<{
  invariantId: InvariantCheckResult['invariantId'];
  name: string;
  emptyDetail: string;
}> = [
  {
    invariantId: 'INV-IDEMPOTENCY',
    name: 'Duplicate Event Idempotency',
    emptyDetail: 'No persisted audit evaluations in current scope to verify event deduplication.',
  },
  {
    invariantId: 'INV-TRACEABILITY',
    name: 'Audit Evidence Traceability',
    emptyDetail: 'No persisted audit evaluations in current scope to verify SHA-256 evidence digests.',
  },
  {
    invariantId: 'INV-POLICY-CONSISTENCY',
    name: 'Policy Version Consistency',
    emptyDetail: 'No persisted audit evaluations in current scope to verify immutable policy binding.',
  },
  {
    invariantId: 'INV-DETERMINISM',
    name: 'Deterministic Policy Evaluation',
    emptyDetail: 'No persisted audit evaluations in current scope to verify deterministic replay.',
  },
  {
    invariantId: 'INV-SAFE-HANDLING',
    name: 'Validated Input & Failure Isolation',
    emptyDetail: 'No persisted audit evaluations in current scope to verify schema/isolation preconditions.',
  },
];

export function summarizeOverviewInvariants(
  audits: AuditRecord[],
): OverviewInvariantSummaryItem[] {
  return INVARIANT_DEFINITIONS.map((def) => {
    let verifiedCount = 0;
    let failedCount = 0;
    let unverifiedCount = 0;
    let latestDetail = def.emptyDetail;

    for (const audit of audits) {
      const check = audit.invariants.find((item) => item.invariantId === def.invariantId);
      if (!check) continue;
      if (latestDetail === def.emptyDetail && check.detail) {
        latestDetail = check.detail;
      }
      if (check.status === 'VERIFIED') {
        verifiedCount++;
      } else if (check.status === 'FAILED') {
        failedCount++;
      } else {
        unverifiedCount++;
      }
    }

    const observedCount = verifiedCount + failedCount + unverifiedCount;
    let status: AggregatedInvariantStatus = 'UNVERIFIED';
    if (observedCount === 0) {
      status = 'UNVERIFIED';
    } else if (failedCount > 0) {
      status = 'FAIL';
    } else if (unverifiedCount > 0 || verifiedCount < observedCount) {
      status = 'UNVERIFIED';
    } else {
      status = 'PASS';
    }

    return {
      invariantId: def.invariantId,
      name: def.name,
      status,
      verifiedCount,
      failedCount,
      unverifiedCount,
      observedCount,
      latestDetail,
    };
  });
}

function InvariantSummaryStateText({ status }: { status: AggregatedInvariantStatus }) {
  const colorMap: Record<AggregatedInvariantStatus, string> = {
    PASS: 'text-emerald-400',
    FAIL: 'text-rose-400',
    UNVERIFIED: 'text-amber-400',
  };
  return (
    <span className={`font-mono text-xs font-semibold whitespace-nowrap ${colorMap[status]}`}>
      {status}
    </span>
  );
}

interface OverviewModuleProps {
  onSelectAudit: (auditId: string) => void;
  onNavigate: (tab: 'ingest' | 'explorer' | 'safety' | 'adversarial' | 'performance') => void;
  refreshSignal: number;
  databaseDialect?: DatabaseDialect | null;
  health?: ApiHealthResponse | null;
  healthError?: string | null;
}

export function OverviewModule({
  onSelectAudit,
  onNavigate,
  refreshSignal,
  databaseDialect = null,
  health: shellHealth = null,
  healthError: shellHealthError = null,
}: OverviewModuleProps) {
  const [includeSeeded, setIncludeSeeded] = useState(true);
  const [metrics, setMetrics] = useState<OverviewMetrics | null>(null);
  const [policies, setPolicies] = useState<PolicyVersionRecord[]>([]);
  const [liveHealth, setLiveHealth] = useState<ApiHealthResponse | null>(shellHealth);
  const [liveHealthError, setLiveHealthError] = useState<string | null>(shellHealthError);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const requestSeqRef = useRef(0);

  useEffect(() => {
    if (shellHealth) setLiveHealth(shellHealth);
    if (shellHealthError) setLiveHealthError(shellHealthError);
  }, [shellHealth, shellHealthError]);

  const loadOverview = async (seededFlag: boolean) => {
    const seq = ++requestSeqRef.current;
    setLoading(true);
    setError(null);
    try {
      const [overviewResult, policiesResult, healthResult] = await Promise.allSettled([
        fetchOverview(seededFlag),
        fetchPolicies(),
        fetchHealth(),
      ]);

      if (seq !== requestSeqRef.current) return;

      if (overviewResult.status === 'rejected') {
        throw overviewResult.reason;
      }

      setMetrics(overviewResult.value);

      if (policiesResult.status === 'fulfilled') {
        setPolicies(policiesResult.value);
      }

      if (healthResult.status === 'fulfilled') {
        setLiveHealth(healthResult.value);
        setLiveHealthError(null);
      } else {
        setLiveHealth(null);
        setLiveHealthError(
          sanitizeSafeErrorMessage(
            healthResult.reason instanceof Error
              ? healthResult.reason.message
              : 'Service health check failed',
          ),
        );
      }
    } catch (err) {
      if (seq === requestSeqRef.current) {
        setError(
          sanitizeSafeErrorMessage(
            err instanceof Error ? err.message : 'Unable to load overview telemetry.',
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
    void loadOverview(includeSeeded);
  }, [includeSeeded, refreshSignal]);

  if (loading && !metrics) {
    return (
      <div className="space-y-5">
        <div className="h-16 rounded-md bg-[#12141B] border border-[#20232D] animate-pulse motion-reduce:animate-none" />
        <div className="h-24 rounded-md bg-[#12141B] border border-[#20232D] animate-pulse motion-reduce:animate-none" />
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          <div className="xl:col-span-7 h-80 rounded-md bg-[#12141B] border border-[#20232D] animate-pulse motion-reduce:animate-none" />
          <div className="xl:col-span-5 h-80 rounded-md bg-[#12141B] border border-[#20232D] animate-pulse motion-reduce:animate-none" />
        </div>
        <div className="h-64 rounded-md bg-[#12141B] border border-[#20232D] animate-pulse motion-reduce:animate-none" />
      </div>
    );
  }

  if (error) {
    return (
      <AlertBanner
        tone="error"
        action={
          <button
            type="button"
            onClick={() => void loadOverview(includeSeeded)}
            className={BTN_SECONDARY_CLS}
          >
            Retry
          </button>
        }
      >
        <p className="font-semibold text-rose-300">Failed to load system overview</p>
        <p className="text-zinc-300 mt-0.5">{error}</p>
      </AlertBanner>
    );
  }

  if (!metrics) return null;

  const activeDialect =
    metrics.databaseDialect ?? liveHealth?.database ?? databaseDialect ?? null;
  const dialectLabel = formatDatabaseDialect(activeDialect);

  const healthOk = liveHealth?.ok === true;
  const healthPresentation = getServiceHealthPresentation(liveHealth, liveHealthError);
  const submittedAndTestCount =
    metrics.liveCount + metrics.adversarialCount + metrics.loadTestCount;

  const invariantSummaries = summarizeOverviewInvariants(metrics.recentAudits);
  const observedInvariants = invariantSummaries.reduce((sum, i) => sum + i.observedCount, 0);
  const verifiedInvariants = invariantSummaries.reduce((sum, i) => sum + i.verifiedCount, 0);
  const failedInvariantChecks = invariantSummaries.reduce((sum, i) => sum + i.failedCount, 0);
  const unverifiedInvariantChecks = invariantSummaries.reduce(
    (sum, i) => sum + i.unverifiedCount,
    0,
  );

  const overallInvariantState: AggregatedInvariantStatus =
    metrics.totalAudits === 0 || observedInvariants === 0
      ? 'UNVERIFIED'
      : failedInvariantChecks > 0
        ? 'FAIL'
        : unverifiedInvariantChecks > 0
          ? 'UNVERIFIED'
          : 'PASS';

  const breachedAudits = metrics.flaggedAudits + metrics.criticalAlerts;

  const latestPolicy = policies[0] ?? null;
  const activeRuleCount = latestPolicy
    ? latestPolicy.rules.filter((rule) => rule.enabled).length
    : null;

  return (
    <div className="space-y-5">
      <ModuleHeader
        title="System Overview"
        description="Live safety validation and invariant verification monitoring workspace."
        metadata={
          <>
            <span>
              Service:{' '}
              <span className={`font-semibold ${healthPresentation.toneClass}`}>
                {healthPresentation.label}
              </span>
            </span>
            <MetaSep />
            <span>
              Scope: <span className="text-zinc-200">{metrics.totalAudits}</span> audited event(s)
              {includeSeeded && metrics.seededCount > 0 ? (
                <span className="text-zinc-400">
                  {' '}
                  (includes {metrics.seededCount} sample record
                  {metrics.seededCount === 1 ? '' : 's'})
                </span>
              ) : null}
            </span>
          </>
        }
        actions={
          <>
            <div
              role="group"
              aria-label="Audit data scope"
              className="flex items-center p-0.5 rounded bg-[#0E1015] border border-[#20232D]"
            >
              <button
                type="button"
                onClick={() => setIncludeSeeded(true)}
                aria-pressed={includeSeeded}
                className={`px-2.5 py-1 text-xs font-medium rounded-sm transition-all duration-150 motion-reduce:transition-none active:scale-[0.985] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 whitespace-nowrap shrink-0 ${
                  includeSeeded
                    ? 'bg-[#1A1E29] text-zinc-50'
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                All Events (Incl. Samples)
              </button>
              <button
                type="button"
                onClick={() => setIncludeSeeded(false)}
                aria-pressed={!includeSeeded}
                className={`px-2.5 py-1 text-xs font-medium rounded-sm transition-all duration-150 motion-reduce:transition-none active:scale-[0.985] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 whitespace-nowrap shrink-0 ${
                  !includeSeeded
                    ? 'bg-[#1A1E29] text-zinc-50'
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                Submitted &amp; Test Events
              </button>
            </div>

            <button
              type="button"
              onClick={() => void loadOverview(includeSeeded)}
              aria-label="Refresh system overview"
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

      {/* Unified Datadog-style Operational Telemetry Strip */}
      <section
        aria-label="Safety KPI summary"
        className="rounded-md bg-[#12141B] border border-[#20232D] grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[#20232D]"
      >
        <MetricCell
          label="Total Audited Events"
          value={metrics.totalAudits}
          status={
            <span
              className={`font-mono text-xs font-semibold whitespace-nowrap ${
                metrics.totalAudits === 0
                  ? 'text-zinc-400'
                  : breachedAudits > 0
                    ? 'text-amber-400'
                    : 'text-emerald-400'
              }`}
            >
              {metrics.totalAudits === 0 ? 'EMPTY' : `${metrics.passedAudits} PASS`}
            </span>
          }
          subtext={
            includeSeeded && metrics.seededCount > 0
              ? `${submittedAndTestCount} submitted & test · ${metrics.seededCount} sample · ${breachedAudits} flagged/critical`
              : `${submittedAndTestCount} submitted & test · ${breachedAudits} flagged/critical`
          }
        />

        <MetricCell
          label="Policy Violations"
          value={metrics.totalViolations}
          status={
            <span
              className={`font-mono text-xs font-semibold whitespace-nowrap ${
                metrics.totalAudits === 0
                  ? 'text-zinc-400'
                  : metrics.criticalAlerts > 0
                    ? 'text-rose-400'
                    : metrics.totalViolations > 0
                      ? 'text-amber-400'
                      : 'text-emerald-400'
              }`}
            >
              {metrics.totalAudits === 0
                ? 'NO DATA'
                : metrics.criticalAlerts > 0
                  ? `${metrics.criticalAlerts} CRITICAL`
                  : metrics.totalViolations > 0
                    ? `${metrics.flaggedAudits} FLAGGED`
                    : 'CLEAN'}
            </span>
          }
          meter={
            metrics.totalAudits > 0
              ? {
                  percent: metrics.complianceRate,
                  barClassName:
                    metrics.complianceRate === 100
                      ? 'bg-emerald-500/75'
                      : metrics.criticalAlerts > 0
                        ? 'bg-rose-500/75'
                        : 'bg-amber-500/75',
                  title: `Zero-violation call rate: ${metrics.complianceRate}% (${metrics.passedAudits}/${metrics.totalAudits})`,
                }
              : undefined
          }
          subtext={
            metrics.totalAudits > 0
              ? `${metrics.complianceRate}% zero-violation calls (${breachedAudits} breached)`
              : 'Zero audited transcripts in current scope'
          }
        />

        <MetricCell
          label="Verified Invariants"
          value={metrics.totalAudits > 0 ? `${metrics.invariantPassRate}%` : 'UNVERIFIED'}
          valueClassName={metrics.totalAudits > 0 ? 'text-zinc-100' : 'text-amber-400'}
          status={<InvariantSummaryStateText status={overallInvariantState} />}
          meter={
            metrics.totalAudits > 0
              ? {
                  percent: metrics.invariantPassRate,
                  barClassName:
                    overallInvariantState === 'PASS'
                      ? 'bg-emerald-500/75'
                      : overallInvariantState === 'FAIL'
                        ? 'bg-rose-500/75'
                        : 'bg-amber-500/75',
                  title: `Invariant verification coverage: ${metrics.invariantPassRate}% (${verifiedInvariants}/${observedInvariants})`,
                }
              : undefined
          }
          subtext={
            observedInvariants > 0
              ? `${verifiedInvariants}/${observedInvariants} checks verified across ${metrics.recentAudits.length} recent audits`
              : 'No invariant verification records in scope'
          }
        />

        <MetricCell
          label="Rejected Payloads & Fails"
          value={metrics.failureCount + failedInvariantChecks}
          valueClassName={failedInvariantChecks > 0 ? 'text-rose-400' : 'text-zinc-100'}
          status={
            <span
              className={`font-mono text-xs font-semibold whitespace-nowrap ${
                failedInvariantChecks > 0
                  ? 'text-rose-400'
                  : metrics.failureCount > 0 || unverifiedInvariantChecks > 0
                    ? 'text-amber-400'
                    : metrics.totalAudits > 0
                      ? 'text-emerald-400'
                      : 'text-zinc-400'
              }`}
            >
              {failedInvariantChecks > 0
                ? 'FAIL'
                : metrics.failureCount > 0 || unverifiedInvariantChecks > 0
                  ? 'ISOLATED'
                  : metrics.totalAudits > 0
                    ? 'NOMINAL'
                    : 'EMPTY'}
            </span>
          }
          subtext={`${metrics.failureCount} isolated payload failures · ${failedInvariantChecks} invariant fails`}
        />
      </section>

      {/* Invariants & Policy/Severity Breakdown */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        <section className={`xl:col-span-7 ${PANEL_CLS} flex flex-col`}>
          <PanelHeader
            title="System Health & Invariant Status"
            description="Aggregated from persisted audit invariant checks; never assumes verified without observed preconditions"
            right={
              <button
                type="button"
                onClick={() => onNavigate('safety')}
                className="text-xs font-medium text-blue-400 hover:text-blue-300 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded px-1 py-0.5 inline-flex items-center gap-1 whitespace-nowrap shrink-0"
              >
                Verify Live <ArrowRight className="w-3.5 h-3.5" />
              </button>
            }
          />

          <div className="divide-y divide-[#1B1E27] flex-1">
            {invariantSummaries.map((item) => (
              <div
                key={item.invariantId}
                className="px-4 py-3 flex items-start justify-between gap-4 hover:bg-[#161922]/60 transition-colors duration-150 motion-reduce:transition-none"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
                    <span className="font-mono font-medium text-zinc-300">{item.invariantId}</span>
                    <MetaSep />
                    <span className="font-medium text-zinc-100">{item.name}</span>
                  </div>
                  <p className="text-xs text-zinc-400 leading-relaxed">{item.latestDetail}</p>
                </div>

                <div className="text-right shrink-0 space-y-0.5">
                  <InvariantSummaryStateText status={item.status} />
                  <p className="text-[11px] font-mono tabular-nums text-zinc-500 whitespace-nowrap">
                    {item.observedCount > 0
                      ? `${item.verifiedCount}/${item.observedCount} ok`
                      : '0 observed'}
                  </p>
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className={`xl:col-span-5 ${PANEL_CLS} flex flex-col`}>
          <PanelHeader
            title="Policy & Severity Breakdown"
            description="Deterministic category matches and audit severity distribution"
            right={
              <button
                type="button"
                onClick={() => onNavigate('adversarial')}
                className="text-xs font-medium text-blue-400 hover:text-blue-300 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded px-1 py-0.5 inline-flex items-center gap-1 whitespace-nowrap shrink-0"
              >
                Adversarial Lab <ArrowRight className="w-3.5 h-3.5" />
              </button>
            }
          />

          {metrics.totalAudits === 0 ? (
            <div className="flex-1 p-8 flex flex-col items-center justify-center text-center gap-3">
              <p className="text-sm font-medium text-zinc-200">
                No audit telemetry in current scope
              </p>
              <p className="text-xs text-zinc-400 max-w-xs leading-relaxed">
                Ingest a voice agent transcript or switch scope to inspect historical demonstration
                distributions.
              </p>
              <button
                type="button"
                onClick={() => onNavigate('ingest')}
                className={BTN_PRIMARY_CLS}
              >
                Ingest Conversation
              </button>
            </div>
          ) : (
            <div className="p-4 space-y-5 flex-1">
              <div className="space-y-2.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-zinc-300">Violations by Category</span>
                  <span className="font-mono tabular-nums text-zinc-400">
                    {metrics.totalViolations} findings (0–100% share)
                  </span>
                </div>
                {metrics.totalViolations === 0 ? (
                  <p className="text-xs text-zinc-400 py-1.5">
                    Zero deterministic violations recorded across {metrics.totalAudits} audited
                    conversation(s).
                  </p>
                ) : (
                  <div className="space-y-2.5">
                    {metrics.violationsByCategory.map((item) => {
                      const sharePct =
                        metrics.totalViolations > 0
                          ? (item.count / metrics.totalViolations) * 100
                          : 0;
                      return (
                        <div key={item.category} className="space-y-1">
                          <div className="flex items-center justify-between text-xs">
                            <span className="text-zinc-200">
                              {formatCategoryLabel(item.category)}
                            </span>
                            <span className="font-mono tabular-nums text-zinc-300">
                              {item.count}{' '}
                              <span className="text-zinc-500">({sharePct.toFixed(1)}%)</span>
                            </span>
                          </div>
                          <BoundedPercentBar
                            percent={sharePct}
                            barClassName="bg-blue-500/80"
                            title={`${formatCategoryLabel(item.category)}: ${item.count} of ${metrics.totalViolations} violations (${sharePct.toFixed(1)}%)`}
                          />
                        </div>
                      );
                    })}
                    <div className="flex justify-between text-[10px] font-mono tabular-nums text-zinc-500 pt-0.5">
                      <span>0%</span>
                      <span>50%</span>
                      <span>100%</span>
                    </div>
                  </div>
                )}
              </div>

              <div className="pt-4 border-t border-[#20232D] space-y-2.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-zinc-300">Severity Distribution</span>
                  <span className="font-mono tabular-nums text-zinc-400">
                    {metrics.totalAudits} calls (0–100% share)
                  </span>
                </div>
                <div className="space-y-2.5">
                  {metrics.severityDistribution.map((item) => {
                    const sharePct =
                      metrics.totalAudits > 0 ? (item.count / metrics.totalAudits) * 100 : 0;
                    const barColor =
                      item.severity === 'CRITICAL'
                        ? 'bg-rose-500/80'
                        : item.severity === 'HIGH'
                          ? 'bg-orange-500/80'
                          : item.severity === 'MEDIUM'
                            ? 'bg-amber-500/80'
                            : item.severity === 'LOW'
                              ? 'bg-blue-500/80'
                              : 'bg-zinc-500/75';
                    return (
                      <div key={item.severity} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <SeverityText severity={item.severity} />
                          <span className="font-mono tabular-nums text-zinc-300">
                            {item.count}{' '}
                            <span className="text-zinc-500">({sharePct.toFixed(1)}%)</span>
                          </span>
                        </div>
                        <BoundedPercentBar
                          percent={sharePct}
                          barClassName={barColor}
                          title={`${item.severity}: ${item.count} of ${metrics.totalAudits} audited calls (${sharePct.toFixed(1)}%)`}
                        />
                      </div>
                    );
                  })}
                  <div className="flex justify-between text-[10px] font-mono tabular-nums text-zinc-500 pt-0.5">
                    <span>0%</span>
                    <span>50%</span>
                    <span>100%</span>
                  </div>
                </div>
              </div>
            </div>
          )}
        </section>
      </div>

      {/* Recent Audit Activity */}
      <section className={PANEL_CLS}>
        <PanelHeader
          title="Recent Audit Activity"
          description="Select any record to inspect verbatim transcript evidence, digests, and deterministic replay"
          right={
            <button
              type="button"
              onClick={() => onNavigate('explorer')}
              className={BTN_SECONDARY_CLS}
            >
              Open Audit Explorer
            </button>
          }
        />

        {metrics.recentAudits.length === 0 ? (
          <div className="p-10 text-center space-y-2.5">
            <p className="text-sm text-zinc-200 font-medium">
              No audit records in current view scope.
            </p>
            <p className="text-xs text-zinc-400">
              Ingest a conversation transcript or switch scope to inspect seeded demonstration
              records.
            </p>
            <div className="pt-1">
              <button
                type="button"
                onClick={() => onNavigate('ingest')}
                className={BTN_PRIMARY_CLS}
              >
                Ingest Conversation
              </button>
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className={TH_ROW_CLS}>
                  <th className="py-2.5 px-4 font-medium whitespace-nowrap">Event ID</th>
                  <th className="py-2.5 px-4 font-medium whitespace-nowrap">Conversation ID</th>
                  <th className="py-2.5 px-4 font-medium whitespace-nowrap">Origin</th>
                  <th className="py-2.5 px-4 font-medium whitespace-nowrap">Policy Result</th>
                  <th className="py-2.5 px-4 font-medium whitespace-nowrap">Severity</th>
                  <th className="py-2.5 px-4 font-medium text-right whitespace-nowrap">Findings</th>
                  <th className="py-2.5 px-4 font-medium text-right whitespace-nowrap">
                    Eval Latency
                  </th>
                  <th className="py-2.5 px-4 font-medium text-right whitespace-nowrap">
                    Timestamp
                  </th>
                </tr>
              </thead>
              <tbody className={TBODY_CLS}>
                {metrics.recentAudits.map((audit) => (
                  <tr
                    key={audit.id}
                    onClick={() => onSelectAudit(audit.id)}
                    className="hover:bg-[#171A23] cursor-pointer transition-colors"
                  >
                    <td
                      className="py-2.5 px-4 font-mono text-zinc-200 whitespace-nowrap max-w-[190px] truncate"
                      title={audit.eventId}
                    >
                      {audit.eventId}
                    </td>
                    <td
                      className="py-2.5 px-4 font-mono text-zinc-100 whitespace-nowrap max-w-[170px] truncate"
                      title={audit.conversationId}
                    >
                      {audit.conversationId}
                    </td>
                    <td className="py-2.5 px-4 text-zinc-400 whitespace-nowrap">
                      {formatSourceLabel(audit.sourceType)}
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <StatusText status={audit.auditStatus} />
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <SeverityText severity={audit.severity} />
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-200 whitespace-nowrap">
                      {audit.violations.length}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-400 whitespace-nowrap">
                      {audit.processingMs.toFixed(2)}ms
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-400 whitespace-nowrap">
                      {formatTimestamp(audit.createdAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Technical Diagnostics (Collapsed by Default) */}
      <TechnicalDiagnostics
        title="Technical Diagnostics"
        summary={
          dialectLabel
            ? `${dialectLabel} · Policy ${latestPolicy?.version ?? 'Unavailable'}`
            : `Policy ${latestPolicy?.version ?? 'Unavailable'}`
        }
      >
        <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x divide-[#20232D] text-xs">
          <div className="px-4 py-3 space-y-1">
            <dt className="text-zinc-400">Database Dialect</dt>
            <dd className="font-mono text-zinc-100">{dialectLabel ?? 'Unavailable'}</dd>
          </div>
          <div className="px-4 py-3 space-y-1">
            <dt className="text-zinc-400">Service Health</dt>
            <dd className={`font-mono font-semibold ${healthPresentation.toneClass}`}>
              {healthPresentation.label}
              {liveHealth?.service ? ` (${liveHealth.service})` : ''}
            </dd>
          </div>
          <div className="px-4 py-3 space-y-1">
            <dt className="text-zinc-400">Latest Policy Version</dt>
            <dd className="font-mono text-zinc-100">
              {latestPolicy
                ? `${latestPolicy.version} (${activeRuleCount}/${latestPolicy.rules.length})`
                : 'Unavailable'}
            </dd>
          </div>
          <div className="px-4 py-3 space-y-1">
            <dt className="text-zinc-400">Policy Digest</dt>
            <dd
              className="font-mono text-zinc-300 truncate"
              title={latestPolicy?.configHash ?? undefined}
            >
              {latestPolicy ? `${latestPolicy.configHash.slice(0, 16)}...` : 'Unavailable'}
            </dd>
          </div>
          <div className="px-4 py-3 space-y-1">
            <dt className="text-zinc-400">Eval Latency (Avg / P95)</dt>
            <dd className="font-mono tabular-nums text-zinc-100">
              {metrics.totalAudits > 0
                ? `${metrics.avgProcessingMs.toFixed(2)}ms / ${metrics.p95ProcessingMs.toFixed(2)}ms`
                : 'UNAVAILABLE'}
            </dd>
          </div>
          <div className="px-4 py-3 space-y-1">
            <dt className="text-zinc-400">Origin Breakdown</dt>
            <dd className="font-mono tabular-nums text-zinc-300">
              {metrics.liveCount} live · {metrics.adversarialCount} adv · {metrics.loadTestCount} load · {metrics.seededCount} sample
            </dd>
          </div>
        </dl>
        <div className="px-4 py-2 border-t border-[#20232D] text-[11px] font-mono text-zinc-500 flex flex-wrap justify-between gap-2">
          <span>
            Last health check:{' '}
            {liveHealth?.timestamp && healthOk
              ? formatTimestamp(liveHealth.timestamp)
              : liveHealthError
                ? 'Check Failed'
                : 'Unavailable'}
          </span>
        </div>
      </TechnicalDiagnostics>
    </div>
  );
}
