import { useEffect, useMemo, useRef, useState } from 'react';
import { Gauge, Play, RefreshCw, X } from 'lucide-react';
import {
  fetchHealth,
  fetchPerformanceMetrics,
  fetchPolicies,
  formatDatabaseDialect,
  runWorkloadBenchmark,
} from '../lib/api';
import type {
  ApiHealthResponse,
  DatabaseDialect,
  PolicyVersionRecord,
  ProcessingFailureRecord,
  WorkloadRunRecord,
} from '../types/voiceguard';
import {
  AlertBanner,
  BTN_PRIMARY_CLS,
  BTN_SECONDARY_CLS,
  INPUT_CLS,
  MetaSep,
  MetricCell,
  ModuleHeader,
  PANEL_CLS,
  PanelHeader,
  SELECT_CLS,
  TBODY_CLS,
  TechnicalDiagnostics,
  TH_ROW_CLS,
} from './ConsolePrimitives';
import {
  formatTimestamp,
  getServiceHealthPresentation,
  sanitizeSafeErrorMessage,
} from './StatusIndicator';

export type VerificationOutcome = 'PASS' | 'FAIL' | 'UNVERIFIED' | 'NOT EXECUTED';

export interface DistributedProfileSpec {
  id: 'smoke' | 'medium' | 'large' | 'duplicate-stress';
  label: string;
  description: string;
  configuredTotalEvents: number;
  configuredConcurrency: number;
  duplicateRatio: number;
  malformedRatio: number;
  batchSize: number;
  timeoutMs: number;
  npmScript: string;
  inProcessCompatiblePreset: {
    batchSize: number;
    concurrency: number;
    includeDuplicates: boolean;
    includeMalformed: boolean;
  } | null;
}

export const WORKLOAD_PROFILE_SPECS: readonly DistributedProfileSpec[] = [
  {
    id: 'smoke',
    label: 'Smoke',
    description:
      '100-event multi-instance smoke verification with duplicates (20%) and malformed payloads (5%).',
    configuredTotalEvents: 100,
    configuredConcurrency: 10,
    duplicateRatio: 0.2,
    malformedRatio: 0.05,
    batchSize: 50,
    timeoutMs: 10_000,
    npmScript: 'npm run benchmark:smoke',
    inProcessCompatiblePreset: {
      batchSize: 100,
      concurrency: 10,
      includeDuplicates: true,
      includeMalformed: true,
    },
  },
  {
    id: 'medium',
    label: 'Medium',
    description:
      '10,000-event sustained multi-instance throughput and idempotency benchmark (CLI distributed runner only).',
    configuredTotalEvents: 10_000,
    configuredConcurrency: 40,
    duplicateRatio: 0.15,
    malformedRatio: 0.02,
    batchSize: 500,
    timeoutMs: 15_000,
    npmScript: 'npm run benchmark:medium',
    inProcessCompatiblePreset: null,
  },
  {
    id: 'large',
    label: 'Large',
    description:
      '100,000-event daily volume stress profile (CLI distributed runner only; explicit opt-in).',
    configuredTotalEvents: 100_000,
    configuredConcurrency: 80,
    duplicateRatio: 0.15,
    malformedRatio: 0.01,
    batchSize: 1000,
    timeoutMs: 20_000,
    npmScript: 'npm run benchmark:large',
    inProcessCompatiblePreset: null,
  },
  {
    id: 'duplicate-stress',
    label: 'Duplicate Stress',
    description:
      '1,200 concurrent duplicate requests hammering shared eventIds at concurrency 200 (CLI distributed runner only).',
    configuredTotalEvents: 1200,
    configuredConcurrency: 200,
    duplicateRatio: 0.99,
    malformedRatio: 0,
    batchSize: 1200,
    timeoutMs: 20_000,
    npmScript: 'npm run benchmark:duplicate',
    inProcessCompatiblePreset: null,
  },
] as const;

export interface ReliabilityCheckItem {
  id: string;
  label: string;
  status: VerificationOutcome;
  evidence: string;
}

export interface PerformanceApiPayload {
  databaseDialect?: DatabaseDialect;
  measuredStats: {
    committedAudits: number;
    liveAudits: number;
    loadTestAudits: number;
    seededAudits: number;
    failureCount: number;
    p50Ms: number;
    p95Ms: number;
    p99Ms: number;
    maxMs: number;
    avgMs: number;
  };
  workloadRuns: WorkloadRunRecord[];
  failures: ProcessingFailureRecord[];
}

export function formatMeasuredLatency(
  valueMs: number,
  sampleCount: number,
  decimals = 3,
): string {
  if (sampleCount <= 0) return 'UNAVAILABLE';
  return `${valueMs.toFixed(decimals)}ms`;
}

export function computePeakObservedConcurrency(runs: WorkloadRunRecord[]): number | null {
  if (runs.length === 0) return null;
  let peak = 0;
  for (const run of runs) {
    if (run.concurrency > peak) peak = run.concurrency;
  }
  return peak > 0 ? peak : null;
}

export function computeErrorRatePercent(
  committedAudits: number,
  failureCount: number,
): string {
  const total = committedAudits + failureCount;
  if (total <= 0) return 'UNAVAILABLE';
  return `${((failureCount / total) * 100).toFixed(2)}%`;
}

export function buildReliabilityChecks(
  data: PerformanceApiPayload | null,
): ReliabilityCheckItem[] {
  if (!data) {
    return [
      {
        id: 'dup-idempotency',
        label: 'Duplicate / Idempotency Verification',
        status: 'UNVERIFIED',
        evidence: 'Performance telemetry not yet loaded.',
      },
      {
        id: 'accepted-persistence',
        label: 'Accepted-Event Persistence',
        status: 'UNVERIFIED',
        evidence: 'Performance telemetry not yet loaded.',
      },
      {
        id: 'no-lost-events',
        label: 'No-Lost-Event Verification',
        status: 'UNVERIFIED',
        evidence: 'Performance telemetry not yet loaded.',
      },
      {
        id: 'retry-behavior',
        label: 'Retry & Failover Behavior',
        status: 'NOT EXECUTED',
        evidence: 'Requires multi-instance CLI distributed benchmark.',
      },
      {
        id: 'api-restart',
        label: 'API Instance Shutdown / Restart',
        status: 'NOT EXECUTED',
        evidence: 'Requires CLI --run-failure-scenarios lifecycle harness.',
      },
      {
        id: 'db-outage',
        label: 'Database Outage & Recovery',
        status: 'NOT EXECUTED',
        evidence: 'Requires CLI database pause/resume recovery harness.',
      },
      {
        id: 'hash-integrity',
        label: 'Integrity / SHA-256 Hash Verification',
        status: 'UNVERIFIED',
        evidence: 'Verified via Invariant Verification / Replay or CLI verifier.',
      },
    ];
  }

  const totalDupBlocked = data.workloadRuns.reduce(
    (sum, r) => sum + r.duplicateBlockedCount,
    0,
  );
  const latestRun = data.workloadRuns[0] ?? null;
  const allWorkloadAccounted =
    latestRun !== null &&
    latestRun.totalRequests > 0 &&
    latestRun.succeededCount + latestRun.duplicateBlockedCount + latestRun.failedCount ===
      latestRun.totalRequests;

  return [
    {
      id: 'dup-idempotency',
      label: 'Duplicate / Idempotency Verification',
      status:
        totalDupBlocked > 0
          ? 'PASS'
          : data.workloadRuns.length > 0
            ? 'NOT EXECUTED'
            : 'NOT EXECUTED',
      evidence:
        totalDupBlocked > 0
          ? `${totalDupBlocked} duplicate request(s) blocked across recorded in-process workload runs.`
          : 'No workload run with injected duplicates executed yet.',
    },
    {
      id: 'accepted-persistence',
      label: 'Accepted-Event Persistence',
      status: data.measuredStats.committedAudits > 0 ? 'PASS' : 'UNVERIFIED',
      evidence:
        data.measuredStats.committedAudits > 0
          ? `${data.measuredStats.committedAudits} committed audit record(s) persisted (${data.measuredStats.loadTestAudits} from workload runs).`
          : 'Zero committed audits recorded in storage.',
    },
    {
      id: 'no-lost-events',
      label: 'No-Lost-Event Verification',
      status: latestRun === null ? 'NOT EXECUTED' : allWorkloadAccounted ? 'PASS' : 'FAIL',
      evidence:
        latestRun === null
          ? 'Execute a workload run or CLI distributed benchmark to verify request accounting.'
          : allWorkloadAccounted
            ? `Latest run accounted for all ${latestRun.totalRequests} tasks (${latestRun.succeededCount} committed, ${latestRun.duplicateBlockedCount} duplicate blocked, ${latestRun.failedCount} rejected).`
            : `Latest run accounting mismatch on ${latestRun.totalRequests} tasks.`,
    },
    {
      id: 'retry-behavior',
      label: 'Retry & Failover Behavior',
      status: 'NOT EXECUTED',
      evidence:
        'Cross-instance HTTP retry/failover is executed only by scripts/distributedBenchmark.ts, not in-process runs.',
    },
    {
      id: 'api-restart',
      label: 'API Instance Shutdown / Restart',
      status: 'NOT EXECUTED',
      evidence:
        'Requires external process stop/start hooks via CLI distributed benchmark (--run-failure-scenarios).',
    },
    {
      id: 'db-outage',
      label: 'Database Outage & Recovery',
      status: 'NOT EXECUTED',
      evidence:
        'Requires external database pause/resume hooks via CLI distributed benchmark (--run-failure-scenarios).',
    },
    {
      id: 'hash-integrity',
      label: 'Integrity / SHA-256 Hash Verification',
      status: 'UNVERIFIED',
      evidence:
        '/api/performance aggregates latencies and counts; inspect Invariant Verification or Replay for SHA-256 digest proofs.',
    },
  ];
}

function VerificationOutcomeText({ status }: { status: VerificationOutcome }) {
  const map: Record<VerificationOutcome, string> = {
    PASS: 'text-emerald-400',
    FAIL: 'text-rose-400',
    UNVERIFIED: 'text-amber-400',
    'NOT EXECUTED': 'text-zinc-400',
  };
  return (
    <span className={`font-mono text-xs font-semibold whitespace-nowrap ${map[status]}`}>
      {status}
    </span>
  );
}

interface PerformanceModuleProps {
  onWorkloadCompleted: () => void;
  refreshSignal: number;
  databaseDialect?: DatabaseDialect | null;
}

export function PerformanceModule({
  onWorkloadCompleted,
  refreshSignal,
  databaseDialect = null,
}: PerformanceModuleProps) {
  const [data, setData] = useState<PerformanceApiPayload | null>(null);
  const [health, setHealth] = useState<ApiHealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [policies, setPolicies] = useState<PolicyVersionRecord[]>([]);
  const [policyVersion, setPolicyVersion] = useState('vg-policy-1.0.0');

  const [selectedProfileId, setSelectedProfileId] =
    useState<DistributedProfileSpec['id']>('smoke');
  const [batchSize, setBatchSize] = useState(60);
  const [concurrency, setConcurrency] = useState(8);
  const [includeDuplicates, setIncludeDuplicates] = useState(true);
  const [includeMalformed, setIncludeMalformed] = useState(true);

  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [workloadFeedback, setWorkloadFeedback] = useState<string | null>(null);
  const requestSeqRef = useRef(0);

  const loadMetrics = async () => {
    const seq = ++requestSeqRef.current;
    setLoading(true);
    setError(null);

    try {
      const [perfRes, polsRes, healthRes] = await Promise.allSettled([
        fetchPerformanceMetrics(),
        fetchPolicies(),
        fetchHealth(),
      ]);

      if (seq !== requestSeqRef.current) return;

      if (perfRes.status === 'rejected') {
        throw perfRes.reason;
      }
      setData(perfRes.value);

      if (polsRes.status === 'fulfilled') {
        setPolicies(polsRes.value);
        if (
          polsRes.value.length > 0 &&
          !polsRes.value.some((p) => p.version === policyVersion)
        ) {
          setPolicyVersion(polsRes.value[0].version);
        }
      }

      if (healthRes.status === 'fulfilled') {
        setHealth(healthRes.value);
        setHealthError(null);
      } else {
        setHealth(null);
        setHealthError(
          sanitizeSafeErrorMessage(
            healthRes.reason instanceof Error
              ? healthRes.reason.message
              : 'Service health check failed',
          ),
        );
      }
    } catch (err) {
      if (seq === requestSeqRef.current) {
        setError(
          sanitizeSafeErrorMessage(
            err instanceof Error ? err.message : 'Unable to load performance metrics.',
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
    void loadMetrics();
  }, [refreshSignal]);

  const executeWorkload = async (e: React.FormEvent) => {
    e.preventDefault();
    setRunning(true);
    setError(null);
    setWorkloadFeedback(null);
    try {
      const result = await runWorkloadBenchmark({
        batchSize,
        concurrency,
        includeDuplicates,
        includeMalformed,
        policyVersion,
      });
      await loadMetrics();
      setWorkloadFeedback(
        `Workload completed: ${result.succeededCount} committed, ${result.duplicateBlockedCount} duplicate blocked, ${result.failedCount} rejected (${result.throughputRps.toFixed(1)} eval/s).`,
      );
      onWorkloadCompleted();
    } catch (err) {
      setError(
        sanitizeSafeErrorMessage(
          err instanceof Error ? err.message : 'Workload execution failed.',
        ),
      );
    } finally {
      setRunning(false);
    }
  };

  const applyProfilePreset = (profile: DistributedProfileSpec) => {
    setSelectedProfileId(profile.id);
    if (profile.inProcessCompatiblePreset) {
      setBatchSize(profile.inProcessCompatiblePreset.batchSize);
      setConcurrency(profile.inProcessCompatiblePreset.concurrency);
      setIncludeDuplicates(profile.inProcessCompatiblePreset.includeDuplicates);
      setIncludeMalformed(profile.inProcessCompatiblePreset.includeMalformed);
    }
  };

  const activeDialect = data?.databaseDialect ?? health?.database ?? databaseDialect ?? null;
  const dialectLabel = formatDatabaseDialect(activeDialect);
  const healthPresentation = getServiceHealthPresentation(health, healthError);

  const latestRun = data?.workloadRuns[0] ?? null;
  const peakConcurrency = useMemo(
    () => (data ? computePeakObservedConcurrency(data.workloadRuns) : null),
    [data],
  );
  const reliabilityChecks = useMemo(() => buildReliabilityChecks(data), [data]);

  const recentChartRuns = useMemo(() => {
    if (!data || data.workloadRuns.length === 0) return [];
    return [...data.workloadRuns].slice(0, 8).reverse();
  }, [data]);

  const maxRps = Math.max(1, ...recentChartRuns.map((r) => r.throughputRps));
  const maxLatencyChartMs = data
    ? Math.max(
        0.001,
        data.measuredStats.maxMs,
        data.measuredStats.p99Ms,
        data.measuredStats.p95Ms,
        data.measuredStats.p50Ms,
      )
    : 1;

  const totalRunRequests =
    data?.workloadRuns.reduce((s, r) => s + r.totalRequests, 0) ?? 0;
  const totalRunSucceeded =
    data?.workloadRuns.reduce((s, r) => s + r.succeededCount, 0) ?? 0;
  const totalRunDupBlocked =
    data?.workloadRuns.reduce((s, r) => s + r.duplicateBlockedCount, 0) ?? 0;
  const totalRunRejected =
    data?.workloadRuns.reduce((s, r) => s + r.failedCount, 0) ?? 0;

  // Distinct executed batch configurations for comparison
  const distinctConfigs = useMemo(() => {
    if (!data) return [];
    const map = new Map<string, WorkloadRunRecord>();
    for (const run of data.workloadRuns) {
      const key = `${run.totalRequests}x${run.concurrency}`;
      if (!map.has(key)) map.set(key, run);
    }
    return Array.from(map.values());
  }, [data]);

  const selectedProfile =
    WORKLOAD_PROFILE_SPECS.find((p) => p.id === selectedProfileId) ??
    WORKLOAD_PROFILE_SPECS[0];

  return (
    <div className="space-y-5">
      {/* 1. Header and Benchmark Controls */}
      <ModuleHeader
        title="Performance & Capacity"
        description="Measure ingestion throughput, latency, concurrency, and recovery behavior under controlled workloads."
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
              Benchmark Status:{' '}
              <span
                className={`inline-flex items-center gap-1.5 ${
                  running ? 'text-amber-400' : 'text-zinc-200'
                }`}
              >
                {running && (
                  <span
                    aria-hidden="true"
                    className="inline-block w-1.5 h-1.5 rounded-full bg-amber-400 vg-active-dot"
                  />
                )}
                {running
                  ? 'RUNNING'
                  : data && data.workloadRuns.length > 0
                    ? `${data.workloadRuns.length} RECORDED RUN(S)`
                    : 'NOT YET EXECUTED'}
              </span>
            </span>
            <MetaSep />
            <span>
              Samples:{' '}
              <span className="text-zinc-200">
                {data ? data.measuredStats.committedAudits : 'UNAVAILABLE'}
              </span>{' '}
              evaluated event(s)
            </span>
          </>
        }
        actions={
          <button
            type="button"
            onClick={() => void loadMetrics()}
            aria-label="Refresh performance telemetry"
            className={BTN_SECONDARY_CLS}
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${loading ? 'animate-spin motion-reduce:animate-none' : ''}`}
            />
            Refresh
          </button>
        }
      />

      {/* Concise Measurement Scope Notice */}
      <AlertBanner tone="warning">
        <p>
          <span className="font-mono font-semibold text-amber-400">MEASUREMENT SCOPE:</span>{' '}
          Console metrics reflect single-node in-process safety evaluations and controlled workload
          runs. Multi-instance distributed HTTP benchmarks require a shared-database cluster
          executed separately via CLI.
        </p>
      </AlertBanner>

      {loading && !data && (
        <div className={PANEL_CLS}>
          <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x divide-[#20232D]">
            {Array.from({ length: 6 }).map((_, idx) => (
              <div key={idx} className="px-4 py-4 space-y-2.5 animate-pulse motion-reduce:animate-none">
                <div className="h-3 w-20 rounded bg-zinc-800/60" />
                <div className="h-7 w-16 rounded bg-zinc-800/40" />
                <div className="h-2.5 w-24 rounded bg-zinc-800/30" />
              </div>
            ))}
          </div>
        </div>
      )}

      {error && !data && (
        <AlertBanner
          tone="error"
          action={
            <button
              type="button"
              onClick={() => void loadMetrics()}
              className={BTN_SECONDARY_CLS}
            >
              Retry
            </button>
          }
        >
          <span className="font-semibold text-rose-300">
            Failed to load performance telemetry:
          </span>{' '}
          {error}
        </AlertBanner>
      )}

      {/* 2. Key Performance Metrics (Telemetry Strip) */}
      {data && (
        <section className="space-y-3">
          <div className={PANEL_CLS}>
            <PanelHeader
              title="System Performance Telemetry"
              right={
                <span className="text-xs font-mono text-zinc-400">
                  Measured from persisted evaluations &amp; controlled workload runs
                </span>
              }
            />
            <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x divide-[#20232D]">
              <MetricCell
                label="Latest Eval Rate"
                value={
                  latestRun && latestRun.totalRequests > 0
                    ? `${latestRun.throughputRps.toFixed(1)} eval/s`
                    : 'NOT MEASURED'
                }
                subtext={
                  latestRun ? `Batch (${latestRun.totalRequests} req)` : 'No workload run'
                }
              />

              <MetricCell
                label="Committed Events"
                value={data.measuredStats.committedAudits}
                subtext={`${Math.max(0, data.measuredStats.committedAudits - data.measuredStats.seededAudits)} submitted & test · ${data.measuredStats.seededAudits} sample`}
              />

              <MetricCell
                label="P50 / Avg Latency"
                value={formatMeasuredLatency(
                  data.measuredStats.p50Ms,
                  data.measuredStats.committedAudits,
                )}
                subtext={`Avg: ${formatMeasuredLatency(
                  data.measuredStats.avgMs,
                  data.measuredStats.committedAudits,
                )}`}
              />

              <MetricCell
                label="P95 / P99 Latency"
                value={formatMeasuredLatency(
                  data.measuredStats.p95Ms,
                  data.measuredStats.committedAudits,
                )}
                subtext={`P99: ${formatMeasuredLatency(
                  data.measuredStats.p99Ms,
                  data.measuredStats.committedAudits,
                )}`}
              />

              <MetricCell
                label="Rejection / Failure Rate"
                value={computeErrorRatePercent(
                  data.measuredStats.committedAudits,
                  data.measuredStats.failureCount,
                )}
                valueClassName={
                  data.measuredStats.failureCount > 0 ? 'text-rose-400' : 'text-zinc-100'
                }
                subtext={`${data.measuredStats.failureCount} isolated failure(s)`}
              />

              <MetricCell
                label="Peak Chunk Concurrency"
                value={peakConcurrency !== null ? `${peakConcurrency} tasks` : 'NOT MEASURED'}
                subtext={
                  data.workloadRuns.length > 0
                    ? `${data.workloadRuns.length} workload run(s) recorded`
                    : 'No workload run'
                }
              />
            </div>
          </div>
        </section>
      )}

      {/* 3. Data-Driven Performance Visualizations */}
      {data && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* Latency Distribution Chart */}
          <section className={`xl:col-span-6 ${PANEL_CLS}`}>
            <PanelHeader
              title="Measured Latency Distribution"
              description={`Computed from ${data.measuredStats.committedAudits} persisted safety audit(s).`}
              right={
                <span className="text-xs font-mono text-zinc-400 tabular-nums">
                  Unit: ms · Max:{' '}
                  {formatMeasuredLatency(
                    data.measuredStats.maxMs,
                    data.measuredStats.committedAudits,
                  )}
                </span>
              }
            />

            <div className="p-4">
              {data.measuredStats.committedAudits === 0 ? (
                <div className="py-8 text-center text-xs text-zinc-400 font-mono">
                  UNAVAILABLE — Zero latency samples recorded.
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="relative space-y-2.5">
                    {[
                      { label: 'P50 (Median)', value: data.measuredStats.p50Ms, color: 'bg-blue-500/75' },
                      { label: 'Average', value: data.measuredStats.avgMs, color: 'bg-zinc-400/70' },
                      { label: 'P95', value: data.measuredStats.p95Ms, color: 'bg-blue-400/85' },
                      { label: 'P99', value: data.measuredStats.p99Ms, color: 'bg-blue-300/85' },
                      { label: 'Max Observed', value: data.measuredStats.maxMs, color: 'bg-zinc-200/85' },
                    ].map((bar) => {
                      const pct = Math.min(
                        100,
                        Math.max(2, (bar.value / maxLatencyChartMs) * 100),
                      );
                      return (
                        <div
                          key={bar.label}
                          title={`${bar.label}: ${bar.value.toFixed(3)} ms (${pct.toFixed(1)}% of max observed)`}
                          className="grid grid-cols-12 items-center gap-3 text-xs group"
                        >
                          <span className="col-span-4 sm:col-span-3 font-mono text-zinc-300 truncate">
                            {bar.label}
                          </span>
                          <div className="col-span-5 sm:col-span-6 relative h-2 rounded-sm bg-[#0C0D12] border border-[#1E212B] overflow-hidden">
                            <div
                              aria-hidden="true"
                              className="absolute inset-y-0 left-1/2 w-px bg-[#232733]"
                            />
                            <div
                              className={`relative h-full vg-bar-enter transition-[width] duration-200 ease-out motion-reduce:transition-none ${bar.color} transition-opacity group-hover:opacity-100`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                          <span className="col-span-3 text-right font-mono tabular-nums text-zinc-200">
                            {bar.value.toFixed(3)} ms
                          </span>
                        </div>
                      );
                    })}
                  </div>

                  <div className="grid grid-cols-12 gap-3 pt-1.5 border-t border-[#1B1E27]">
                    <span className="col-span-4 sm:col-span-3 text-[10px] font-mono text-zinc-500">
                      Observed range
                    </span>
                    <div className="col-span-5 sm:col-span-6 flex justify-between text-[10px] font-mono tabular-nums text-zinc-500">
                      <span>0 ms</span>
                      <span>{(maxLatencyChartMs / 2).toFixed(2)} ms</span>
                      <span>{maxLatencyChartMs.toFixed(2)} ms</span>
                    </div>
                    <span className="col-span-3 text-right text-[10px] font-mono text-zinc-500">
                      {data.measuredStats.committedAudits} samples
                    </span>
                  </div>
                </div>
              )}
            </div>
          </section>

          {/* Throughput & Outcome Distribution Chart */}
          <section className={`xl:col-span-6 ${PANEL_CLS}`}>
            <PanelHeader
              title="Recorded Workload Throughput & Outcomes"
              description="Measured in-process evaluation rates and 0–100% outcome shares (no synthetic points)."
              right={
                <span className="text-xs font-mono text-zinc-400 tabular-nums">
                  {recentChartRuns.length} run(s) plotted
                </span>
              }
            />

            <div className="p-4">
              {recentChartRuns.length === 0 ? (
                <div className="py-8 text-center text-xs text-zinc-400">
                  NOT EXECUTED — Run an in-process workload below to measure throughput and outcome
                  ratios.
                </div>
              ) : (
                <div className="space-y-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-zinc-400 pb-2 border-b border-[#1B1E27]">
                    <span>Scale: 0 – {maxRps.toFixed(1)} eval/s</span>
                    <div className="flex items-center gap-3">
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-2 h-2 rounded-xs bg-blue-500/80" aria-hidden="true" />
                        Committed
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-2 h-2 rounded-xs bg-zinc-400/75" aria-hidden="true" />
                        Dup. Blocked
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="w-2 h-2 rounded-xs bg-amber-500/80" aria-hidden="true" />
                        Rejected
                      </span>
                    </div>
                  </div>

                  <div className="space-y-3">
                    {recentChartRuns.map((run) => {
                      const widthPct = Math.min(
                        100,
                        Math.max(2, (run.throughputRps / maxRps) * 100),
                      );
                      const totalReq = Math.max(1, run.totalRequests);
                      const okShare = (run.succeededCount / totalReq) * 100;
                      const dupShare = (run.duplicateBlockedCount / totalReq) * 100;
                      const rejShare = (run.failedCount / totalReq) * 100;
                      const tooltip = `${formatTimestamp(run.createdAt)} | n=${run.totalRequests}, c=${run.concurrency} | ${run.throughputRps.toFixed(1)} eval/s | Committed: ${run.succeededCount} (${okShare.toFixed(1)}%), Dup: ${run.duplicateBlockedCount} (${dupShare.toFixed(1)}%), Rejected: ${run.failedCount} (${rejShare.toFixed(1)}%)`;
                      return (
                        <div key={run.id} title={tooltip} className="space-y-1 text-xs font-mono tabular-nums">
                          <div className="flex items-center justify-between gap-2 text-zinc-300">
                            <span className="truncate">
                              {formatTimestamp(run.createdAt)} · n={run.totalRequests} · c=
                              {run.concurrency}
                            </span>
                            <span className="text-zinc-100 shrink-0">
                              {run.throughputRps.toFixed(1)} eval/s
                            </span>
                          </div>
                          <div className="grid grid-cols-12 gap-2 items-center">
                            <div className="col-span-8 relative h-1.5 rounded-sm bg-[#0C0D12] border border-[#1E212B] overflow-hidden">
                              <div
                                aria-hidden="true"
                                className="absolute inset-y-0 left-1/2 w-px bg-[#232733]"
                              />
                              <div
                                className="relative h-full vg-bar-enter transition-[width] duration-200 ease-out motion-reduce:transition-none bg-blue-500/80"
                                style={{ width: `${widthPct}%` }}
                              />
                            </div>
                            <div
                              className="col-span-4 h-1.5 rounded-sm bg-[#0C0D12] border border-[#1E212B] overflow-hidden flex"
                              title={`Outcomes: ${okShare.toFixed(0)}% committed / ${dupShare.toFixed(0)}% dup / ${rejShare.toFixed(0)}% rejected`}
                            >
                              {okShare > 0 && (
                                <div
                                  className="h-full vg-bar-enter transition-[width] duration-200 ease-out motion-reduce:transition-none bg-blue-500/80"
                                  style={{ width: `${okShare}%` }}
                                />
                              )}
                              {dupShare > 0 && (
                                <div
                                  className="h-full vg-bar-enter transition-[width] duration-200 ease-out motion-reduce:transition-none bg-zinc-400/75"
                                  style={{ width: `${dupShare}%` }}
                                />
                              )}
                              {rejShare > 0 && (
                                <div
                                  className="h-full vg-bar-enter transition-[width] duration-200 ease-out motion-reduce:transition-none bg-amber-500/80"
                                  style={{ width: `${rejShare}%` }}
                                />
                              )}
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>

                  {distinctConfigs.length >= 2 && (
                    <div className="pt-3 border-t border-[#20232D] text-xs font-mono text-zinc-400">
                      <span className="text-zinc-200">Profile Comparison: </span>
                      {distinctConfigs
                        .slice(0, 4)
                        .map(
                          (c) =>
                            `n=${c.totalRequests}/c=${c.concurrency}: ${c.throughputRps.toFixed(1)} eval/s (P95 ${c.p95Ms.toFixed(2)}ms)`,
                        )
                        .join(' · ')}
                    </div>
                  )}
                </div>
              )}
            </div>
          </section>
        </div>
      )}

      {/* 4. Controlled Workload Runner + Reliability Verification */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <form onSubmit={executeWorkload} className={`xl:col-span-5 ${PANEL_CLS}`}>
          <PanelHeader
            title={
              <span className="flex items-center gap-2">
                <Gauge className="w-4 h-4 text-blue-400" />
                Run Controlled Workload Benchmark
              </span>
            }
            description="Executes concurrent safety evaluations with optional duplicate and malformed payload checks."
          />

          <div className="p-4 space-y-3.5">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] font-medium text-zinc-400 mb-1">
                  Configured Batch Size (10–250)
                </label>
                <input
                  type="number"
                  min={10}
                  max={250}
                  value={batchSize}
                  onChange={(e) => setBatchSize(Number(e.target.value))}
                  className={`${INPUT_CLS} tabular-nums`}
                />
              </div>

              <div>
                <label className="block text-[11px] font-medium text-zinc-400 mb-1">
                  Chunk Concurrency (1–20)
                </label>
                <input
                  type="number"
                  min={1}
                  max={20}
                  value={concurrency}
                  onChange={(e) => setConcurrency(Number(e.target.value))}
                  className={`${INPUT_CLS} tabular-nums`}
                />
              </div>
            </div>

            <div>
              <label className="block text-[11px] font-medium text-zinc-400 mb-1">
                Target Policy Version
              </label>
              <select
                value={policyVersion}
                onChange={(e) => setPolicyVersion(e.target.value)}
                className={`${SELECT_CLS} font-mono`}
              >
                {policies.length === 0 ? (
                  <option value={policyVersion}>{policyVersion}</option>
                ) : (
                  policies.map((p) => (
                    <option key={p.version} value={p.version}>
                      {p.version}
                    </option>
                  ))
                )}
              </select>
            </div>

            <div className="space-y-2 text-xs text-zinc-300 pt-1">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeDuplicates}
                  onChange={(e) => setIncludeDuplicates(e.target.checked)}
                  className="accent-blue-500"
                />
                Inject duplicate event IDs (~10% of batch)
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeMalformed}
                  onChange={(e) => setIncludeMalformed(e.target.checked)}
                  className="accent-blue-500"
                />
                Inject malformed payloads (~6% of batch)
              </label>
            </div>

            {error && <AlertBanner tone="error">{error}</AlertBanner>}
            {workloadFeedback && (
              <AlertBanner
                tone="success"
                action={
                  <button
                    type="button"
                    onClick={() => setWorkloadFeedback(null)}
                    aria-label="Dismiss workload feedback"
                    className="text-zinc-400 hover:text-zinc-200 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded p-0.5"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                }
              >
                <span className="font-mono">{workloadFeedback}</span>
              </AlertBanner>
            )}
          </div>

          <div className="px-4 py-3 bg-[#0E1015] border-t border-[#20232D] flex items-center justify-between gap-3">
            <span className="text-xs font-mono text-zinc-400">Single-node controlled run</span>
            <button
              type="submit"
              disabled={running}
              className={BTN_PRIMARY_CLS}
            >
              {running ? (
                <span
                  aria-hidden="true"
                  className="inline-block w-1.5 h-1.5 rounded-full bg-white vg-active-dot"
                />
              ) : (
                <Play className="w-3.5 h-3.5" />
              )}
              {running ? 'Running Workload...' : 'Execute Workload Test'}
            </button>
          </div>
        </form>

        {/* Reliability and Recovery Results */}
        <section className={`xl:col-span-7 ${PANEL_CLS}`}>
          <PanelHeader
            title="Reliability & Recovery Verification"
            description="Truthful verification status derived strictly from observed evidence."
          />
          <div className="divide-y divide-[#1B1E27]">
            {reliabilityChecks.map((check) => (
              <div key={check.id} className="p-3.5 flex items-start justify-between gap-4 text-xs">
                <div className="space-y-0.5 min-w-0">
                  <p className="font-medium text-zinc-200">{check.label}</p>
                  <p className="text-zinc-400 leading-relaxed">{check.evidence}</p>
                </div>
                <VerificationOutcomeText status={check.status} />
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* 5. Recorded Workload History & Isolated Failures */}
      <div className={PANEL_CLS}>
        <PanelHeader
          title={`Recorded Workload Test Results (${data?.workloadRuns.length ?? 0})`}
          description="Persisted controlled workload executions with run IDs, timestamps, and measured percentiles."
        />

        {!data || data.workloadRuns.length === 0 ? (
          <div className="p-8 text-center text-xs text-zinc-400">
            No workload benchmarks run yet. Click &ldquo;Execute Workload Test&rdquo; above to
            measure real throughput and percentiles.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className={TH_ROW_CLS}>
                  <th className="py-2 px-4 font-medium">Run ID / Timestamp</th>
                  <th className="py-2 px-4 font-medium text-right">Requests (c)</th>
                  <th className="py-2 px-4 font-medium text-right">Committed</th>
                  <th className="py-2 px-4 font-medium text-right">Dup. Blocked</th>
                  <th className="py-2 px-4 font-medium text-right">Rejected</th>
                  <th className="py-2 px-4 font-medium text-right">In-Proc Rate</th>
                  <th className="py-2 px-4 font-medium text-right">P50</th>
                  <th className="py-2 px-4 font-medium text-right">P95</th>
                  <th className="py-2 px-4 font-medium text-right">P99</th>
                  <th className="py-2 px-4 font-medium text-right">Wall Time</th>
                </tr>
              </thead>
              <tbody className={`${TBODY_CLS} font-mono tabular-nums`}>
                {data.workloadRuns.map((run) => {
                  const hasSamples = run.succeededCount > 0;
                  return (
                    <tr key={run.id} className="hover:bg-[#171A23] transition-colors">
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <div className="text-zinc-200">{run.id.slice(0, 12)}</div>
                        <div className="text-[11px] text-zinc-500">
                          {formatTimestamp(run.createdAt)}
                        </div>
                      </td>
                      <td className="py-2.5 px-4 text-right text-zinc-200">
                        {run.totalRequests} (c={run.concurrency})
                      </td>
                      <td className="py-2.5 px-4 text-right text-zinc-200">
                        {run.succeededCount}
                      </td>
                      <td className="py-2.5 px-4 text-right text-zinc-200">
                        {run.duplicateBlockedCount}
                      </td>
                      <td
                        className={`py-2.5 px-4 text-right ${
                          run.failedCount > 0 ? 'text-amber-400' : 'text-zinc-400'
                        }`}
                      >
                        {run.failedCount}
                      </td>
                      <td className="py-2.5 px-4 text-right text-zinc-100">
                        {run.totalRequests > 0
                          ? `${run.throughputRps.toFixed(1)} eval/s`
                          : 'UNAVAILABLE'}
                      </td>
                      <td className="py-2.5 px-4 text-right text-zinc-300">
                        {formatMeasuredLatency(run.p50Ms, hasSamples ? run.succeededCount : 0, 2)}
                      </td>
                      <td className="py-2.5 px-4 text-right text-zinc-300">
                        {formatMeasuredLatency(run.p95Ms, hasSamples ? run.succeededCount : 0, 2)}
                      </td>
                      <td className="py-2.5 px-4 text-right text-zinc-200">
                        {formatMeasuredLatency(run.p99Ms, hasSamples ? run.succeededCount : 0, 2)}
                      </td>
                      <td className="py-2.5 px-4 text-right text-zinc-400">
                        {run.totalRequests > 0
                          ? `${run.totalDurationMs.toFixed(1)}ms`
                          : 'UNAVAILABLE'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Isolated Processing & Validation Failures */}
      <div className={PANEL_CLS}>
        <PanelHeader
          title={`Isolated Processing & Validation Failures (${data?.failures.length ?? 0})`}
          description="Malformed or invalid payloads rejected safely without creating corrupted audit records."
        />
        {!data || data.failures.length === 0 ? (
          <div className="p-8 text-center text-xs text-zinc-400">
            No processing failures logged.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className={TH_ROW_CLS}>
                  <th className="py-2 px-4 font-medium">Timestamp</th>
                  <th className="py-2 px-4 font-medium">Error Code</th>
                  <th className="py-2 px-4 font-medium">Event ID</th>
                  <th className="py-2 px-4 font-medium">Message</th>
                  <th className="py-2 px-4 font-medium text-right">Latency</th>
                </tr>
              </thead>
              <tbody className={TBODY_CLS}>
                {data.failures.slice(0, 20).map((f) => (
                  <tr key={f.id} className="hover:bg-[#171A23] transition-colors">
                    <td className="py-2.5 px-4 font-mono tabular-nums text-zinc-400 whitespace-nowrap">
                      {formatTimestamp(f.createdAt)}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-rose-400 whitespace-nowrap">
                      {f.errorCode}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-zinc-300 whitespace-nowrap">
                      {f.eventId ?? 'UNAVAILABLE'}
                    </td>
                    <td className="py-2.5 px-4 text-zinc-300">
                      {sanitizeSafeErrorMessage(f.errorMessage)}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-400">
                      {f.processingMs.toFixed(3)}ms
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Technical Diagnostics & Distributed CLI Benchmark Profiles (Collapsed by Default) */}
      <TechnicalDiagnostics
        title="Technical Diagnostics & Distributed Benchmark Configuration"
        summary={
          dialectLabel
            ? `${dialectLabel} · ${WORKLOAD_PROFILE_SPECS.length} CLI benchmark profiles`
            : `${WORKLOAD_PROFILE_SPECS.length} CLI benchmark profiles`
        }
      >
        <div className="divide-y divide-[#20232D] text-xs">
          {/* Runtime, Endpoint & Persistence Telemetry */}
          <div className="p-4 space-y-2.5">
            <p className="font-semibold text-zinc-200">Runtime, Storage &amp; Endpoint Telemetry</p>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 font-mono">
              <div>
                <span className="text-zinc-400">Database Dialect: </span>
                <span className="text-zinc-200">{dialectLabel ?? 'Unavailable'}</span>
              </div>
              <div>
                <span className="text-zinc-400">Workload Route: </span>
                <span className="text-zinc-200">POST /api/performance/workload</span>
              </div>
              <div>
                <span className="text-zinc-400">Workload Requests: </span>
                <span className="text-zinc-200 tabular-nums">
                  {data && data.workloadRuns.length > 0
                    ? `${totalRunRequests} (${totalRunSucceeded} accepted, ${totalRunDupBlocked} dup, ${totalRunRejected} rejected)`
                    : 'NOT EXECUTED'}
                </span>
              </div>
              <div>
                <span className="text-zinc-400">Server RSS / Heap Memory: </span>
                <span className="text-amber-400">UNAVAILABLE (CLI report only)</span>
              </div>
              <div>
                <span className="text-zinc-400">DB Pool Metrics: </span>
                <span className="text-amber-400">
                  {activeDialect === 'sqlite'
                    ? 'NOT APPLICABLE (Single-node SQLite)'
                    : 'UNAVAILABLE (CLI report only)'}
                </span>
              </div>
              <div>
                <span className="text-zinc-400">Audit Origin Counts: </span>
                <span className="text-zinc-300 tabular-nums">
                  {data
                    ? `${data.measuredStats.loadTestAudits} load · ${data.measuredStats.liveAudits} live · ${data.measuredStats.seededAudits} sample`
                    : 'Unavailable'}
                </span>
              </div>
            </div>
            <p className="text-zinc-400 leading-relaxed pt-1">
              {activeDialect === 'sqlite' ? (
                <>
                  Active database is single-node SQLite. Multi-instance distributed benchmarks
                  require an external shared database configuration (DATABASE_URL) and multi-instance
                  API cluster.
                </>
              ) : activeDialect === 'postgresql' ? (
                <>
                  Active PostgreSQL dialect detected. Run{' '}
                  <span className="font-mono text-zinc-200">npm run benchmark:smoke</span> /{' '}
                  <span className="font-mono text-zinc-200">medium</span> /{' '}
                  <span className="font-mono text-zinc-200">large</span> /{' '}
                  <span className="font-mono text-zinc-200">duplicate</span> against a running
                  multi-instance cluster for distributed HTTP and failure-recovery reports.
                </>
              ) : (
                <>
                  Database dialect not yet resolved; distributed multi-instance CLI benchmarks require
                  an external shared database cluster configuration.
                </>
              )}
            </p>
          </div>

          {/* Configured Benchmark Profiles */}
          <div>
            <div className="px-4 py-3 bg-[#0E1015] border-b border-[#20232D]">
              <p className="font-semibold text-zinc-200">Configured Benchmark Profiles</p>
              <p className="text-zinc-400 mt-0.5">
                Standard CLI profile definitions from{' '}
                <span className="font-mono">scripts/benchmark/profiles.ts</span> (distinct from
                executed browser counts). Click a row to populate compatible single-node form bounds.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className={TH_ROW_CLS}>
                    <th className="py-2 px-4 font-medium">Profile</th>
                    <th className="py-2 px-4 font-medium text-right">Target Events</th>
                    <th className="py-2 px-4 font-medium text-right">Concurrency</th>
                    <th className="py-2 px-4 font-medium text-right">Dup / Mal</th>
                    <th className="py-2 px-4 font-medium text-right">Batch / Timeout</th>
                    <th className="py-2 px-4 font-medium text-right">CLI Status</th>
                  </tr>
                </thead>
                <tbody className={`${TBODY_CLS} font-mono tabular-nums`}>
                  {WORKLOAD_PROFILE_SPECS.map((prof) => {
                    const selected = prof.id === selectedProfile.id;
                    return (
                      <tr
                        key={prof.id}
                        onClick={() => applyProfilePreset(prof)}
                        className={`cursor-pointer transition-colors ${
                          selected ? 'bg-[#191D28]' : 'hover:bg-[#171A23]'
                        }`}
                      >
                        <td className="py-2.5 px-4 font-sans">
                          <div className="font-semibold text-zinc-100">{prof.label}</div>
                          <div className="font-mono text-[11px] text-zinc-500 mt-0.5">
                            {prof.npmScript}
                          </div>
                        </td>
                        <td className="py-2.5 px-4 text-right text-zinc-200">
                          {prof.configuredTotalEvents.toLocaleString('en-US')}
                        </td>
                        <td className="py-2.5 px-4 text-right text-zinc-300">
                          {prof.configuredConcurrency}
                        </td>
                        <td className="py-2.5 px-4 text-right text-zinc-300">
                          {Math.round(prof.duplicateRatio * 100)}% /{' '}
                          {Math.round(prof.malformedRatio * 100)}%
                        </td>
                        <td className="py-2.5 px-4 text-right text-zinc-400">
                          {prof.batchSize} / {(prof.timeoutMs / 1000).toFixed(0)}s
                        </td>
                        <td className="py-2.5 px-4 text-right">
                          <span className="text-zinc-400">NOT EXECUTED</span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <div className="px-4 py-2.5 bg-[#0E1015] border-t border-[#20232D] text-zinc-400 space-y-1">
              <p className="font-medium text-zinc-200">Selected Profile: {selectedProfile.label}</p>
              <p>{selectedProfile.description}</p>
              <p className="font-mono text-[11px]">
                Executed Request Count (Distributed CLI): 0 (NOT EXECUTED) · Observed Concurrency:
                NOT MEASURED
              </p>
            </div>
          </div>

          {/* Capacity & Scalability Interpretation */}
          <div className="p-4 space-y-3">
            <div>
              <p className="font-semibold text-zinc-200">Capacity &amp; Scalability Interpretation</p>
              <p className="text-zinc-400 mt-0.5">
                Bounded analysis based on single-node measurements; 100K/day capacity is not
                claimed without multi-instance CLI proof.
              </p>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div className="space-y-1">
                <p className="font-mono font-semibold text-zinc-300">1. Current Measured Environment</p>
                <p className="text-zinc-400 leading-relaxed">
                  {data && data.measuredStats.committedAudits > 0
                    ? `Deterministic evaluation at ${data.measuredStats.p50Ms.toFixed(3)}ms median / ${data.measuredStats.p95Ms.toFixed(3)}ms P95 across ${data.measuredStats.committedAudits} committed audits${latestRun ? ` (${latestRun.throughputRps.toFixed(1)} eval/s single-node)` : ''}.`
                    : 'Zero committed samples measured yet. Single-process latency and throughput require executing workloads first.'}
                </p>
              </div>
              <div className="space-y-1">
                <p className="font-mono font-semibold text-zinc-300">2. Unverified at 10x Workload</p>
                <p className="text-zinc-400 leading-relaxed">
                  Multi-instance HTTP socket saturation, sustained memory growth, lock wait times
                  under concurrent bursts, and crash/recovery failovers remain unverified in-browser.
                </p>
              </div>
              <div className="space-y-1">
                <p className="font-mono font-semibold text-zinc-300">3. Primary Expected Bottleneck</p>
                <p className="text-zinc-400 leading-relaxed">
                  {activeDialect === 'sqlite'
                    ? 'Single-writer database file locking under concurrent write bursts, followed by single-process Node.js event-loop serialization.'
                    : 'Synchronous transaction round-trips per ingestion request and connection pool saturation under burst concurrency.'}
                </p>
              </div>
              <div className="space-y-1">
                <p className="font-mono font-semibold text-zinc-300">
                  4. Infrastructure Needed for 100K Calls/Day
                </p>
                <p className="text-zinc-400 leading-relaxed">
                  Horizontal stateless API replicas behind a load balancer, external pooled database
                  cluster, durable queue-backed ingestion workers with idempotent{' '}
                  <span className="font-mono text-zinc-300">event_id</span> consumers, and verified{' '}
                  <span className="font-mono text-zinc-300">benchmark:large</span> CLI runs.
                </p>
              </div>
            </div>
          </div>

          {data && data.failures.length > 0 && (
            <div className="p-4 space-y-1.5">
              <p className="font-semibold text-zinc-200">Recent Failure Trace Identifiers</p>
              <div className="space-y-1 font-mono text-[11px] text-zinc-400">
                {data.failures.slice(0, 10).map((f) => (
                  <div key={f.id} className="flex flex-wrap justify-between gap-2">
                    <span>{f.eventId ?? f.errorCode}</span>
                    <span>
                      corr: {f.correlationId ?? '—'} · node: {f.nodeInstanceId ?? '—'}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </TechnicalDiagnostics>
    </div>
  );
}
