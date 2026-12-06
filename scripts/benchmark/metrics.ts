import type {
  BenchmarkMetrics,
  HttpAttemptResult,
  InstanceMetrics,
  LatencySummary,
} from './types.js';

export function computePercentile(sortedValues: number[], percentile: number): number {
  if (sortedValues.length === 0) return 0;
  const clamped = Math.min(100, Math.max(0, percentile));
  const idx = Math.min(
    sortedValues.length - 1,
    Math.max(0, Math.ceil((clamped / 100) * sortedValues.length) - 1),
  );
  return Number(sortedValues[idx].toFixed(3));
}

export function summarizeLatencies(latencies: number[]): LatencySummary {
  if (latencies.length === 0) {
    return { minMs: 0, avgMs: 0, p50Ms: 0, p95Ms: 0, p99Ms: 0, maxMs: 0 };
  }
  const sorted = [...latencies].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  return {
    minMs: Number(sorted[0].toFixed(3)),
    avgMs: Number((sum / sorted.length).toFixed(3)),
    p50Ms: computePercentile(sorted, 50),
    p95Ms: computePercentile(sorted, 95),
    p99Ms: computePercentile(sorted, 99),
    maxMs: Number(sorted[sorted.length - 1].toFixed(3)),
  };
}

export function aggregateBenchmarkMetrics(params: {
  outcomes: HttpAttemptResult[];
  apiUrls: string[];
  totalElapsedMs: number;
  uniqueCommittedAuditCount: number | null;
  databasePoolStats: BenchmarkMetrics['databasePoolStats'];
  apiProcessMemory?: BenchmarkMetrics['apiProcessMemory'];
}): BenchmarkMetrics {
  const {
    outcomes,
    apiUrls,
    totalElapsedMs,
    uniqueCommittedAuditCount,
    databasePoolStats,
    apiProcessMemory = 'UNAVAILABLE_EXTERNAL_PROCESS',
  } = params;

  const createdResponses = outcomes.filter((o) => o.status === 201).length;
  const duplicateReplayResponses = outcomes.filter(
    (o) => o.status === 200 && (o.idempotentReplay || o.kind === 'duplicate'),
  ).length;
  const successfulHttpResponses = outcomes.filter((o) => o.status === 200 || o.status === 201).length;
  const rejectedRequests = outcomes.filter((o) => o.status === 400).length;
  const unexpected500Responses = outcomes.filter((o) => o.status >= 500).length;
  const unexpectedErrors = outcomes.filter(
    (o) => ![200, 201, 400].includes(o.status),
  ).length;
  const retriedRequests = outcomes.filter((o) => o.attempts > 1).length;
  const recoveredAfterRetry = outcomes.filter((o) => o.recoveredAfterRetry).length;

  const safeElapsedMs =
    outcomes.length === 0 && totalElapsedMs <= 0
      ? 0
      : Number(Math.max(totalElapsedMs, 0.001).toFixed(3));
  const requestsPerSecond =
    outcomes.length === 0 || safeElapsedMs <= 0
      ? 0
      : Number(((outcomes.length / safeElapsedMs) * 1000).toFixed(2));

  const perInstance: InstanceMetrics[] = apiUrls.map((url) => {
    const rows = outcomes.filter((o) => o.finalUrl === url);
    return {
      url,
      totalRequests: rows.length,
      successfulResponses: rows.filter((o) => o.status === 200 || o.status === 201).length,
      created201: rows.filter((o) => o.status === 201).length,
      duplicate200: rows.filter((o) => o.status === 200).length,
      rejected400: rows.filter((o) => o.status === 400).length,
      unexpectedErrors: rows.filter((o) => ![200, 201, 400].includes(o.status)).length,
      latencyMs: summarizeLatencies(rows.map((o) => o.latencyMs)),
    };
  });

  const mem = process.memoryUsage();

  return {
    totalRequests: outcomes.length,
    successfulHttpResponses,
    createdResponses,
    duplicateReplayResponses,
    rejectedRequests,
    unexpectedErrors,
    unexpected500Responses,
    retriedRequests,
    recoveredAfterRetry,
    uniqueCommittedAuditCount,
    totalElapsedMs: safeElapsedMs,
    requestsPerSecond,
    latencyMs: summarizeLatencies(outcomes.map((o) => o.latencyMs)),
    perInstance,
    runnerMemoryBytes: {
      rss: mem.rss,
      heapUsed: mem.heapUsed,
      heapTotal: mem.heapTotal,
    },
    apiProcessMemory,
    databasePoolStats,
  };
}
