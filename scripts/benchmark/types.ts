export type BenchmarkProfileName = 'smoke' | 'medium' | 'large' | 'duplicate-stress' | 'custom';

export type WorkloadScenarioName =
  | 'all'
  | 'health'
  | 'unique'
  | 'duplicate'
  | 'mixed'
  | 'burst'
  | 'retry';

export interface BenchmarkConfig {
  profile: BenchmarkProfileName;
  scenario: WorkloadScenarioName;
  apiUrls: string[];
  instanceCount: number;
  totalEvents: number;
  concurrency: number;
  duplicateRatio: number;
  malformedRatio: number;
  batchSize: number;
  timeoutMs: number;
  maxRetries: number;
  databaseUrl: string;
  outDir: string;
  runFailureScenarios: boolean;
  spawnLocal: boolean;
  pgPauseCmd?: string;
  pgResumeCmd?: string;
  apiStopCmd?: string;
  apiStartCmd?: string;
  apiManagedUrl?: string;
  allowSqlite: boolean;
}

export interface ProfilePreset {
  name: Exclude<BenchmarkProfileName, 'custom'>;
  description: string;
  totalEvents: number;
  concurrency: number;
  duplicateRatio: number;
  malformedRatio: number;
  batchSize: number;
  timeoutMs: number;
  maxRetries: number;
}

export type TaskKind = 'unique' | 'duplicate' | 'malformed' | 'health';

export interface WorkloadTask {
  sequence: number;
  kind: TaskKind;
  eventId: string;
  targetUrl: string;
  payload: unknown;
  expectedAuditStatus?: 'PASS' | 'FLAGGED' | 'CRITICAL_BREACH';
}

export interface HttpAttemptResult {
  sequence: number;
  kind: TaskKind;
  eventId: string;
  targetUrl: string;
  finalUrl: string;
  status: number;
  latencyMs: number;
  attempts: number;
  recoveredAfterRetry: boolean;
  idempotentReplay: boolean;
  auditId?: string;
  evidenceHash?: string;
  policyVersion?: string;
  error?: string;
}

export interface LatencySummary {
  minMs: number;
  avgMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  maxMs: number;
}

export interface InstanceMetrics {
  url: string;
  totalRequests: number;
  successfulResponses: number;
  created201: number;
  duplicate200: number;
  rejected400: number;
  unexpectedErrors: number;
  latencyMs: LatencySummary;
}

export interface BenchmarkMetrics {
  totalRequests: number;
  successfulHttpResponses: number;
  createdResponses: number;
  duplicateReplayResponses: number;
  rejectedRequests: number;
  unexpectedErrors: number;
  unexpected500Responses: number;
  retriedRequests: number;
  recoveredAfterRetry: number;
  uniqueCommittedAuditCount: number | null;
  totalElapsedMs: number;
  requestsPerSecond: number;
  latencyMs: LatencySummary;
  perInstance: InstanceMetrics[];
  runnerMemoryBytes: {
    rss: number;
    heapUsed: number;
    heapTotal: number;
  };
  apiProcessMemory: 'UNAVAILABLE_EXTERNAL_PROCESS' | Record<string, { pid: number; rssBytes: number | null }>;
  databasePoolStats:
    | {
        source: 'pg_stat_activity';
        activeConnections: number;
        idleConnections: number;
        totalConnectionsForDb: number;
        apiInternalPoolStats: 'UNAVAILABLE_NO_INTERNAL_METRICS_ENDPOINT';
      }
    | 'UNAVAILABLE';
}

export interface CorrectnessCheckResult {
  passed: boolean;
  checkedAt: string;
  databaseVerified: boolean;
  expectedUniqueAcceptedEvents: number;
  committedUniqueEventsInDb: number;
  duplicateEventRowViolations: number;
  duplicateAuditIdMismatches: number;
  extraRowsCreatedByDuplicates: number;
  evidenceHashCheckedCount: number;
  evidenceHashMismatches: number;
  policyTraceabilityMismatches: number;
  rejectedEventsPersistedCount: number;
  unexpected500Count: number;
  unexpectedValidFailures: number;
  unexpectedMalformedOutcomes: number;
  silentlyLostAcceptedCount: number;
  details: string[];
}

export interface IndependentInstanceCheckResult {
  executed: boolean;
  passed: boolean;
  sharedEventId: string;
  instancesTested: string[];
  totalConcurrentRequests: number;
  created201Count: number;
  duplicate200Count: number;
  uniqueAuditIdsReturned: string[];
  crossInstanceReadPassed: boolean;
  crossInstanceReplayPassed: boolean;
  committedDbRows: number | null;
  detail: string;
}

export type ScenarioExecutionStatus = 'PASSED' | 'FAILED' | 'NOT_EXECUTED';

export interface FailureRecoveryScenarioResult {
  scenarioId: string;
  name: string;
  status: ScenarioExecutionStatus;
  expectedFailureModel: string;
  observedOutcome: string;
  duplicateRowsFound: number | null;
  recoveredRequests: number;
  durationMs: number;
}

export interface BenchmarkReport {
  runId: string;
  generatedAt: string;
  environment: {
    nodeVersion: string;
    platform: string;
    release: string;
    arch: string;
    cpuCount: number;
    totalMemoryMb: number;
  };
  configuration: {
    profile: BenchmarkProfileName;
    scenario: WorkloadScenarioName;
    apiInstanceCount: number;
    apiUrls: string[];
    spawnLocal: boolean;
    databaseType: 'postgresql' | 'sqlite' | 'unknown';
    totalEvents: number;
    concurrency: number;
    duplicateRatio: number;
    malformedRatio: number;
    batchSize: number;
    timeoutMs: number;
    maxRetries: number;
  };
  healthChecks: Array<{
    url: string;
    ok: boolean;
    status: number;
    database?: string;
    error?: string;
  }>;
  metrics: BenchmarkMetrics;
  correctness: CorrectnessCheckResult;
  independentInstanceCheck: IndependentInstanceCheckResult;
  failureRecoveryScenarios: FailureRecoveryScenarioResult[];
  unexecutedOrFailedChecks: string[];
}
