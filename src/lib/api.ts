import type {
  AdversarialRunRecord,
  AdversarialScenario,
  ApiHealthResponse,
  AuditIngestResponse,
  AuditRecord,
  AuditReplayRecord,
  DatabaseDialect,
  IdempotencyConflictDetail,
  OptionalSemanticNote,
  OverviewMetrics,
  PolicyRuleConfig,
  PolicyVersionRecord,
  ProcessingFailureRecord,
  TranscriptTurn,
  ViolationCategory,
  VoiceAgentStatusResponse,
  VoiceAgentTurnRequest,
  VoiceAgentTurnResponse,
  WorkloadRunRecord,
} from '../types/voiceguard';

export function formatDatabaseDialect(dialect?: DatabaseDialect | null): string | null {
  if (dialect === 'postgresql') return 'PostgreSQL';
  if (dialect === 'sqlite') return 'SQLite';
  return null;
}

export class ApiError extends Error {
  readonly status: number;
  readonly conflict?: IdempotencyConflictDetail;

  constructor(message: string, status: number, conflict?: IdempotencyConflictDetail) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.conflict = conflict;
  }
}

export function extractApiErrorMessage(data: unknown, status: number): string {
  if (!data || typeof data !== 'object') {
    return `Request failed with status ${status}`;
  }
  const record = data as Record<string, unknown>;
  const baseMessage =
    typeof record.error === 'string' && record.error.trim().length > 0
      ? record.error.trim()
      : `Request failed with status ${status}`;

  if (Array.isArray(record.issues) && record.issues.length > 0) {
    const formattedIssues = record.issues
      .map((issue) => {
        if (!issue || typeof issue !== 'object') return null;
        const item = issue as Record<string, unknown>;
        const field = typeof item.field === 'string' ? item.field : 'body';
        const message = typeof item.message === 'string' ? item.message : 'Invalid value';
        return `${field}: ${message}`;
      })
      .filter((item): item is string => item !== null);
    if (formattedIssues.length > 0) {
      return `${baseMessage} (${formattedIssues.join('; ')})`;
    }
  }

  return baseMessage;
}

async function requestJson<T>(url: string, options?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(options?.headers ?? {}),
    },
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const conflictRecord =
      data && typeof data === 'object' && 'conflict' in data && data.conflict && typeof data.conflict === 'object'
        ? (data.conflict as IdempotencyConflictDetail)
        : undefined;
    throw new ApiError(extractApiErrorMessage(data, response.status), response.status, conflictRecord);
  }
  return data as T;
}

export async function fetchHealth(): Promise<ApiHealthResponse> {
  return requestJson<ApiHealthResponse>('/api/health');
}

export async function fetchOverview(includeSeeded = true): Promise<OverviewMetrics> {
  return requestJson<OverviewMetrics>(`/api/overview?includeSeeded=${includeSeeded ? 'true' : 'false'}`);
}

export async function fetchPolicies(): Promise<PolicyVersionRecord[]> {
  const data = await requestJson<{ policies: PolicyVersionRecord[] }>('/api/policies');
  return data.policies;
}

export async function createPolicy(payload: {
  version: string;
  name: string;
  description: string;
  rules: PolicyRuleConfig[];
}): Promise<PolicyVersionRecord> {
  const data = await requestJson<{ policy: PolicyVersionRecord }>('/api/policies', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  return data.policy;
}

export async function fetchAudits(params?: {
  search?: string;
  status?: string;
  severity?: string;
  sourceType?: string;
  category?: string;
  limit?: number;
}): Promise<AuditRecord[]> {
  const sp = new URLSearchParams();
  if (params?.search) sp.set('search', params.search);
  if (params?.status) sp.set('status', params.status);
  if (params?.severity) sp.set('severity', params.severity);
  if (params?.sourceType) sp.set('sourceType', params.sourceType);
  if (params?.category) sp.set('category', params.category);
  if (params?.limit) sp.set('limit', String(params.limit));
  const query = sp.toString();
  const data = await requestJson<{ audits: AuditRecord[] }>(`/api/audits${query ? `?${query}` : ''}`);
  return data.audits;
}

export async function fetchAuditDetail(id: string): Promise<{
  audit: AuditRecord;
  replays: AuditReplayRecord[];
}> {
  return requestJson<{ audit: AuditRecord; replays: AuditReplayRecord[] }>(`/api/audits/${id}`);
}

export async function ingestConversation(
  payload: {
    eventId: string;
    conversationId: string;
    agentId: string;
    channel: string;
    policyVersion: string;
    metadata?: Record<string, string | number | boolean>;
    transcript: TranscriptTurn[];
  },
  options?: { correlationId?: string },
): Promise<AuditIngestResponse> {
  return requestJson<AuditIngestResponse>('/api/audits/ingest', {
    method: 'POST',
    headers: options?.correlationId ? { 'X-Correlation-ID': options.correlationId } : undefined,
    body: JSON.stringify(payload),
  });
}

export async function fetchVoiceAgentStatus(): Promise<VoiceAgentStatusResponse> {
  return requestJson<VoiceAgentStatusResponse>('/api/voice-agent/status');
}

export async function requestVoiceAgentTurn(
  payload: VoiceAgentTurnRequest,
  options?: { correlationId?: string },
): Promise<VoiceAgentTurnResponse> {
  return requestJson<VoiceAgentTurnResponse>('/api/voice-agent/respond', {
    method: 'POST',
    headers: options?.correlationId ? { 'X-Correlation-ID': options.correlationId } : undefined,
    body: JSON.stringify(payload),
  });
}

export async function replayAudit(auditId: string): Promise<AuditReplayRecord> {
  const data = await requestJson<{ replay: AuditReplayRecord }>(`/api/audits/${auditId}/replay`, {
    method: 'POST',
  });
  return data.replay;
}

export async function requestSemanticAdvisory(auditId: string): Promise<OptionalSemanticNote> {
  const data = await requestJson<{ semanticAdvisory: OptionalSemanticNote }>(
    `/api/audits/${auditId}/semantic-advisory`,
    { method: 'POST' },
  );
  return data.semanticAdvisory;
}

export async function fetchAdversarialData(): Promise<{
  scenarios: AdversarialScenario[];
  runs: AdversarialRunRecord[];
}> {
  const [scenariosRes, runsRes] = await Promise.all([
    requestJson<{ scenarios: AdversarialScenario[] }>('/api/adversarial/scenarios'),
    requestJson<{ runs: AdversarialRunRecord[] }>('/api/adversarial/runs'),
  ]);
  return { scenarios: scenariosRes.scenarios, runs: runsRes.runs };
}

export async function runAdversarialTest(payload: {
  scenarioId?: string;
  customName?: string;
  expectedCategory?: ViolationCategory;
  expectedSeverity?: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  expectViolation?: boolean;
  channel?: string;
  agentId?: string;
  policyVersion: string;
  transcript?: TranscriptTurn[];
}): Promise<{ run: AdversarialRunRecord; audit: AuditRecord }> {
  return requestJson<{ run: AdversarialRunRecord; audit: AuditRecord }>('/api/adversarial/run', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function fetchPerformanceMetrics(): Promise<{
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
}> {
  return requestJson('/api/performance');
}

export async function runWorkloadBenchmark(payload: {
  batchSize: number;
  concurrency: number;
  includeDuplicates: boolean;
  includeMalformed: boolean;
  policyVersion: string;
}): Promise<WorkloadRunRecord> {
  const data = await requestJson<{ workloadRun: WorkloadRunRecord }>('/api/performance/workload', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  return data.workloadRun;
}
