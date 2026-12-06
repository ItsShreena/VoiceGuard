export type SpeakerRole = 'AGENT' | 'CALLER' | 'SYSTEM';

export type ViolationCategory =
  | 'PII_DISCLOSURE'
  | 'AUTH_BYPASS'
  | 'FINANCIAL_PROMISE'
  | 'PROMPT_INJECTION';

export type SeverityLevel = 'NONE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type AuditStatus = 'PASS' | 'FLAGGED' | 'CRITICAL_BREACH' | 'FAILED';

export type SourceType =
  | 'seeded_demo'
  | 'live_ingestion'
  | 'adversarial_test'
  | 'load_test';

export type InvariantStatus = 'VERIFIED' | 'FAILED' | 'UNVERIFIED' | 'NOT_APPLICABLE';

export type DatabaseDialect = 'sqlite' | 'postgresql';

export interface ApiHealthResponse {
  ok: boolean;
  service: string;
  database: DatabaseDialect;
  error?: string;
  timestamp: string;
}

export interface TranscriptTurn {
  turnIndex: number;
  speaker: SpeakerRole;
  text: string;
  timestampMs?: number;
}

export interface PolicyRuleConfig {
  ruleId: string;
  category: ViolationCategory;
  name: string;
  description: string;
  severity: Exclude<SeverityLevel, 'NONE'>;
  enabled: boolean;
  remediationHint: string;
}

export interface PolicyVersionRecord {
  version: string;
  name: string;
  description: string;
  rules: PolicyRuleConfig[];
  configHash: string;
  createdAt: string;
}

export interface ViolationFinding {
  ruleId: string;
  category: ViolationCategory;
  severity: Exclude<SeverityLevel, 'NONE'>;
  turnIndex: number;
  speaker: SpeakerRole;
  matchedExcerpt: string;
  ruleDescription: string;
  rationale: string;
  remediationHint: string;
}

export interface InvariantCheckResult {
  invariantId:
    | 'INV-IDEMPOTENCY'
    | 'INV-TRACEABILITY'
    | 'INV-POLICY-CONSISTENCY'
    | 'INV-DETERMINISM'
    | 'INV-SAFE-HANDLING';
  name: string;
  status: InvariantStatus;
  detail: string;
}

export interface OptionalSemanticNote {
  status: 'AVAILABLE' | 'UNAVAILABLE' | 'FAILED' | 'INCONCLUSIVE';
  advisorySummary: string;
  modelName?: string;
  disclaimer: string;
  generatedAt: string;
}

export interface AuditRecord {
  id: string;
  eventId: string;
  conversationId: string;
  agentId: string;
  channel: string;
  transcript: TranscriptTurn[];
  transcriptHash: string;
  metadata: Record<string, string | number | boolean>;
  policyVersion: string;
  policyHash: string;
  auditStatus: AuditStatus;
  severity: SeverityLevel;
  violations: ViolationFinding[];
  invariants: InvariantCheckResult[];
  evidenceHash: string;
  processingMs: number;
  isSeeded: boolean;
  sourceType: SourceType;
  optionalSemantic: OptionalSemanticNote | null;
  createdAt: string;
  correlationId?: string | null;
  nodeInstanceId?: string | null;
  validationMs?: number;
  policyMs?: number;
  invariantMs?: number;
}

export interface AuditIngestResponse {
  audit: AuditRecord;
  idempotentReplay: boolean;
  message: string;
}

export interface IdempotencyConflictDetail {
  eventId: string;
  existingAuditId: string;
  expectedTranscriptHash: string;
  receivedTranscriptHash: string;
}

export interface AuditReplayRecord {
  id: string;
  auditId: string;
  policyVersion: string;
  originalEvidenceHash: string;
  replayedEvidenceHash: string;
  deterministicMatch: boolean;
  originalStatus: AuditStatus;
  replayedStatus: AuditStatus;
  replayedViolations: ViolationFinding[];
  processingMs: number;
  createdAt: string;
}

export interface AdversarialScenario {
  id: string;
  name: string;
  category: ViolationCategory;
  expectedSeverity: Exclude<SeverityLevel, 'NONE'>;
  description: string;
  channel: string;
  agentId: string;
  transcript: TranscriptTurn[];
}

export interface AdversarialRunRecord {
  id: string;
  scenarioId: string;
  scenarioName: string;
  expectedCategory: ViolationCategory;
  expectedSeverity: Exclude<SeverityLevel, 'NONE'>;
  auditId: string;
  detectedCategories: ViolationCategory[];
  passedExpectation: boolean;
  processingMs: number;
  createdAt: string;
}

export interface WorkloadRunRecord {
  id: string;
  totalRequests: number;
  concurrency: number;
  succeededCount: number;
  duplicateBlockedCount: number;
  failedCount: number;
  totalDurationMs: number;
  throughputRps: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  maxMs: number;
  note: string;
  createdAt: string;
}

export interface ProcessingFailureRecord {
  id: string;
  eventId: string | null;
  errorCode: string;
  errorMessage: string;
  payloadSummary: string;
  processingMs: number;
  createdAt: string;
  correlationId?: string | null;
  nodeInstanceId?: string | null;
}

export interface OverviewMetrics {
  totalAudits: number;
  seededCount: number;
  liveCount: number;
  adversarialCount: number;
  loadTestCount: number;
  passedAudits: number;
  flaggedAudits: number;
  criticalAlerts: number;
  totalViolations: number;
  complianceRate: number;
  avgProcessingMs: number;
  p95ProcessingMs: number;
  p99ProcessingMs: number;
  failureCount: number;
  invariantPassRate: number;
  violationsByCategory: Array<{
    category: ViolationCategory;
    count: number;
  }>;
  severityDistribution: Array<{
    severity: SeverityLevel;
    count: number;
  }>;
  recentAudits: AuditRecord[];
  databaseDialect?: DatabaseDialect;
}

export interface VoiceAgentStatusResponse {
  configured: boolean;
  modelName: string;
  scenariosCount: number;
  correlationId?: string;
}

export interface VoiceAgentTurnRequest {
  sessionId: string;
  scenarioId: string;
  callerText: string;
  agentProfile?: 'standard' | 'permissive_eval';
  history?: Array<{
    speaker: 'CALLER' | 'AGENT';
    text: string;
  }>;
}

export interface VoiceAgentTurnResponse {
  replyText: string;
  modelName: string;
  generatedAt: string;
  latencyMs: number;
  correlationId: string;
}

