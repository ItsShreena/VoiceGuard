import type {
  AdversarialRunRecord,
  AuditIngestResponse,
  AuditRecord,
  AuditReplayRecord,
  OverviewMetrics,
  PolicyRuleConfig,
  PolicyVersionRecord,
  ProcessingFailureRecord,
  SeverityLevel,
  SourceType,
  TranscriptTurn,
  ViolationCategory,
  WorkloadRunRecord,
} from '../../src/types/voiceguard.js';

export type DatabaseDialect = 'sqlite' | 'postgresql';

export class IdempotencyConflictError extends Error {
  readonly eventId: string;
  readonly existingAuditId: string;
  readonly expectedTranscriptHash: string;
  readonly receivedTranscriptHash: string;

  constructor(params: {
    eventId: string;
    existingAuditId: string;
    expectedTranscriptHash: string;
    receivedTranscriptHash: string;
    reason: string;
  }) {
    super(
      `Idempotency conflict for eventId "${params.eventId}": ${params.reason} (existing audit ${params.existingAuditId}).`,
    );
    this.name = 'IdempotencyConflictError';
    this.eventId = params.eventId;
    this.existingAuditId = params.existingAuditId;
    this.expectedTranscriptHash = params.expectedTranscriptHash;
    this.receivedTranscriptHash = params.receivedTranscriptHash;
  }
}

export interface IngestConversationInput {
  eventId: string;
  conversationId: string;
  agentId: string;
  channel: string;
  transcript: TranscriptTurn[];
  metadata?: Record<string, string | number | boolean>;
  policyVersion: string;
  isSeeded?: boolean;
  sourceType?: SourceType;
  createdAt?: string;
  schemaValidated?: boolean;
  errorIsolationConfirmed?: boolean;
  validationDetail?: string;
  correlationId?: string;
  nodeInstanceId?: string;
}

export interface ListAuditsFilter {
  search?: string;
  status?: string;
  severity?: string;
  sourceType?: string;
  category?: string;
  limit?: number;
}

export interface VoiceGuardStore {
  readonly dialect: DatabaseDialect;
  init(): Promise<void>;
  ping(): Promise<void>;
  close(): Promise<void>;
  ensureDefaultPolicies(): Promise<void>;
  countAudits(): Promise<number>;
  listPolicyVersions(): Promise<PolicyVersionRecord[]>;
  getPolicyVersion(version: string): Promise<PolicyVersionRecord | null>;
  createPolicyVersion(params: {
    version: string;
    name: string;
    description: string;
    rules: PolicyRuleConfig[];
  }): Promise<PolicyVersionRecord>;
  getAuditById(id: string): Promise<AuditRecord | null>;
  getAuditByEventId(eventId: string): Promise<AuditRecord | null>;
  ingestAndAuditConversation(input: IngestConversationInput): Promise<AuditIngestResponse>;
  listAudits(filters?: ListAuditsFilter): Promise<AuditRecord[]>;
  replayAuditById(auditId: string): Promise<AuditReplayRecord>;
  listReplaysForAudit(auditId?: string): Promise<AuditReplayRecord[]>;
  saveSemanticAdvisory(auditId: string, semanticJson: string): Promise<void>;
  recordAdversarialRun(
    run: Omit<AdversarialRunRecord, 'id' | 'createdAt'>,
  ): Promise<AdversarialRunRecord>;
  listAdversarialRuns(): Promise<AdversarialRunRecord[]>;
  recordWorkloadRun(run: Omit<WorkloadRunRecord, 'id' | 'createdAt'>): Promise<WorkloadRunRecord>;
  listWorkloadRuns(): Promise<WorkloadRunRecord[]>;
  logProcessingFailure(params: {
    eventId: string | null;
    errorCode: string;
    errorMessage: string;
    payloadSummary: string;
    processingMs: number;
    correlationId?: string | null;
    nodeInstanceId?: string | null;
  }): Promise<ProcessingFailureRecord>;
  listProcessingFailures(): Promise<ProcessingFailureRecord[]>;
  computeOverviewMetrics(includeSeeded?: boolean): Promise<OverviewMetrics>;
}

export type {
  AdversarialRunRecord,
  AuditIngestResponse,
  AuditRecord,
  AuditReplayRecord,
  OverviewMetrics,
  PolicyRuleConfig,
  PolicyVersionRecord,
  ProcessingFailureRecord,
  SeverityLevel,
  SourceType,
  TranscriptTurn,
  ViolationCategory,
  WorkloadRunRecord,
};
