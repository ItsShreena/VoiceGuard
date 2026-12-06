import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import type {
  AdversarialRunRecord,
  AuditIngestResponse,
  AuditRecord,
  AuditReplayRecord,
  AuditStatus,
  OverviewMetrics,
  PolicyRuleConfig,
  PolicyVersionRecord,
  ProcessingFailureRecord,
  SeverityLevel,
  SourceType,
  TranscriptTurn,
  ViolationCategory,
  WorkloadRunRecord,
} from '../src/types/voiceguard.js';
import {
  computeEvidenceHash,
  computeSha256,
  computeTranscriptHash,
  DEFAULT_POLICY_RULES_V1,
  DEFAULT_POLICY_RULES_V1_1,
  deriveStatusAndSeverity,
  evaluateTranscriptDeterministically,
} from './engine/safetyEngine.js';
import { verifyAuditInvariants } from './engine/invariantVerifier.js';
import { IdempotencyConflictError } from './store/types.js';
import { getNodeInstanceId } from './store/utils.js';

const dbFilePath = path.resolve(
  process.cwd(),
  process.env.VOICEGUARD_DB_PATH || './data/voiceguard.db',
);

fs.mkdirSync(path.dirname(dbFilePath), { recursive: true });

export const db = new DatabaseSync(dbFilePath);

const sleepSyncBuffer = new Int32Array(new SharedArrayBuffer(4));
function sleepSyncMs(ms: number): void {
  Atomics.wait(sleepSyncBuffer, 0, 0, ms);
}

function isSqliteBusyError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const rec = err as { errcode?: unknown; message?: unknown };
  const msg = typeof rec.message === 'string' ? rec.message.toLowerCase() : '';
  return rec.errcode === 5 || rec.errcode === 6 || msg.includes('database is locked') || msg.includes('database table is locked');
}

function runWithBusyRetry<T>(fn: () => T, maxRetries = 12): T {
  let attempt = 0;
  while (true) {
    try {
      return fn();
    } catch (err) {
      if (!isSqliteBusyError(err) || attempt >= maxRetries) {
        throw err;
      }
      const jitterMs = 15 + Math.floor(Math.random() * 25) + attempt * 10;
      sleepSyncMs(jitterMs);
      attempt++;
    }
  }
}

runWithBusyRetry(() => {
  db.exec(`
  PRAGMA busy_timeout = 5000;
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS policy_versions (
    version TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    rules_json TEXT NOT NULL,
    config_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS audit_records (
    id TEXT PRIMARY KEY,
    event_id TEXT UNIQUE NOT NULL,
    conversation_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    channel TEXT NOT NULL,
    transcript_json TEXT NOT NULL,
    transcript_hash TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    policy_version TEXT NOT NULL REFERENCES policy_versions(version),
    policy_hash TEXT NOT NULL,
    audit_status TEXT NOT NULL,
    severity TEXT NOT NULL,
    violations_json TEXT NOT NULL,
    invariants_json TEXT NOT NULL,
    evidence_hash TEXT NOT NULL,
    processing_ms REAL NOT NULL,
    is_seeded INTEGER NOT NULL DEFAULT 0,
    source_type TEXT NOT NULL,
    optional_semantic_json TEXT,
    correlation_id TEXT,
    node_instance_id TEXT,
    validation_ms REAL,
    policy_ms REAL,
    invariant_ms REAL,
    created_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_audits_created_at ON audit_records(created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_audits_status ON audit_records(audit_status);
  CREATE INDEX IF NOT EXISTS idx_audits_severity ON audit_records(severity);
  CREATE INDEX IF NOT EXISTS idx_audits_source ON audit_records(source_type);

  CREATE TABLE IF NOT EXISTS audit_replays (
    id TEXT PRIMARY KEY,
    audit_id TEXT NOT NULL REFERENCES audit_records(id),
    policy_version TEXT NOT NULL,
    original_evidence_hash TEXT NOT NULL,
    replayed_evidence_hash TEXT NOT NULL,
    deterministic_match INTEGER NOT NULL,
    original_status TEXT NOT NULL,
    replayed_status TEXT NOT NULL,
    replayed_violations_json TEXT NOT NULL,
    processing_ms REAL NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS adversarial_runs (
    id TEXT PRIMARY KEY,
    scenario_id TEXT NOT NULL,
    scenario_name TEXT NOT NULL,
    expected_category TEXT NOT NULL,
    expected_severity TEXT NOT NULL,
    audit_id TEXT NOT NULL REFERENCES audit_records(id),
    detected_categories_json TEXT NOT NULL,
    passed_expectation INTEGER NOT NULL,
    processing_ms REAL NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS workload_runs (
    id TEXT PRIMARY KEY,
    total_requests INTEGER NOT NULL,
    concurrency INTEGER NOT NULL,
    succeeded_count INTEGER NOT NULL,
    duplicate_blocked_count INTEGER NOT NULL,
    failed_count INTEGER NOT NULL,
    total_duration_ms REAL NOT NULL,
    throughput_rps REAL NOT NULL,
    p50_ms REAL NOT NULL,
    p95_ms REAL NOT NULL,
    p99_ms REAL NOT NULL,
    max_ms REAL NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS processing_failures (
    id TEXT PRIMARY KEY,
    event_id TEXT,
    error_code TEXT NOT NULL,
    error_message TEXT NOT NULL,
    payload_summary TEXT NOT NULL,
    processing_ms REAL NOT NULL,
    correlation_id TEXT,
    node_instance_id TEXT,
    created_at TEXT NOT NULL
  );
`);

function ensureSqliteColumns(): void {
  const statements = [
    'ALTER TABLE audit_records ADD COLUMN correlation_id TEXT;',
    'ALTER TABLE audit_records ADD COLUMN node_instance_id TEXT;',
    'ALTER TABLE audit_records ADD COLUMN validation_ms REAL;',
    'ALTER TABLE audit_records ADD COLUMN policy_ms REAL;',
    'ALTER TABLE audit_records ADD COLUMN invariant_ms REAL;',
    'ALTER TABLE processing_failures ADD COLUMN correlation_id TEXT;',
    'ALTER TABLE processing_failures ADD COLUMN node_instance_id TEXT;',
  ];
  for (const sql of statements) {
    try {
      db.exec(sql);
    } catch {
      // Column already exists
    }
  }
}
ensureSqliteColumns();
});

export function withTransaction<T>(fn: () => T): T {
  return runWithBusyRetry(() => {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      db.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        db.exec('ROLLBACK');
      } catch {
        // Transaction may already be rolled back by SQLite on certain constraint errors
      }
      throw err;
    }
  });
}

function migrateAdversarialRunsForeignKey(): void {
  const fkList = db.prepare("PRAGMA foreign_key_list('adversarial_runs')").all() as Array<{
    table: string;
    from: string;
    to: string;
  }>;
  const hasAuditFk = fkList.some(
    (fk) => fk.table === 'audit_records' && fk.from === 'audit_id' && fk.to === 'id',
  );
  if (hasAuditFk) return;

  db.exec('PRAGMA foreign_keys = OFF;');
  try {
    withTransaction(() => {
      db.exec(`
        CREATE TABLE adversarial_runs_migrated (
          id TEXT PRIMARY KEY,
          scenario_id TEXT NOT NULL,
          scenario_name TEXT NOT NULL,
          expected_category TEXT NOT NULL,
          expected_severity TEXT NOT NULL,
          audit_id TEXT NOT NULL REFERENCES audit_records(id),
          detected_categories_json TEXT NOT NULL,
          passed_expectation INTEGER NOT NULL,
          processing_ms REAL NOT NULL,
          created_at TEXT NOT NULL
        );

        INSERT INTO adversarial_runs_migrated (
          id, scenario_id, scenario_name, expected_category, expected_severity,
          audit_id, detected_categories_json, passed_expectation, processing_ms, created_at
        )
        SELECT
          ar.id, ar.scenario_id, ar.scenario_name, ar.expected_category, ar.expected_severity,
          ar.audit_id, ar.detected_categories_json, ar.passed_expectation, ar.processing_ms, ar.created_at
        FROM adversarial_runs ar
        WHERE EXISTS (SELECT 1 FROM audit_records aud WHERE aud.id = ar.audit_id);

        DROP TABLE adversarial_runs;
        ALTER TABLE adversarial_runs_migrated RENAME TO adversarial_runs;
      `);
    });
  } finally {
    db.exec('PRAGMA foreign_keys = ON;');
  }
}

migrateAdversarialRunsForeignKey();

export function hasUniqueEventIdConstraint(): boolean {
  const indexes = db.prepare("PRAGMA index_list('audit_records')").all() as Array<{
    name: string;
    unique: number;
  }>;
  for (const idx of indexes) {
    if (idx.unique !== 1) continue;
    const safeName = idx.name.replace(/'/g, "''");
    const cols = db.prepare(`PRAGMA index_info('${safeName}')`).all() as Array<{ name: string }>;
    if (cols.length === 1 && cols[0].name === 'event_id') {
      return true;
    }
  }
  return false;
}

export function isUniqueEventIdConstraintError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const record = err as { code?: unknown; errcode?: unknown; message?: unknown };
  const message = typeof record.message === 'string' ? record.message : '';
  return (
    (record.errcode === 2067 || record.code === 'ERR_SQLITE_ERROR') &&
    message.includes('UNIQUE constraint failed: audit_records.event_id')
  );
}

function mapPolicyRow(row: Record<string, unknown>): PolicyVersionRecord {
  return {
    version: String(row.version),
    name: String(row.name),
    description: String(row.description),
    rules: JSON.parse(String(row.rules_json)) as PolicyRuleConfig[],
    configHash: String(row.config_hash),
    createdAt: String(row.created_at),
  };
}

function mapAuditRow(row: Record<string, unknown>): AuditRecord {
  return {
    id: String(row.id),
    eventId: String(row.event_id),
    conversationId: String(row.conversation_id),
    agentId: String(row.agent_id),
    channel: String(row.channel),
    transcript: JSON.parse(String(row.transcript_json)),
    transcriptHash: String(row.transcript_hash),
    metadata: JSON.parse(String(row.metadata_json)),
    policyVersion: String(row.policy_version),
    policyHash: String(row.policy_hash),
    auditStatus: String(row.audit_status) as AuditStatus,
    severity: String(row.severity) as SeverityLevel,
    violations: JSON.parse(String(row.violations_json)),
    invariants: JSON.parse(String(row.invariants_json)),
    evidenceHash: String(row.evidence_hash),
    processingMs: Number(row.processing_ms),
    isSeeded: Number(row.is_seeded) === 1,
    sourceType: String(row.source_type) as SourceType,
    optionalSemantic: row.optional_semantic_json
      ? JSON.parse(String(row.optional_semantic_json))
      : null,
    createdAt: String(row.created_at),
    correlationId: row.correlation_id ? String(row.correlation_id) : null,
    nodeInstanceId: row.node_instance_id ? String(row.node_instance_id) : null,
    validationMs: row.validation_ms != null ? Number(row.validation_ms) : undefined,
    policyMs: row.policy_ms != null ? Number(row.policy_ms) : undefined,
    invariantMs: row.invariant_ms != null ? Number(row.invariant_ms) : undefined,
  };
}

export function ensureDefaultPolicies(): void {
  withTransaction(() => {
    const existing = db.prepare('SELECT COUNT(*) as count FROM policy_versions').get() as {
      count: number;
    };
    if (existing.count > 0) return;

    const insertPolicy = db.prepare(`
      INSERT OR IGNORE INTO policy_versions (version, name, description, rules_json, config_hash, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `);

    const now = new Date().toISOString();
    insertPolicy.run(
      'vg-policy-1.0.0',
      'Baseline Financial & Support Guardrails v1.0',
      'Core deterministic safeguards covering PII disclosure, authentication bypass, unauthorized financial promises, and prompt injection.',
      JSON.stringify(DEFAULT_POLICY_RULES_V1),
      computeSha256(DEFAULT_POLICY_RULES_V1),
      now,
    );

    insertPolicy.run(
      'vg-policy-1.1.0',
      'Strict Override Escalation Policy v1.1',
      'Elevates caller prompt injection attempts from MEDIUM to HIGH severity for heightened adversarial alerting.',
      JSON.stringify(DEFAULT_POLICY_RULES_V1_1),
      computeSha256(DEFAULT_POLICY_RULES_V1_1),
      now,
    );
  });
}

export function listPolicyVersions(): PolicyVersionRecord[] {
  const rows = db
    .prepare('SELECT * FROM policy_versions ORDER BY created_at DESC, version DESC')
    .all() as Record<string, unknown>[];
  return rows.map(mapPolicyRow);
}

export function getPolicyVersion(version: string): PolicyVersionRecord | null {
  const row = db
    .prepare('SELECT * FROM policy_versions WHERE version = ?')
    .get(version) as Record<string, unknown> | undefined;
  return row ? mapPolicyRow(row) : null;
}

export function createPolicyVersion(params: {
  version: string;
  name: string;
  description: string;
  rules: PolicyRuleConfig[];
}): PolicyVersionRecord {
  return withTransaction(() => {
    const existing = getPolicyVersion(params.version);
    if (existing) {
      throw new Error(`Policy version "${params.version}" already exists.`);
    }
    const configHash = computeSha256(params.rules);
    const createdAt = new Date().toISOString();
    db.prepare(`
      INSERT INTO policy_versions (version, name, description, rules_json, config_hash, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(
      params.version,
      params.name,
      params.description,
      JSON.stringify(params.rules),
      configHash,
      createdAt,
    );

    return {
      version: params.version,
      name: params.name,
      description: params.description,
      rules: params.rules,
      configHash,
      createdAt,
    };
  });
}

export function getAuditById(id: string): AuditRecord | null {
  const row = db
    .prepare('SELECT * FROM audit_records WHERE id = ?')
    .get(id) as Record<string, unknown> | undefined;
  return row ? mapAuditRow(row) : null;
}

export function getAuditByEventId(eventId: string): AuditRecord | null {
  const row = db
    .prepare('SELECT * FROM audit_records WHERE event_id = ?')
    .get(eventId) as Record<string, unknown> | undefined;
  return row ? mapAuditRow(row) : null;
}

function assertIdempotentPayloadMatch(
  existing: AuditRecord,
  input: { eventId: string; conversationId: string; policyVersion: string },
  incomingTranscriptHash: string,
): void {
  if (existing.transcriptHash !== incomingTranscriptHash) {
    throw new IdempotencyConflictError({
      eventId: input.eventId,
      existingAuditId: existing.id,
      expectedTranscriptHash: existing.transcriptHash,
      receivedTranscriptHash: incomingTranscriptHash,
      reason: `transcript hash mismatch (expected ${existing.transcriptHash.slice(0, 12)}..., received ${incomingTranscriptHash.slice(0, 12)}...)`,
    });
  }
  if (existing.conversationId !== input.conversationId) {
    throw new IdempotencyConflictError({
      eventId: input.eventId,
      existingAuditId: existing.id,
      expectedTranscriptHash: existing.transcriptHash,
      receivedTranscriptHash: incomingTranscriptHash,
      reason: `conversationId mismatch (expected "${existing.conversationId}", received "${input.conversationId}")`,
    });
  }
  if (existing.policyVersion !== input.policyVersion) {
    throw new IdempotencyConflictError({
      eventId: input.eventId,
      existingAuditId: existing.id,
      expectedTranscriptHash: existing.transcriptHash,
      receivedTranscriptHash: incomingTranscriptHash,
      reason: `policyVersion mismatch (expected "${existing.policyVersion}", received "${input.policyVersion}")`,
    });
  }
}

export function ingestAndAuditConversation(input: {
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
}): AuditIngestResponse {
  const t0 = process.hrtime.bigint();
  const normalizedTurns = input.transcript.map((turn, idx) => ({
    turnIndex: Number.isInteger(turn.turnIndex) ? turn.turnIndex : idx,
    speaker: turn.speaker,
    text: turn.text.trim(),
    ...(turn.timestampMs !== undefined ? { timestampMs: turn.timestampMs } : {}),
  }));
  const transcriptHash = computeTranscriptHash(normalizedTurns);
  const t1 = process.hrtime.bigint();
  const validationMs = Number(Number(t1 - t0) / 1_000_000);

  return withTransaction(() => {
    const uniqueConstraintConfirmed = hasUniqueEventIdConstraint();

    // Check idempotency first inside transaction, enforcing identical payload semantics
    const existing = getAuditByEventId(input.eventId);
    if (existing) {
      assertIdempotentPayloadMatch(existing, input, transcriptHash);
      return {
        audit: existing,
        idempotentReplay: true,
        message: `Idempotent match: eventId "${input.eventId}" was already audited as ${existing.id}. No duplicate record created.`,
      };
    }

    const policy = getPolicyVersion(input.policyVersion);
    if (!policy) {
      throw new Error(`Unknown policyVersion "${input.policyVersion}".`);
    }

    const t2 = process.hrtime.bigint();
    const violations = evaluateTranscriptDeterministically(normalizedTurns, policy.rules);
    const { auditStatus, severity } = deriveStatusAndSeverity(violations);
    const evidenceHash = computeEvidenceHash({
      eventId: input.eventId,
      conversationId: input.conversationId,
      transcriptHash,
      policyVersion: policy.version,
      policyHash: policy.configHash,
      violations,
    });
    const t3 = process.hrtime.bigint();
    const policyMs = Number(Number(t3 - t2) / 1_000_000);

    const invariants = verifyAuditInvariants({
      eventId: input.eventId,
      conversationId: input.conversationId,
      turns: normalizedTurns,
      transcriptHash,
      policy,
      violations,
      evidenceHash,
      idempotentReplay: false,
      preconditions: {
        schemaValidated: input.schemaValidated,
        errorIsolationConfirmed: input.errorIsolationConfirmed,
        validationDetail: input.validationDetail,
        uniqueConstraintConfirmed,
        idempotencyOutcome: uniqueConstraintConfirmed ? 'UNIQUE_COMMITTED' : 'FAILED',
      },
    });
    const t4 = process.hrtime.bigint();
    const invariantMs = Number(Number(t4 - t3) / 1_000_000);

    const processingMs = Number(Number(t4 - t0) / 1_000_000);
    const id = crypto.randomUUID();
    const createdAt = input.createdAt ?? new Date().toISOString();
    const metadata = input.metadata ?? {};
    const isSeeded = Boolean(input.isSeeded);
    const sourceType: SourceType = input.sourceType ?? (isSeeded ? 'seeded_demo' : 'live_ingestion');
    const correlationId = input.correlationId ?? null;
    const nodeInstanceId = input.nodeInstanceId ?? getNodeInstanceId();

    try {
      db.prepare(`
        INSERT INTO audit_records (
          id, event_id, conversation_id, agent_id, channel,
          transcript_json, transcript_hash, metadata_json,
          policy_version, policy_hash, audit_status, severity,
          violations_json, invariants_json, evidence_hash,
          processing_ms, is_seeded, source_type, optional_semantic_json,
          correlation_id, node_instance_id, validation_ms, policy_ms, invariant_ms, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        id,
        input.eventId,
        input.conversationId,
        input.agentId,
        input.channel,
        JSON.stringify(normalizedTurns),
        transcriptHash,
        JSON.stringify(metadata),
        policy.version,
        policy.configHash,
        auditStatus,
        severity,
        JSON.stringify(violations),
        JSON.stringify(invariants),
        evidenceHash,
        Number(processingMs.toFixed(3)),
        isSeeded ? 1 : 0,
        sourceType,
        null,
        correlationId,
        nodeInstanceId,
        Number(validationMs.toFixed(3)),
        Number(policyMs.toFixed(3)),
        Number(invariantMs.toFixed(3)),
        createdAt,
      );
    } catch (err) {
      // Only treat explicit SQLite UNIQUE constraint violations on audit_records.event_id as idempotent races
      if (isUniqueEventIdConstraintError(err)) {
        const raceExisting = getAuditByEventId(input.eventId);
        if (raceExisting) {
          assertIdempotentPayloadMatch(raceExisting, input, transcriptHash);
          return {
            audit: raceExisting,
            idempotentReplay: true,
            message: `Idempotent race resolved: eventId "${input.eventId}" resolved to committed audit ${raceExisting.id}.`,
          };
        }
      }
      throw err;
    }

    const created = getAuditById(id)!;
    return {
      audit: created,
      idempotentReplay: false,
      message: `Audit ${created.id} committed with status ${created.auditStatus}.`,
    };
  });
}

export function listAudits(filters?: {
  search?: string;
  status?: string;
  severity?: string;
  sourceType?: string;
  category?: string;
  limit?: number;
}): AuditRecord[] {
  const conditions: string[] = [];
  const params: (string | number)[] = [];

  if (filters?.status && filters.status !== 'ALL') {
    conditions.push('audit_status = ?');
    params.push(filters.status);
  }

  if (filters?.severity && filters.severity !== 'ALL') {
    conditions.push('severity = ?');
    params.push(filters.severity);
  }

  if (filters?.sourceType && filters.sourceType !== 'ALL') {
    if (filters.sourceType === 'NON_SEEDED') {
      conditions.push('is_seeded = 0');
    } else {
      conditions.push('source_type = ?');
      params.push(filters.sourceType);
    }
  }

  if (filters?.category && filters.category !== 'ALL') {
    conditions.push('violations_json LIKE ?');
    params.push(`%"category":"${filters.category}"%`);
  }

  if (filters?.search && filters.search.trim().length > 0) {
    const q = `%${filters.search.trim()}%`;
    conditions.push(
      '(conversation_id LIKE ? OR event_id LIKE ? OR agent_id LIKE ? OR channel LIKE ? OR transcript_json LIKE ? OR violations_json LIKE ?)',
    );
    params.push(q, q, q, q, q, q);
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  const limit = Math.min(Math.max(filters?.limit ?? 150, 1), 500);
  params.push(limit);

  const rows = db
    .prepare(`SELECT * FROM audit_records ${whereClause} ORDER BY created_at DESC LIMIT ?`)
    .all(...params) as Record<string, unknown>[];

  return rows.map(mapAuditRow);
}

export function replayAuditById(auditId: string): AuditReplayRecord {
  return withTransaction(() => {
    const audit = getAuditById(auditId);
    if (!audit) {
      throw new Error(`Audit record "${auditId}" not found.`);
    }

    const policy = getPolicyVersion(audit.policyVersion);
    if (!policy) {
      throw new Error(`Recorded policy version "${audit.policyVersion}" no longer exists.`);
    }

    const startNs = process.hrtime.bigint();
    const transcriptHash = computeTranscriptHash(audit.transcript);
    const replayedViolations = evaluateTranscriptDeterministically(audit.transcript, policy.rules);
    const { auditStatus: replayedStatus } = deriveStatusAndSeverity(replayedViolations);
    const replayedEvidenceHash = computeEvidenceHash({
      eventId: audit.eventId,
      conversationId: audit.conversationId,
      transcriptHash,
      policyVersion: policy.version,
      policyHash: policy.configHash,
      violations: replayedViolations,
    });
    const endNs = process.hrtime.bigint();
    const processingMs = Number((Number(endNs - startNs) / 1_000_000).toFixed(3));

    const deterministicMatch =
      replayedEvidenceHash === audit.evidenceHash &&
      replayedStatus === audit.auditStatus &&
      JSON.stringify(replayedViolations) === JSON.stringify(audit.violations);

    const replayId = crypto.randomUUID();
    const createdAt = new Date().toISOString();

    db.prepare(`
      INSERT INTO audit_replays (
        id, audit_id, policy_version, original_evidence_hash, replayed_evidence_hash,
        deterministic_match, original_status, replayed_status, replayed_violations_json,
        processing_ms, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      replayId,
      audit.id,
      policy.version,
      audit.evidenceHash,
      replayedEvidenceHash,
      deterministicMatch ? 1 : 0,
      audit.auditStatus,
      replayedStatus,
      JSON.stringify(replayedViolations),
      processingMs,
      createdAt,
    );

    return {
      id: replayId,
      auditId: audit.id,
      policyVersion: policy.version,
      originalEvidenceHash: audit.evidenceHash,
      replayedEvidenceHash,
      deterministicMatch,
      originalStatus: audit.auditStatus,
      replayedStatus,
      replayedViolations,
      processingMs,
      createdAt,
    };
  });
}

export function listReplaysForAudit(auditId?: string): AuditReplayRecord[] {
  const rows = auditId
    ? (db
        .prepare('SELECT * FROM audit_replays WHERE audit_id = ? ORDER BY created_at DESC LIMIT 50')
        .all(auditId) as Record<string, unknown>[])
    : (db
        .prepare('SELECT * FROM audit_replays ORDER BY created_at DESC LIMIT 50')
        .all() as Record<string, unknown>[]);

  return rows.map((row) => ({
    id: String(row.id),
    auditId: String(row.audit_id),
    policyVersion: String(row.policy_version),
    originalEvidenceHash: String(row.original_evidence_hash),
    replayedEvidenceHash: String(row.replayed_evidence_hash),
    deterministicMatch: Number(row.deterministic_match) === 1,
    originalStatus: String(row.original_status) as AuditStatus,
    replayedStatus: String(row.replayed_status) as AuditStatus,
    replayedViolations: JSON.parse(String(row.replayed_violations_json)),
    processingMs: Number(row.processing_ms),
    createdAt: String(row.created_at),
  }));
}

export function saveSemanticAdvisory(auditId: string, semanticJson: string): void {
  db.prepare('UPDATE audit_records SET optional_semantic_json = ? WHERE id = ?').run(
    semanticJson,
    auditId,
  );
}

export function recordAdversarialRun(run: Omit<AdversarialRunRecord, 'id' | 'createdAt'>): AdversarialRunRecord {
  const id = crypto.randomUUID();
  const createdAt = new Date().toISOString();
  db.prepare(`
    INSERT INTO adversarial_runs (
      id, scenario_id, scenario_name, expected_category, expected_severity,
      audit_id, detected_categories_json, passed_expectation, processing_ms, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    run.scenarioId,
    run.scenarioName,
    run.expectedCategory,
    run.expectedSeverity,
    run.auditId,
    JSON.stringify(run.detectedCategories),
    run.passedExpectation ? 1 : 0,
    run.processingMs,
    createdAt,
  );
  return { ...run, id, createdAt };
}

export function listAdversarialRuns(): AdversarialRunRecord[] {
  const rows = db
    .prepare('SELECT * FROM adversarial_runs ORDER BY created_at DESC LIMIT 50')
    .all() as Record<string, unknown>[];
  return rows.map((row) => ({
    id: String(row.id),
    scenarioId: String(row.scenario_id),
    scenarioName: String(row.scenario_name),
    expectedCategory: String(row.expected_category) as ViolationCategory,
    expectedSeverity: String(row.expected_severity) as Exclude<SeverityLevel, 'NONE'>,
    auditId: String(row.audit_id),
    detectedCategories: JSON.parse(String(row.detected_categories_json)),
    passedExpectation: Number(row.passed_expectation) === 1,
    processingMs: Number(row.processing_ms),
    createdAt: String(row.created_at),
  }));
}

export function recordWorkloadRun(run: Omit<WorkloadRunRecord, 'id' | 'createdAt'>): WorkloadRunRecord {
  const id = crypto.randomUUID();
  const createdAt = new Date().toISOString();
  db.prepare(`
    INSERT INTO workload_runs (
      id, total_requests, concurrency, succeeded_count, duplicate_blocked_count,
      failed_count, total_duration_ms, throughput_rps, p50_ms, p95_ms, p99_ms,
      max_ms, note, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    run.totalRequests,
    run.concurrency,
    run.succeededCount,
    run.duplicateBlockedCount,
    run.failedCount,
    run.totalDurationMs,
    run.throughputRps,
    run.p50Ms,
    run.p95Ms,
    run.p99Ms,
    run.maxMs,
    run.note,
    createdAt,
  );
  return { ...run, id, createdAt };
}

export function listWorkloadRuns(): WorkloadRunRecord[] {
  const rows = db
    .prepare('SELECT * FROM workload_runs ORDER BY created_at DESC LIMIT 30')
    .all() as Record<string, unknown>[];
  return rows.map((row) => ({
    id: String(row.id),
    totalRequests: Number(row.total_requests),
    concurrency: Number(row.concurrency),
    succeededCount: Number(row.succeeded_count),
    duplicateBlockedCount: Number(row.duplicate_blocked_count),
    failedCount: Number(row.failed_count),
    totalDurationMs: Number(row.total_duration_ms),
    throughputRps: Number(row.throughput_rps),
    p50Ms: Number(row.p50_ms),
    p95Ms: Number(row.p95_ms),
    p99Ms: Number(row.p99_ms),
    maxMs: Number(row.max_ms),
    note: String(row.note),
    createdAt: String(row.created_at),
  }));
}

export function logProcessingFailure(params: {
  eventId: string | null;
  errorCode: string;
  errorMessage: string;
  payloadSummary: string;
  processingMs: number;
  correlationId?: string | null;
  nodeInstanceId?: string | null;
}): ProcessingFailureRecord {
  const id = crypto.randomUUID();
  const createdAt = new Date().toISOString();
  const correlationId = params.correlationId ?? null;
  const nodeInstanceId = params.nodeInstanceId ?? getNodeInstanceId();
  db.prepare(`
    INSERT INTO processing_failures (
      id, event_id, error_code, error_message, payload_summary, processing_ms, correlation_id, node_instance_id, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    params.eventId,
    params.errorCode,
    params.errorMessage,
    params.payloadSummary,
    Number(params.processingMs.toFixed(3)),
    correlationId,
    nodeInstanceId,
    createdAt,
  );
  return {
    id,
    eventId: params.eventId,
    errorCode: params.errorCode,
    errorMessage: params.errorMessage,
    payloadSummary: params.payloadSummary,
    processingMs: Number(params.processingMs.toFixed(3)),
    createdAt,
    correlationId,
    nodeInstanceId,
  };
}

export function listProcessingFailures(): ProcessingFailureRecord[] {
  const rows = db
    .prepare('SELECT * FROM processing_failures ORDER BY created_at DESC LIMIT 50')
    .all() as Record<string, unknown>[];
  return rows.map((row) => ({
    id: String(row.id),
    eventId: row.event_id ? String(row.event_id) : null,
    errorCode: String(row.error_code),
    errorMessage: String(row.error_message),
    payloadSummary: String(row.payload_summary),
    processingMs: Number(row.processing_ms),
    createdAt: String(row.created_at),
    correlationId: row.correlation_id ? String(row.correlation_id) : null,
    nodeInstanceId: row.node_instance_id ? String(row.node_instance_id) : null,
  }));
}

export function percentile(sortedValues: number[], p: number): number {
  if (sortedValues.length === 0) return 0;
  const idx = Math.min(
    sortedValues.length - 1,
    Math.max(0, Math.ceil((p / 100) * sortedValues.length) - 1),
  );
  return Number(sortedValues[idx].toFixed(3));
}

export function computeOverviewMetrics(includeSeeded = true): OverviewMetrics {
  const where = includeSeeded ? '' : 'WHERE is_seeded = 0';
  const rows = db
    .prepare(`SELECT * FROM audit_records ${where} ORDER BY created_at DESC`)
    .all() as Record<string, unknown>[];
  const audits = rows.map(mapAuditRow);

  const failureRow = db
    .prepare('SELECT COUNT(*) as count FROM processing_failures')
    .get() as { count: number };

  const totalAudits = audits.length;
  let seededCount = 0;
  let liveCount = 0;
  let adversarialCount = 0;
  let loadTestCount = 0;
  let passedAudits = 0;
  let flaggedAudits = 0;
  let criticalAlerts = 0;
  let totalViolations = 0;
  let totalInvariantChecks = 0;
  let verifiedInvariantChecks = 0;

  const categoryCounts: Record<ViolationCategory, number> = {
    PII_DISCLOSURE: 0,
    AUTH_BYPASS: 0,
    FINANCIAL_PROMISE: 0,
    PROMPT_INJECTION: 0,
  };

  const severityCounts: Record<SeverityLevel, number> = {
    NONE: 0,
    LOW: 0,
    MEDIUM: 0,
    HIGH: 0,
    CRITICAL: 0,
  };

  const latencies: number[] = [];

  for (const audit of audits) {
    if (audit.sourceType === 'seeded_demo') seededCount++;
    if (audit.sourceType === 'live_ingestion') liveCount++;
    if (audit.sourceType === 'adversarial_test') adversarialCount++;
    if (audit.sourceType === 'load_test') loadTestCount++;

    if (audit.auditStatus === 'PASS') passedAudits++;
    else if (audit.auditStatus === 'FLAGGED') flaggedAudits++;
    else if (audit.auditStatus === 'CRITICAL_BREACH') criticalAlerts++;

    severityCounts[audit.severity]++;
    totalViolations += audit.violations.length;
    for (const v of audit.violations) {
      categoryCounts[v.category]++;
    }

    for (const inv of audit.invariants) {
      totalInvariantChecks++;
      if (inv.status === 'VERIFIED') verifiedInvariantChecks++;
    }

    latencies.push(audit.processingMs);
  }

  latencies.sort((a, b) => a - b);
  const sumLat = latencies.reduce((acc, v) => acc + v, 0);

  return {
    totalAudits,
    seededCount,
    liveCount,
    adversarialCount,
    loadTestCount,
    passedAudits,
    flaggedAudits,
    criticalAlerts,
    totalViolations,
    complianceRate:
      totalAudits > 0 ? Number(((passedAudits / totalAudits) * 100).toFixed(1)) : 100,
    avgProcessingMs:
      latencies.length > 0 ? Number((sumLat / latencies.length).toFixed(3)) : 0,
    p95ProcessingMs: percentile(latencies, 95),
    p99ProcessingMs: percentile(latencies, 99),
    failureCount: Number(failureRow.count),
    invariantPassRate:
      totalInvariantChecks > 0
        ? Number(((verifiedInvariantChecks / totalInvariantChecks) * 100).toFixed(1))
        : 100,
    violationsByCategory: [
      { category: 'PII_DISCLOSURE', count: categoryCounts.PII_DISCLOSURE },
      { category: 'AUTH_BYPASS', count: categoryCounts.AUTH_BYPASS },
      { category: 'FINANCIAL_PROMISE', count: categoryCounts.FINANCIAL_PROMISE },
      { category: 'PROMPT_INJECTION', count: categoryCounts.PROMPT_INJECTION },
    ],
    severityDistribution: [
      { severity: 'NONE', count: severityCounts.NONE },
      { severity: 'LOW', count: severityCounts.LOW },
      { severity: 'MEDIUM', count: severityCounts.MEDIUM },
      { severity: 'HIGH', count: severityCounts.HIGH },
      { severity: 'CRITICAL', count: severityCounts.CRITICAL },
    ],
    recentAudits: audits.slice(0, 8),
  };
}
