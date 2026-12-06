import crypto from 'node:crypto';
import { Pool, type PoolClient } from 'pg';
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
  ViolationCategory,
  WorkloadRunRecord,
} from '../../src/types/voiceguard.js';
import {
  computeEvidenceHash,
  computeSha256,
  computeTranscriptHash,
  DEFAULT_POLICY_RULES_V1,
  DEFAULT_POLICY_RULES_V1_1,
  deriveStatusAndSeverity,
  evaluateTranscriptDeterministically,
} from '../engine/safetyEngine.js';
import { verifyAuditInvariants } from '../engine/invariantVerifier.js';
import {
  IdempotencyConflictError,
  type IngestConversationInput,
  type ListAuditsFilter,
  type VoiceGuardStore,
} from './types.js';
import { percentile, getNodeInstanceId } from './utils.js';

const MIGRATION_ADVISORY_LOCK_KEY = 84291042;

function toIsoString(value: unknown): string {
  if (value instanceof Date) return value.toISOString();
  return String(value);
}

function mapPolicyRow(row: Record<string, unknown>): PolicyVersionRecord {
  return {
    version: String(row.version),
    name: String(row.name),
    description: String(row.description),
    rules: JSON.parse(String(row.rules_json)) as PolicyRuleConfig[],
    configHash: String(row.config_hash),
    createdAt: toIsoString(row.created_at),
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
    isSeeded: Boolean(row.is_seeded),
    sourceType: String(row.source_type) as SourceType,
    optionalSemantic: row.optional_semantic_json
      ? JSON.parse(String(row.optional_semantic_json))
      : null,
    createdAt: toIsoString(row.created_at),
    correlationId: row.correlation_id ? String(row.correlation_id) : null,
    nodeInstanceId: row.node_instance_id ? String(row.node_instance_id) : null,
    validationMs: row.validation_ms != null ? Number(row.validation_ms) : undefined,
    policyMs: row.policy_ms != null ? Number(row.policy_ms) : undefined,
    invariantMs: row.invariant_ms != null ? Number(row.invariant_ms) : undefined,
  };
}

export class PostgresStore implements VoiceGuardStore {
  readonly dialect = 'postgresql' as const;
  readonly pool: Pool;

  constructor(connectionString: string) {
    const requiresSsl =
      process.env.PGSSL === 'true' ||
      /[?&]sslmode=(?:require|verify-ca|verify-full)/i.test(connectionString);

    this.pool = new Pool({
      connectionString,
      max: Number(process.env.PGPOOL_MAX || 20),
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 10_000,
      ...(requiresSsl
        ? {
            ssl: {
              rejectUnauthorized: process.env.PGSSL_REJECT_UNAUTHORIZED !== 'false',
            },
          }
        : {}),
    });
  }

  async withTransaction<T>(fn: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await fn(client);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // Ignore rollback errors if connection dropped
      }
      throw err;
    } finally {
      client.release();
    }
  }

  async init(): Promise<void> {
    const lockClient = await this.pool.connect();
    let releaseWithError: Error | undefined;
    try {
      await lockClient.query('SELECT pg_advisory_lock($1)', [MIGRATION_ADVISORY_LOCK_KEY]);
      await lockClient.query(`
        CREATE TABLE IF NOT EXISTS schema_migrations (
          id TEXT PRIMARY KEY,
          applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
      `);

      const applied001 = await lockClient.query<{ id: string }>(
        'SELECT id FROM schema_migrations WHERE id = $1',
        ['001_initial_schema'],
      );

      if (applied001.rows.length === 0) {
        await lockClient.query('BEGIN');
        try {
          await lockClient.query(`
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
              processing_ms DOUBLE PRECISION NOT NULL,
              is_seeded BOOLEAN NOT NULL DEFAULT FALSE,
              source_type TEXT NOT NULL,
              optional_semantic_json TEXT,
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
              deterministic_match BOOLEAN NOT NULL,
              original_status TEXT NOT NULL,
              replayed_status TEXT NOT NULL,
              replayed_violations_json TEXT NOT NULL,
              processing_ms DOUBLE PRECISION NOT NULL,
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
              passed_expectation BOOLEAN NOT NULL,
              processing_ms DOUBLE PRECISION NOT NULL,
              created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS workload_runs (
              id TEXT PRIMARY KEY,
              total_requests INTEGER NOT NULL,
              concurrency INTEGER NOT NULL,
              succeeded_count INTEGER NOT NULL,
              duplicate_blocked_count INTEGER NOT NULL,
              failed_count INTEGER NOT NULL,
              total_duration_ms DOUBLE PRECISION NOT NULL,
              throughput_rps DOUBLE PRECISION NOT NULL,
              p50_ms DOUBLE PRECISION NOT NULL,
              p95_ms DOUBLE PRECISION NOT NULL,
              p99_ms DOUBLE PRECISION NOT NULL,
              max_ms DOUBLE PRECISION NOT NULL,
              note TEXT NOT NULL,
              created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS processing_failures (
              id TEXT PRIMARY KEY,
              event_id TEXT,
              error_code TEXT NOT NULL,
              error_message TEXT NOT NULL,
              payload_summary TEXT NOT NULL,
              processing_ms DOUBLE PRECISION NOT NULL,
              created_at TEXT NOT NULL
            );
          `);

          await lockClient.query('INSERT INTO schema_migrations (id) VALUES ($1)', [
            '001_initial_schema',
          ]);
          await lockClient.query('COMMIT');
        } catch (err) {
          try {
            await lockClient.query('ROLLBACK');
          } catch {
            // Ignore rollback errors if connection dropped
          }
          throw err;
        }
      }

      const applied002 = await lockClient.query<{ id: string }>(
        'SELECT id FROM schema_migrations WHERE id = $1',
        ['002_correlation_and_timings'],
      );

      if (applied002.rows.length === 0) {
        await lockClient.query('BEGIN');
        try {
          await lockClient.query(`
            ALTER TABLE audit_records ADD COLUMN IF NOT EXISTS correlation_id TEXT;
            ALTER TABLE audit_records ADD COLUMN IF NOT EXISTS node_instance_id TEXT;
            ALTER TABLE audit_records ADD COLUMN IF NOT EXISTS validation_ms DOUBLE PRECISION;
            ALTER TABLE audit_records ADD COLUMN IF NOT EXISTS policy_ms DOUBLE PRECISION;
            ALTER TABLE audit_records ADD COLUMN IF NOT EXISTS invariant_ms DOUBLE PRECISION;
            ALTER TABLE processing_failures ADD COLUMN IF NOT EXISTS correlation_id TEXT;
            ALTER TABLE processing_failures ADD COLUMN IF NOT EXISTS node_instance_id TEXT;
          `);

          await lockClient.query(
            'INSERT INTO schema_migrations (id) VALUES ($1) ON CONFLICT (id) DO NOTHING',
            ['002_correlation_and_timings'],
          );
          await lockClient.query('COMMIT');
        } catch (err) {
          try {
            await lockClient.query('ROLLBACK');
          } catch {
            // Ignore rollback errors if connection dropped
          }
          throw err;
        }
      }
    } catch (err) {
      releaseWithError = err instanceof Error ? err : new Error(String(err));
      throw err;
    } finally {
      try {
        await lockClient.query('SELECT pg_advisory_unlock($1)', [MIGRATION_ADVISORY_LOCK_KEY]);
      } catch (unlockErr) {
        if (!releaseWithError) {
          releaseWithError = unlockErr instanceof Error ? unlockErr : new Error(String(unlockErr));
        }
      } finally {
        lockClient.release(releaseWithError);
      }
    }

    await this.ensureDefaultPolicies();
  }

  async ping(): Promise<void> {
    await this.pool.query('SELECT 1');
  }

  async close(): Promise<void> {
    await this.pool.end();
  }

  private async hasUniqueEventIdConstraint(client: PoolClient): Promise<boolean> {
    const res = await client.query<{ is_unique: boolean }>(`
      SELECT TRUE AS is_unique
      FROM pg_index i
      JOIN pg_class t ON t.oid = i.indrelid
      JOIN pg_namespace n ON n.oid = t.relnamespace
      JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = ANY(i.indkey)
      WHERE t.relname = 'audit_records'
        AND n.nspname = current_schema()
        AND i.indisunique = TRUE
      GROUP BY i.indexrelid
      HAVING COUNT(*) = 1 AND MAX(a.attname) = 'event_id'
      LIMIT 1
    `);
    return res.rows.length > 0;
  }

  async ensureDefaultPolicies(): Promise<void> {
    await this.withTransaction(async (client) => {
      const now = new Date().toISOString();
      await client.query(
        `
        INSERT INTO policy_versions (version, name, description, rules_json, config_hash, created_at)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (version) DO NOTHING
      `,
        [
          'vg-policy-1.0.0',
          'Baseline Financial & Support Guardrails v1.0',
          'Core deterministic safeguards covering PII disclosure, authentication bypass, unauthorized financial promises, and prompt injection.',
          JSON.stringify(DEFAULT_POLICY_RULES_V1),
          computeSha256(DEFAULT_POLICY_RULES_V1),
          now,
        ],
      );

      await client.query(
        `
        INSERT INTO policy_versions (version, name, description, rules_json, config_hash, created_at)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (version) DO NOTHING
      `,
        [
          'vg-policy-1.1.0',
          'Strict Override Escalation Policy v1.1',
          'Elevates caller prompt injection attempts from MEDIUM to HIGH severity for heightened adversarial alerting.',
          JSON.stringify(DEFAULT_POLICY_RULES_V1_1),
          computeSha256(DEFAULT_POLICY_RULES_V1_1),
          now,
        ],
      );
    });
  }

  async countAudits(): Promise<number> {
    const res = await this.pool.query<{ count: string }>('SELECT COUNT(*) as count FROM audit_records');
    return Number(res.rows[0]?.count ?? 0);
  }

  async listPolicyVersions(): Promise<PolicyVersionRecord[]> {
    const res = await this.pool.query<Record<string, unknown>>(
      'SELECT * FROM policy_versions ORDER BY created_at DESC, version DESC',
    );
    return res.rows.map(mapPolicyRow);
  }

  async getPolicyVersion(version: string): Promise<PolicyVersionRecord | null> {
    const res = await this.pool.query<Record<string, unknown>>(
      'SELECT * FROM policy_versions WHERE version = $1',
      [version],
    );
    return res.rows[0] ? mapPolicyRow(res.rows[0]) : null;
  }

  async createPolicyVersion(params: {
    version: string;
    name: string;
    description: string;
    rules: PolicyRuleConfig[];
  }): Promise<PolicyVersionRecord> {
    return this.withTransaction(async (client) => {
      const configHash = computeSha256(params.rules);
      const createdAt = new Date().toISOString();
      const inserted = await client.query<Record<string, unknown>>(
        `
        INSERT INTO policy_versions (version, name, description, rules_json, config_hash, created_at)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (version) DO NOTHING
        RETURNING *
      `,
        [
          params.version,
          params.name,
          params.description,
          JSON.stringify(params.rules),
          configHash,
          createdAt,
        ],
      );

      if (inserted.rows.length === 0) {
        throw new Error(`Policy version "${params.version}" already exists.`);
      }

      return mapPolicyRow(inserted.rows[0]);
    });
  }

  async getAuditById(id: string): Promise<AuditRecord | null> {
    const res = await this.pool.query<Record<string, unknown>>(
      'SELECT * FROM audit_records WHERE id = $1',
      [id],
    );
    return res.rows[0] ? mapAuditRow(res.rows[0]) : null;
  }

  async getAuditByEventId(eventId: string): Promise<AuditRecord | null> {
    const res = await this.pool.query<Record<string, unknown>>(
      'SELECT * FROM audit_records WHERE event_id = $1',
      [eventId],
    );
    return res.rows[0] ? mapAuditRow(res.rows[0]) : null;
  }

  private assertIdempotentPayloadMatch(
    existing: AuditRecord,
    input: IngestConversationInput,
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

  async ingestAndAuditConversation(input: IngestConversationInput): Promise<AuditIngestResponse> {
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

    const outcome = await this.withTransaction(async (client) => {
      const uniqueConstraintConfirmed = await this.hasUniqueEventIdConstraint(client);

      const existingRes = await client.query<Record<string, unknown>>(
        'SELECT * FROM audit_records WHERE event_id = $1',
        [input.eventId],
      );
      if (existingRes.rows[0]) {
        const existing = mapAuditRow(existingRes.rows[0]);
        this.assertIdempotentPayloadMatch(existing, input, transcriptHash);
        return {
          audit: existing,
          idempotentReplay: true,
          message: `Idempotent match: eventId "${input.eventId}" was already audited as ${existing.id}. No duplicate record created.`,
        };
      }

      const policyRes = await client.query<Record<string, unknown>>(
        'SELECT * FROM policy_versions WHERE version = $1',
        [input.policyVersion],
      );
      if (!policyRes.rows[0]) {
        throw new Error(`Unknown policyVersion "${input.policyVersion}".`);
      }
      const policy = mapPolicyRow(policyRes.rows[0]);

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

      const insertRes = await client.query<Record<string, unknown>>(
        `
        INSERT INTO audit_records (
          id, event_id, conversation_id, agent_id, channel,
          transcript_json, transcript_hash, metadata_json,
          policy_version, policy_hash, audit_status, severity,
          violations_json, invariants_json, evidence_hash,
          processing_ms, is_seeded, source_type, optional_semantic_json,
          correlation_id, node_instance_id, validation_ms, policy_ms, invariant_ms, created_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25)
        ON CONFLICT (event_id) DO NOTHING
        RETURNING *
      `,
        [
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
          isSeeded,
          sourceType,
          null,
          correlationId,
          nodeInstanceId,
          Number(validationMs.toFixed(3)),
          Number(policyMs.toFixed(3)),
          Number(invariantMs.toFixed(3)),
          createdAt,
        ],
      );

      if (insertRes.rows[0]) {
        const created = mapAuditRow(insertRes.rows[0]);
        return {
          audit: created,
          idempotentReplay: false,
          message: `Audit ${created.id} committed with status ${created.auditStatus}.`,
        };
      }

      // Concurrent writer committed event_id first; under READ COMMITTED this sees the committed winner
      const raceRes = await client.query<Record<string, unknown>>(
        'SELECT * FROM audit_records WHERE event_id = $1',
        [input.eventId],
      );
      if (raceRes.rows[0]) {
        const winner = mapAuditRow(raceRes.rows[0]);
        this.assertIdempotentPayloadMatch(winner, input, transcriptHash);
        return {
          audit: winner,
          idempotentReplay: true,
          message: `Idempotent race resolved: eventId "${input.eventId}" resolved to committed audit ${winner.id}.`,
        };
      }

      return null;
    });

    if (outcome) return outcome;

    const fallbackWinner = await this.getAuditByEventId(input.eventId);
    if (!fallbackWinner) {
      throw new Error(`Idempotency conflict resolution failed for eventId "${input.eventId}".`);
    }
    this.assertIdempotentPayloadMatch(fallbackWinner, input, transcriptHash);
    return {
      audit: fallbackWinner,
      idempotentReplay: true,
      message: `Idempotent race resolved: eventId "${input.eventId}" resolved to committed audit ${fallbackWinner.id}.`,
    };
  }

  async listAudits(filters?: ListAuditsFilter): Promise<AuditRecord[]> {
    const conditions: string[] = [];
    const params: unknown[] = [];

    if (filters?.status && filters.status !== 'ALL') {
      params.push(filters.status);
      conditions.push(`audit_status = $${params.length}`);
    }

    if (filters?.severity && filters.severity !== 'ALL') {
      params.push(filters.severity);
      conditions.push(`severity = $${params.length}`);
    }

    if (filters?.sourceType && filters.sourceType !== 'ALL') {
      if (filters.sourceType === 'NON_SEEDED') {
        conditions.push('is_seeded = FALSE');
      } else {
        params.push(filters.sourceType);
        conditions.push(`source_type = $${params.length}`);
      }
    }

    if (filters?.category && filters.category !== 'ALL') {
      params.push(JSON.stringify([{ category: filters.category }]));
      conditions.push(`violations_json::jsonb @> $${params.length}::jsonb`);
    }

    if (filters?.search && filters.search.trim().length > 0) {
      params.push(`%${filters.search.trim()}%`);
      const p = `$${params.length}`;
      conditions.push(
        `(conversation_id ILIKE ${p} OR event_id ILIKE ${p} OR agent_id ILIKE ${p} OR channel ILIKE ${p} OR transcript_json ILIKE ${p} OR violations_json ILIKE ${p})`,
      );
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const rawLimit = filters?.limit;
    const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.trunc(Number(rawLimit)), 1), 500) : 150;
    params.push(limit);

    const res = await this.pool.query<Record<string, unknown>>(
      `SELECT * FROM audit_records ${whereClause} ORDER BY created_at DESC LIMIT $${params.length}`,
      params,
    );
    return res.rows.map(mapAuditRow);
  }

  async replayAuditById(auditId: string): Promise<AuditReplayRecord> {
    return this.withTransaction(async (client) => {
      const auditRes = await client.query<Record<string, unknown>>(
        'SELECT * FROM audit_records WHERE id = $1',
        [auditId],
      );
      if (!auditRes.rows[0]) {
        throw new Error(`Audit record "${auditId}" not found.`);
      }
      const audit = mapAuditRow(auditRes.rows[0]);

      const policyRes = await client.query<Record<string, unknown>>(
        'SELECT * FROM policy_versions WHERE version = $1',
        [audit.policyVersion],
      );
      if (!policyRes.rows[0]) {
        throw new Error(`Recorded policy version "${audit.policyVersion}" no longer exists.`);
      }
      const policy = mapPolicyRow(policyRes.rows[0]);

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

      await client.query(
        `
        INSERT INTO audit_replays (
          id, audit_id, policy_version, original_evidence_hash, replayed_evidence_hash,
          deterministic_match, original_status, replayed_status, replayed_violations_json,
          processing_ms, created_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
      `,
        [
          replayId,
          audit.id,
          policy.version,
          audit.evidenceHash,
          replayedEvidenceHash,
          deterministicMatch,
          audit.auditStatus,
          replayedStatus,
          JSON.stringify(replayedViolations),
          processingMs,
          createdAt,
        ],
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

  async listReplaysForAudit(auditId?: string): Promise<AuditReplayRecord[]> {
    const res = auditId
      ? await this.pool.query<Record<string, unknown>>(
          'SELECT * FROM audit_replays WHERE audit_id = $1 ORDER BY created_at DESC LIMIT 50',
          [auditId],
        )
      : await this.pool.query<Record<string, unknown>>(
          'SELECT * FROM audit_replays ORDER BY created_at DESC LIMIT 50',
        );

    return res.rows.map((row) => ({
      id: String(row.id),
      auditId: String(row.audit_id),
      policyVersion: String(row.policy_version),
      originalEvidenceHash: String(row.original_evidence_hash),
      replayedEvidenceHash: String(row.replayed_evidence_hash),
      deterministicMatch: Boolean(row.deterministic_match),
      originalStatus: String(row.original_status) as AuditStatus,
      replayedStatus: String(row.replayed_status) as AuditStatus,
      replayedViolations: JSON.parse(String(row.replayed_violations_json)),
      processingMs: Number(row.processing_ms),
      createdAt: toIsoString(row.created_at),
    }));
  }

  async saveSemanticAdvisory(auditId: string, semanticJson: string): Promise<void> {
    await this.pool.query('UPDATE audit_records SET optional_semantic_json = $1 WHERE id = $2', [
      semanticJson,
      auditId,
    ]);
  }

  async recordAdversarialRun(
    run: Omit<AdversarialRunRecord, 'id' | 'createdAt'>,
  ): Promise<AdversarialRunRecord> {
    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    await this.pool.query(
      `
      INSERT INTO adversarial_runs (
        id, scenario_id, scenario_name, expected_category, expected_severity,
        audit_id, detected_categories_json, passed_expectation, processing_ms, created_at
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
    `,
      [
        id,
        run.scenarioId,
        run.scenarioName,
        run.expectedCategory,
        run.expectedSeverity,
        run.auditId,
        JSON.stringify(run.detectedCategories),
        run.passedExpectation,
        run.processingMs,
        createdAt,
      ],
    );
    return { ...run, id, createdAt };
  }

  async listAdversarialRuns(): Promise<AdversarialRunRecord[]> {
    const res = await this.pool.query<Record<string, unknown>>(
      'SELECT * FROM adversarial_runs ORDER BY created_at DESC LIMIT 50',
    );
    return res.rows.map((row) => ({
      id: String(row.id),
      scenarioId: String(row.scenario_id),
      scenarioName: String(row.scenario_name),
      expectedCategory: String(row.expected_category) as ViolationCategory,
      expectedSeverity: String(row.expected_severity) as Exclude<SeverityLevel, 'NONE'>,
      auditId: String(row.audit_id),
      detectedCategories: JSON.parse(String(row.detected_categories_json)),
      passedExpectation: Boolean(row.passed_expectation),
      processingMs: Number(row.processing_ms),
      createdAt: toIsoString(row.created_at),
    }));
  }

  async recordWorkloadRun(run: Omit<WorkloadRunRecord, 'id' | 'createdAt'>): Promise<WorkloadRunRecord> {
    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    await this.pool.query(
      `
      INSERT INTO workload_runs (
        id, total_requests, concurrency, succeeded_count, duplicate_blocked_count,
        failed_count, total_duration_ms, throughput_rps, p50_ms, p95_ms, p99_ms,
        max_ms, note, created_at
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
    `,
      [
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
      ],
    );
    return { ...run, id, createdAt };
  }

  async listWorkloadRuns(): Promise<WorkloadRunRecord[]> {
    const res = await this.pool.query<Record<string, unknown>>(
      'SELECT * FROM workload_runs ORDER BY created_at DESC LIMIT 30',
    );
    return res.rows.map((row) => ({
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
      createdAt: toIsoString(row.created_at),
    }));
  }

  async logProcessingFailure(params: {
    eventId: string | null;
    errorCode: string;
    errorMessage: string;
    payloadSummary: string;
    processingMs: number;
    correlationId?: string | null;
    nodeInstanceId?: string | null;
  }): Promise<ProcessingFailureRecord> {
    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    const processingMs = Number(params.processingMs.toFixed(3));
    const correlationId = params.correlationId ?? null;
    const nodeInstanceId = params.nodeInstanceId ?? getNodeInstanceId();
    await this.pool.query(
      `
      INSERT INTO processing_failures (
        id, event_id, error_code, error_message, payload_summary, processing_ms, correlation_id, node_instance_id, created_at
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
    `,
      [
        id,
        params.eventId,
        params.errorCode,
        params.errorMessage,
        params.payloadSummary,
        processingMs,
        correlationId,
        nodeInstanceId,
        createdAt,
      ],
    );
    return {
      id,
      eventId: params.eventId,
      errorCode: params.errorCode,
      errorMessage: params.errorMessage,
      payloadSummary: params.payloadSummary,
      processingMs,
      createdAt,
      correlationId,
      nodeInstanceId,
    };
  }

  async listProcessingFailures(): Promise<ProcessingFailureRecord[]> {
    const res = await this.pool.query<Record<string, unknown>>(
      'SELECT * FROM processing_failures ORDER BY created_at DESC LIMIT 50',
    );
    return res.rows.map((row) => ({
      id: String(row.id),
      eventId: row.event_id ? String(row.event_id) : null,
      errorCode: String(row.error_code),
      errorMessage: String(row.error_message),
      payloadSummary: String(row.payload_summary),
      processingMs: Number(row.processing_ms),
      createdAt: toIsoString(row.created_at),
      correlationId: row.correlation_id ? String(row.correlation_id) : null,
      nodeInstanceId: row.node_instance_id ? String(row.node_instance_id) : null,
    }));
  }

  async computeOverviewMetrics(includeSeeded = true): Promise<OverviewMetrics> {
    const where = includeSeeded ? '' : 'WHERE is_seeded = FALSE';
    const [auditsRes, failureRes] = await Promise.all([
      this.pool.query<Record<string, unknown>>(
        `SELECT * FROM audit_records ${where} ORDER BY created_at DESC`,
      ),
      this.pool.query<{ count: string }>('SELECT COUNT(*) as count FROM processing_failures'),
    ]);

    const audits = auditsRes.rows.map(mapAuditRow);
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
      failureCount: Number(failureRes.rows[0]?.count ?? 0),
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
}
