import crypto from 'node:crypto';
import { Pool } from 'pg';
import {
  computeEvidenceHash,
  computeTranscriptHash,
  evaluateTranscriptDeterministically,
} from '../../server/engine/safetyEngine.js';
import type { PolicyRuleConfig, TranscriptTurn } from '../../src/types/voiceguard.js';
import { makeIngestPayload } from './workload.js';
import type {
  BenchmarkMetrics,
  CorrectnessCheckResult,
  HttpAttemptResult,
  IndependentInstanceCheckResult,
} from './types.js';

export interface InstanceHealthCheckResult {
  url: string;
  ok: boolean;
  status: number;
  database?: string;
  error?: string;
}

export async function checkApiInstancesHealth(
  apiUrls: string[],
  timeoutMs: number,
): Promise<InstanceHealthCheckResult[]> {
  return Promise.all(
    apiUrls.map(async (url) => {
      try {
        const res = await fetch(`${url}/health`, { signal: AbortSignal.timeout(timeoutMs) });
        let body: { ok?: boolean; database?: string; error?: string } = {};
        try {
          body = (await res.json()) as typeof body;
        } catch {
          // Non-JSON response
        }
        return {
          url,
          ok: res.ok && body.ok === true,
          status: res.status,
          database: body.database,
          ...(body.error ? { error: body.error } : {}),
        };
      } catch (err) {
        return {
          url,
          ok: false,
          status: 0,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }),
  );
}

export async function verifyIndependentInstances(params: {
  apiUrls: string[];
  pool: Pool;
  runId: string;
  timeoutMs: number;
}): Promise<IndependentInstanceCheckResult> {
  const { apiUrls, pool, runId, timeoutMs } = params;
  const sharedEventId = `vgindep-${runId}-${crypto.randomBytes(4).toString('hex')}`;

  if (apiUrls.length < 2) {
    return {
      executed: false,
      passed: false,
      sharedEventId,
      instancesTested: apiUrls,
      totalConcurrentRequests: 0,
      created201Count: 0,
      duplicate200Count: 0,
      uniqueAuditIdsReturned: [],
      crossInstanceReadPassed: false,
      crossInstanceReplayPassed: false,
      committedDbRows: null,
      detail: 'Requires at least 2 independent API URLs to verify cross-instance coordination.',
    };
  }

  const { payload } = makeIngestPayload(sharedEventId, 3);
  const requestsPerInstance = 10;
  const targets = apiUrls.flatMap((url) => Array.from({ length: requestsPerInstance }, () => url));

  const responses = await Promise.all(
    targets.map(async (url) => {
      const res = await fetch(`${url}/api/audits/ingest`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(timeoutMs),
      });
      const body = (await res.json()) as {
        idempotentReplay?: boolean;
        audit?: { id: string; evidenceHash: string };
      };
      return {
        url,
        status: res.status,
        idempotentReplay: Boolean(body.idempotentReplay),
        auditId: body.audit?.id,
        evidenceHash: body.audit?.evidenceHash,
      };
    }),
  );

  const created = responses.filter((r) => r.status === 201 && !r.idempotentReplay);
  const duplicates = responses.filter((r) => r.status === 200 && r.idempotentReplay);
  const uniqueAuditIds = Array.from(
    new Set(responses.map((r) => r.auditId).filter((id): id is string => Boolean(id))),
  );
  const committedAuditId = uniqueAuditIds[0];

  let crossInstanceReadPassed = false;
  let crossInstanceReplayPassed = false;
  if (committedAuditId) {
    const readerUrls = apiUrls.slice(1);
    const readChecks = await Promise.all(
      readerUrls.map((readerUrl) =>
        fetch(`${readerUrl}/api/audits/${committedAuditId}`, {
          signal: AbortSignal.timeout(timeoutMs),
        }).then((r) => r.ok),
      ),
    );
    crossInstanceReadPassed = readChecks.every(Boolean);

    const replayChecks = await Promise.all(
      readerUrls.map(async (readerUrl) => {
        const replayRes = await fetch(`${readerUrl}/api/audits/${committedAuditId}/replay`, {
          method: 'POST',
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (!replayRes.ok) return false;
        const replayBody = (await replayRes.json()) as { replay?: { deterministicMatch: boolean } };
        return replayBody.replay?.deterministicMatch === true;
      }),
    );
    crossInstanceReplayPassed = replayChecks.every(Boolean);
  }

  const countRes = await pool.query<{ count: string }>(
    'SELECT COUNT(*) AS count FROM audit_records WHERE event_id = $1',
    [sharedEventId],
  );
  const committedDbRows = Number(countRes.rows[0]?.count ?? 0);

  const passed =
    created.length === 1 &&
    duplicates.length === targets.length - 1 &&
    uniqueAuditIds.length === 1 &&
    crossInstanceReadPassed &&
    crossInstanceReplayPassed &&
    committedDbRows === 1;

  return {
    executed: true,
    passed,
    sharedEventId,
    instancesTested: apiUrls,
    totalConcurrentRequests: targets.length,
    created201Count: created.length,
    duplicate200Count: duplicates.length,
    uniqueAuditIdsReturned: uniqueAuditIds,
    crossInstanceReadPassed,
    crossInstanceReplayPassed,
    committedDbRows,
    detail: passed
      ? `Verified ${targets.length} concurrent requests across ${apiUrls.length} API instances committed 1 PostgreSQL row (${committedAuditId}) with cross-instance read & replay match.`
      : `Cross-instance check failed: 201s=${created.length}, 200s=${duplicates.length}, uniqueAuditIds=${uniqueAuditIds.length}, dbRows=${committedDbRows}.`,
  };
}

export interface DbVerificationSnapshot {
  committedRowsByEvent: Map<string, string>;
  duplicateRowCountViolations: number;
  evidenceHashCheckedCount: number;
  evidenceHashMismatches: number;
  policyTraceabilityMismatches: number;
  rejectedEventsPersistedCount: number;
}

export function evaluateCorrectnessFromOutcomes(params: {
  outcomes: HttpAttemptResult[];
  snapshot: DbVerificationSnapshot;
}): CorrectnessCheckResult {
  const { outcomes, snapshot } = params;
  const details: string[] = [];

  const acceptedEventToAuditIds = new Map<string, Set<string>>();
  let unexpected500Count = 0;
  let unexpectedValidFailures = 0;
  let unexpectedMalformedOutcomes = 0;

  for (const outcome of outcomes) {
    if (outcome.status >= 500) {
      unexpected500Count++;
    }
    if (outcome.kind === 'malformed') {
      if (outcome.status !== 400) {
        unexpectedMalformedOutcomes++;
      }
      continue;
    }
    if (outcome.status === 200 || outcome.status === 201) {
      if (!acceptedEventToAuditIds.has(outcome.eventId)) {
        acceptedEventToAuditIds.set(outcome.eventId, new Set());
      }
      if (outcome.auditId) {
        acceptedEventToAuditIds.get(outcome.eventId)!.add(outcome.auditId);
      }
    } else {
      unexpectedValidFailures++;
    }
  }

  let duplicateAuditIdMismatches = 0;
  let silentlyLostAcceptedCount = 0;

  for (const [eventId, returnedIds] of acceptedEventToAuditIds.entries()) {
    const dbAuditId = snapshot.committedRowsByEvent.get(eventId);
    if (!dbAuditId) {
      silentlyLostAcceptedCount++;
      continue;
    }
    if (returnedIds.size !== 1 || !returnedIds.has(dbAuditId)) {
      duplicateAuditIdMismatches++;
    }
  }

  const expectedUniqueAcceptedEvents = acceptedEventToAuditIds.size;
  const committedUniqueEventsInDb = snapshot.committedRowsByEvent.size;
  const extraRowsCreatedByDuplicates = Math.max(
    0,
    committedUniqueEventsInDb - expectedUniqueAcceptedEvents,
  );

  if (snapshot.duplicateRowCountViolations > 0) {
    details.push(`${snapshot.duplicateRowCountViolations} event_id(s) had != 1 row in audit_records.`);
  }
  if (duplicateAuditIdMismatches > 0) {
    details.push(`${duplicateAuditIdMismatches} duplicate/accepted event_id(s) returned inconsistent audit IDs.`);
  }
  if (extraRowsCreatedByDuplicates > 0) {
    details.push(`Found ${extraRowsCreatedByDuplicates} extra committed row(s) beyond accepted unique events.`);
  }
  if (snapshot.evidenceHashMismatches > 0) {
    details.push(`${snapshot.evidenceHashMismatches} record(s) failed SHA-256 evidence hash verification.`);
  }
  if (snapshot.policyTraceabilityMismatches > 0) {
    details.push(`${snapshot.policyTraceabilityMismatches} record(s) failed policy_hash traceability join.`);
  }
  if (snapshot.rejectedEventsPersistedCount > 0) {
    details.push(`${snapshot.rejectedEventsPersistedCount} HTTP-400 rejected input(s) persisted into audit_records.`);
  }
  if (unexpected500Count > 0) {
    details.push(`Observed ${unexpected500Count} unexpected HTTP 5xx response(s).`);
  }
  if (unexpectedValidFailures > 0) {
    details.push(`Observed ${unexpectedValidFailures} failed/timed-out valid event request(s) (non-200/201).`);
  }
  if (unexpectedMalformedOutcomes > 0) {
    details.push(`Observed ${unexpectedMalformedOutcomes} malformed control request(s) that did not return HTTP 400.`);
  }
  if (silentlyLostAcceptedCount > 0) {
    details.push(`${silentlyLostAcceptedCount} HTTP-accepted event_id(s) were missing from PostgreSQL.`);
  }

  const passed =
    snapshot.duplicateRowCountViolations === 0 &&
    duplicateAuditIdMismatches === 0 &&
    extraRowsCreatedByDuplicates === 0 &&
    snapshot.evidenceHashMismatches === 0 &&
    snapshot.policyTraceabilityMismatches === 0 &&
    snapshot.rejectedEventsPersistedCount === 0 &&
    unexpected500Count === 0 &&
    unexpectedValidFailures === 0 &&
    unexpectedMalformedOutcomes === 0 &&
    silentlyLostAcceptedCount === 0 &&
    committedUniqueEventsInDb === expectedUniqueAcceptedEvents;

  if (passed) {
    details.push(
      `All ${committedUniqueEventsInDb} accepted unique events verified 1:1 in PostgreSQL with ${snapshot.evidenceHashCheckedCount} evidence hashes & policy traceability intact.`,
    );
  }

  return {
    passed,
    checkedAt: new Date().toISOString(),
    databaseVerified: true,
    expectedUniqueAcceptedEvents,
    committedUniqueEventsInDb,
    duplicateEventRowViolations: snapshot.duplicateRowCountViolations,
    duplicateAuditIdMismatches,
    extraRowsCreatedByDuplicates,
    evidenceHashCheckedCount: snapshot.evidenceHashCheckedCount,
    evidenceHashMismatches: snapshot.evidenceHashMismatches,
    policyTraceabilityMismatches: snapshot.policyTraceabilityMismatches,
    rejectedEventsPersistedCount: snapshot.rejectedEventsPersistedCount,
    unexpected500Count,
    unexpectedValidFailures,
    unexpectedMalformedOutcomes,
    silentlyLostAcceptedCount,
    details,
  };
}

function escapeLikePattern(prefix: string): string {
  return `${prefix.replace(/[\\%_]/g, '\\$&')}-%`;
}

export async function verifyDatabaseCorrectness(params: {
  pool: Pool;
  runId: string;
  outcomes: HttpAttemptResult[];
}): Promise<CorrectnessCheckResult> {
  const { pool, runId, outcomes } = params;
  const runPrefixPattern = escapeLikePattern(runId);

  const [rowsRes, dupRes, policyRes, policiesTableRes] = await Promise.all([
    pool.query<{ id: string; event_id: string }>(
      "SELECT id, event_id FROM audit_records WHERE event_id LIKE $1 ESCAPE '\\'",
      [runPrefixPattern],
    ),
    pool.query<{ event_id: string; cnt: number }>(
      "SELECT event_id, COUNT(*)::int AS cnt FROM audit_records WHERE event_id LIKE $1 ESCAPE '\\' GROUP BY event_id HAVING COUNT(*) != 1",
      [runPrefixPattern],
    ),
    pool.query<{ count: string }>(
      `SELECT COUNT(*) AS count
       FROM audit_records a
       LEFT JOIN policy_versions p ON p.version = a.policy_version
       WHERE a.event_id LIKE $1 ESCAPE '\\' AND (p.version IS NULL OR a.policy_hash <> p.config_hash)`,
      [runPrefixPattern],
    ),
    pool.query<{ version: string; rules_json: string; config_hash: string }>(
      'SELECT version, rules_json, config_hash FROM policy_versions',
    ),
  ]);

  const committedRowsByEvent = new Map<string, string>();
  for (const row of rowsRes.rows) {
    committedRowsByEvent.set(row.event_id, row.id);
  }

  const rejectedIds = Array.from(
    new Set(outcomes.filter((o) => o.kind === 'malformed').map((o) => o.eventId)),
  );
  let rejectedEventsPersistedCount = 0;
  if (rejectedIds.length > 0) {
    const rejRes = await pool.query<{ count: string }>(
      'SELECT COUNT(*) AS count FROM audit_records WHERE event_id = ANY($1::text[])',
      [rejectedIds],
    );
    rejectedEventsPersistedCount = Number(rejRes.rows[0]?.count ?? 0);
  }

  const policyMap = new Map<string, { rules: PolicyRuleConfig[]; configHash: string }>();
  for (const p of policiesTableRes.rows) {
    policyMap.set(p.version, {
      rules: JSON.parse(p.rules_json) as PolicyRuleConfig[],
      configHash: p.config_hash,
    });
  }

  // Verify SHA-256 transcript & evidence hashes directly from DB rows (bounded sample up to 1,000 rows for large runs)
  const sampleRes = await pool.query<{
    event_id: string;
    conversation_id: string;
    transcript_json: string;
    transcript_hash: string;
    policy_version: string;
    policy_hash: string;
    evidence_hash: string;
  }>(
    `SELECT event_id, conversation_id, transcript_json, transcript_hash, policy_version, policy_hash, evidence_hash
     FROM audit_records
     WHERE event_id LIKE $1 ESCAPE '\\'
     ORDER BY created_at DESC
     LIMIT 1000`,
    [runPrefixPattern],
  );

  let evidenceHashMismatches = 0;
  for (const row of sampleRes.rows) {
    const policy = policyMap.get(row.policy_version);
    if (!policy) {
      evidenceHashMismatches++;
      continue;
    }
    const turns = JSON.parse(row.transcript_json) as TranscriptTurn[];
    const expectedTranscriptHash = computeTranscriptHash(turns);
    const violations = evaluateTranscriptDeterministically(turns, policy.rules);
    const expectedEvidenceHash = computeEvidenceHash({
      eventId: row.event_id,
      conversationId: row.conversation_id,
      transcriptHash: expectedTranscriptHash,
      policyVersion: row.policy_version,
      policyHash: policy.configHash,
      violations,
    });
    if (
      row.transcript_hash !== expectedTranscriptHash ||
      row.evidence_hash !== expectedEvidenceHash
    ) {
      evidenceHashMismatches++;
    }
  }

  return evaluateCorrectnessFromOutcomes({
    outcomes,
    snapshot: {
      committedRowsByEvent,
      duplicateRowCountViolations: dupRes.rows.length,
      evidenceHashCheckedCount: sampleRes.rows.length,
      evidenceHashMismatches,
      policyTraceabilityMismatches: Number(policyRes.rows[0]?.count ?? 0),
      rejectedEventsPersistedCount,
    },
  });
}

export async function collectPostgresPoolStats(
  pool: Pool,
): Promise<BenchmarkMetrics['databasePoolStats']> {
  try {
    const res = await pool.query<{ state: string | null; cnt: number }>(`
      SELECT state, COUNT(*)::int AS cnt
      FROM pg_stat_activity
      WHERE datname = current_database()
      GROUP BY state
    `);
    let activeConnections = 0;
    let idleConnections = 0;
    let totalConnectionsForDb = 0;
    for (const row of res.rows) {
      totalConnectionsForDb += row.cnt;
      if (row.state === 'active') activeConnections += row.cnt;
      if (row.state === 'idle') idleConnections += row.cnt;
    }
    return {
      source: 'pg_stat_activity',
      activeConnections,
      idleConnections,
      totalConnectionsForDb,
      apiInternalPoolStats: 'UNAVAILABLE_NO_INTERNAL_METRICS_ENDPOINT',
    };
  } catch {
    return 'UNAVAILABLE';
  }
}
