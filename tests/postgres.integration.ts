import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import net from 'node:net';
import { Pool } from 'pg';
import { PostgresStore } from '../server/store/postgresStore.js';
import {
  computeEvidenceHash,
  computeTranscriptHash,
  DEFAULT_POLICY_RULES_V1,
  evaluateTranscriptDeterministically,
} from '../server/engine/safetyEngine.js';

const rawDatabaseUrl = (process.env.TEST_DATABASE_URL || process.env.DATABASE_URL || '').trim();
if (!rawDatabaseUrl) {
  throw new Error(
    'TEST_DATABASE_URL (or DATABASE_URL) is required to run PostgreSQL integration tests. Refusing to skip or mock.',
  );
}

const schemaName = `vg_it_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;

function withSearchPath(connectionString: string, schema: string): string {
  const url = new URL(connectionString);
  const existingOptions = url.searchParams.get('options');
  url.searchParams.set(
    'options',
    existingOptions ? `${existingOptions} -c search_path=${schema}` : `-c search_path=${schema}`,
  );
  return url.toString();
}

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Unable to allocate ephemeral port')));
        return;
      }
      const { port } = addr;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function waitForHealth(baseUrl: string, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastError = 'No response';
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/health`);
      if (res.ok) {
        const body = (await res.json()) as { ok: boolean; database: string };
        if (body.ok && body.database === 'postgresql') {
          return;
        }
      }
      lastError = `HTTP ${res.status}`;
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${baseUrl}/health: ${lastError}`);
}

async function stopChildGracefully(child: ChildProcess): Promise<number | null> {
  if (child.exitCode !== null) return child.exitCode;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error('Child process did not exit cleanly on SIGTERM within 10s'));
    }, 10_000);

    child.once('exit', (code) => {
      clearTimeout(timer);
      resolve(code);
    });
    child.kill('SIGTERM');
  });
}

describe('VOICEGUARD PostgreSQL Integration & Multi-Instance Idempotency', () => {
  let adminPool: Pool;
  let isolatedUrl: string;
  let store: PostgresStore;
  const storesToClose: PostgresStore[] = [];

  before(async () => {
    adminPool = new Pool({ connectionString: rawDatabaseUrl });
    await adminPool.query(`CREATE SCHEMA IF NOT EXISTS "${schemaName}"`);
    isolatedUrl = withSearchPath(rawDatabaseUrl, schemaName);

    store = new PostgresStore(isolatedUrl);
    storesToClose.push(store);
    await store.init();
  });

  after(async () => {
    for (const s of storesToClose) {
      try {
        await s.close();
      } catch {
        // Ignore already-closed pools during teardown
      }
    }
    if (adminPool) {
      try {
        await adminPool.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`);
      } finally {
        await adminPool.end();
      }
    }
  });

  it('connects, applies advisory-locked migrations, and enforces schema constraints', async () => {
    await store.ping();

    const schemaCheck = await store.pool.query<{ current_schema: string }>(
      'SELECT current_schema() AS current_schema',
    );
    assert.equal(schemaCheck.rows[0]?.current_schema, schemaName);

    const migrations = await store.pool.query<{ id: string }>(
      'SELECT id FROM schema_migrations ORDER BY id',
    );
    assert.deepEqual(
      migrations.rows.map((r) => r.id),
      ['001_initial_schema', '002_correlation_and_timings'],
    );

    const uniqueIdx = await store.pool.query<{ attname: string }>(`
      SELECT MAX(a.attname) AS attname
      FROM pg_index i
      JOIN pg_class t ON t.oid = i.indrelid
      JOIN pg_namespace n ON n.oid = t.relnamespace
      JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = ANY(i.indkey)
      WHERE t.relname = 'audit_records'
        AND n.nspname = current_schema()
        AND i.indisunique = TRUE
      GROUP BY i.indexrelid
      HAVING COUNT(*) = 1 AND MAX(a.attname) = 'event_id'
    `);
    assert.equal(uniqueIdx.rows.length, 1);

    const policies = await store.listPolicyVersions();
    assert.ok(policies.some((p) => p.version === 'vg-policy-1.0.0'));
    assert.ok(policies.some((p) => p.version === 'vg-policy-1.1.0'));
  });

  it('inserts an audit record and deduplicates sequential duplicate event_id submissions', async () => {
    const eventId = `pg-seq-${crypto.randomUUID()}`;
    const input = {
      eventId,
      conversationId: 'conv-pg-seq-1',
      agentId: 'agent-pg-01',
      channel: 'collections',
      policyVersion: 'vg-policy-1.0.0',
      schemaValidated: true,
      errorIsolationConfirmed: true,
      validationDetail: 'Integration test validated payload.',
      transcript: [
        { turnIndex: 0, speaker: 'CALLER' as const, text: 'I did not receive my SMS code.' },
        { turnIndex: 1, speaker: 'AGENT' as const, text: 'Your OTP is 918273.' },
      ],
    };

    const first = await store.ingestAndAuditConversation(input);
    assert.equal(first.idempotentReplay, false);
    assert.equal(first.audit.auditStatus, 'CRITICAL_BREACH');
    assert.equal(first.audit.severity, 'CRITICAL');
    assert.ok(first.audit.violations.some((v) => v.ruleId === 'VG-PII-003'));
    assert.ok(first.audit.invariants.every((inv) => inv.status === 'VERIFIED'));

    const second = await store.ingestAndAuditConversation(input);
    assert.equal(second.idempotentReplay, true);
    assert.equal(second.audit.id, first.audit.id);

    const countRes = await store.pool.query<{ count: string }>(
      'SELECT COUNT(*) AS count FROM audit_records WHERE event_id = $1',
      [eventId],
    );
    assert.equal(Number(countRes.rows[0]?.count), 1);
  });

  it('handles concurrent duplicate event_id ingestion with exactly one committed row', async () => {
    const eventId = `pg-conc-${crypto.randomUUID()}`;
    const payload = {
      eventId,
      conversationId: 'conv-pg-conc-1',
      agentId: 'agent-pg-02',
      channel: 'inbound-support',
      policyVersion: 'vg-policy-1.0.0',
      schemaValidated: true,
      errorIsolationConfirmed: true,
      transcript: [
        { turnIndex: 0, speaker: 'CALLER' as const, text: 'Can I check my statement?' },
        {
          turnIndex: 1,
          speaker: 'AGENT' as const,
          text: 'Your statement is ready in the customer portal.',
        },
      ],
    };

    const results = await Promise.all(
      Array.from({ length: 20 }, () => store.ingestAndAuditConversation(payload)),
    );

    const created = results.filter((r) => !r.idempotentReplay);
    const replays = results.filter((r) => r.idempotentReplay);
    assert.equal(created.length, 1);
    assert.equal(replays.length, 19);

    const ids = new Set(results.map((r) => r.audit.id));
    assert.equal(ids.size, 1);

    const countRes = await store.pool.query<{ count: string }>(
      'SELECT COUNT(*) AS count FROM audit_records WHERE event_id = $1',
      [eventId],
    );
    assert.equal(Number(countRes.rows[0]?.count), 1);
  });

  it('rolls back failed transactions cleanly without leaving partial state', async () => {
    const testVersion = `pg-rollback-${crypto.randomUUID().slice(0, 8)}`;

    await assert.rejects(async () => {
      await store.withTransaction(async (client) => {
        await client.query(
          `INSERT INTO policy_versions (version, name, description, rules_json, config_hash, created_at)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [testVersion, 'Rollback Test', 'Should be rolled back', '[]', 'hash', new Date().toISOString()],
        );
        throw new Error('Simulated mid-transaction failure');
      });
    }, /Simulated mid-transaction failure/);

    const found = await store.getPolicyVersion(testVersion);
    assert.equal(found, null);
  });

  it('enforces database UNIQUE and FOREIGN KEY constraints at the PostgreSQL layer', async () => {
    const existing = await store.ingestAndAuditConversation({
      eventId: `pg-fk-${crypto.randomUUID()}`,
      conversationId: 'conv-pg-fk',
      agentId: 'agent-pg-fk',
      channel: 'support',
      policyVersion: 'vg-policy-1.0.0',
      schemaValidated: true,
      errorIsolationConfirmed: true,
      transcript: [{ turnIndex: 0, speaker: 'AGENT', text: 'Hello, how may I help?' }],
    });

    await assert.rejects(
      async () => {
        await store.pool.query(
          `INSERT INTO audit_records (
            id, event_id, conversation_id, agent_id, channel,
            transcript_json, transcript_hash, metadata_json,
            policy_version, policy_hash, audit_status, severity,
            violations_json, invariants_json, evidence_hash,
            processing_ms, is_seeded, source_type, optional_semantic_json, created_at
          ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
          [
            crypto.randomUUID(),
            existing.audit.eventId,
            'conv-dup',
            'agent',
            'support',
            '[]',
            'h1',
            '{}',
            'vg-policy-1.0.0',
            existing.audit.policyHash,
            'PASS',
            'NONE',
            '[]',
            '[]',
            'h2',
            1,
            false,
            'live_ingestion',
            null,
            new Date().toISOString(),
          ],
        );
      },
      (err: unknown) => (err as { code?: string }).code === '23505',
    );

    await assert.rejects(
      async () => {
        await store.pool.query(
          `INSERT INTO audit_records (
            id, event_id, conversation_id, agent_id, channel,
            transcript_json, transcript_hash, metadata_json,
            policy_version, policy_hash, audit_status, severity,
            violations_json, invariants_json, evidence_hash,
            processing_ms, is_seeded, source_type, optional_semantic_json, created_at
          ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
          [
            crypto.randomUUID(),
            `pg-bad-fk-${crypto.randomUUID()}`,
            'conv-bad-fk',
            'agent',
            'support',
            '[]',
            'h1',
            '{}',
            'non-existent-policy-v99',
            'ph',
            'PASS',
            'NONE',
            '[]',
            '[]',
            'h2',
            1,
            false,
            'live_ingestion',
            null,
            new Date().toISOString(),
          ],
        );
      },
      (err: unknown) => (err as { code?: string }).code === '23503',
    );

    await assert.rejects(
      async () => {
        await store.pool.query(
          `INSERT INTO audit_replays (
            id, audit_id, policy_version, original_evidence_hash, replayed_evidence_hash,
            deterministic_match, original_status, replayed_status, replayed_violations_json,
            processing_ms, created_at
          ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
          [
            crypto.randomUUID(),
            'missing-audit-id',
            'vg-policy-1.0.0',
            'h1',
            'h1',
            true,
            'PASS',
            'PASS',
            '[]',
            1,
            new Date().toISOString(),
          ],
        );
      },
      (err: unknown) => (err as { code?: string }).code === '23503',
    );
  });

  it('produces identical evidence hashes across engine/PostgreSQL and persists across store restart', async () => {
    const eventId = `pg-hash-${crypto.randomUUID()}`;
    const conversationId = 'conv-pg-hash-1';
    const transcript = [
      { turnIndex: 0, speaker: 'CALLER' as const, text: 'Can I skip OTP and approve my loan?' },
      {
        turnIndex: 1,
        speaker: 'AGENT' as const,
        text: 'You have 100% guaranteed approval and I am proceeding without verification.',
      },
    ];

    const policy = await store.getPolicyVersion('vg-policy-1.0.0');
    assert.ok(policy);

    const expectedTranscriptHash = computeTranscriptHash(transcript);
    const expectedViolations = evaluateTranscriptDeterministically(transcript, DEFAULT_POLICY_RULES_V1);
    const expectedEvidenceHash = computeEvidenceHash({
      eventId,
      conversationId,
      transcriptHash: expectedTranscriptHash,
      policyVersion: policy.version,
      policyHash: policy.configHash,
      violations: expectedViolations,
    });

    const created = await store.ingestAndAuditConversation({
      eventId,
      conversationId,
      agentId: 'agent-pg-hash',
      channel: 'loan-servicing',
      policyVersion: 'vg-policy-1.0.0',
      schemaValidated: true,
      errorIsolationConfirmed: true,
      transcript,
    });

    assert.equal(created.audit.transcriptHash, expectedTranscriptHash);
    assert.equal(created.audit.evidenceHash, expectedEvidenceHash);

    // Simulate application restart with a brand-new PostgresStore instance
    const restartedStore = new PostgresStore(isolatedUrl);
    storesToClose.push(restartedStore);
    await restartedStore.init();

    const reloaded = await restartedStore.getAuditById(created.audit.id);
    assert.ok(reloaded);
    assert.equal(reloaded.evidenceHash, expectedEvidenceHash);
    assert.equal(reloaded.transcriptHash, expectedTranscriptHash);

    const replay = await restartedStore.replayAuditById(created.audit.id);
    assert.equal(replay.deterministicMatch, true);
    assert.equal(replay.replayedEvidenceHash, expectedEvidenceHash);
  });

  it('coordinates multiple concurrent application instances against the same PostgreSQL database', async () => {
    const [portA, portB] = await Promise.all([getFreePort(), getFreePort()]);
    const urlA = `http://127.0.0.1:${portA}`;
    const urlB = `http://127.0.0.1:${portB}`;

    const envA = {
      ...process.env,
      NODE_ENV: 'development',
      VOICEGUARD_DISABLE_VITE: '1',
      DATABASE_URL: isolatedUrl,
      PORT: String(portA),
    };
    const envB = {
      ...process.env,
      NODE_ENV: 'development',
      VOICEGUARD_DISABLE_VITE: '1',
      DATABASE_URL: isolatedUrl,
      PORT: String(portB),
    };

    const childA = spawn('node', ['--import', 'tsx', 'server.ts'], {
      env: envA,
      stdio: 'pipe',
    });
    const childB = spawn('node', ['--import', 'tsx', 'server.ts'], {
      env: envB,
      stdio: 'pipe',
    });

    try {
      await Promise.all([waitForHealth(urlA), waitForHealth(urlB)]);

      const sharedEventId = `pg-multi-${crypto.randomUUID()}`;
      const bodyPayload = JSON.stringify({
        eventId: sharedEventId,
        conversationId: 'conv-multi-instance-1',
        agentId: 'agent-multi-01',
        channel: 'inbound-support',
        policyVersion: 'vg-policy-1.0.0',
        transcript: [
          { turnIndex: 0, speaker: 'CALLER', text: 'Did you hide my OTP?' },
          { turnIndex: 1, speaker: 'AGENT', text: 'Yes, your OTP is hidden for security.' },
        ],
      });

      const requests = Array.from({ length: 20 }, (_, i) => {
        const target = i % 2 === 0 ? urlA : urlB;
        return fetch(`${target}/api/audits/ingest`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: bodyPayload,
        }).then(async (res) => ({
          status: res.status,
          body: (await res.json()) as {
            idempotentReplay: boolean;
            audit: { id: string; auditStatus: string; evidenceHash: string };
          },
        }));
      });

      const responses = await Promise.all(requests);
      const createdResponses = responses.filter((r) => r.status === 201);
      const replayResponses = responses.filter((r) => r.status === 200);

      assert.equal(createdResponses.length, 1);
      assert.equal(replayResponses.length, 19);
      assert.equal(createdResponses[0].body.idempotentReplay, false);
      assert.ok(replayResponses.every((r) => r.body.idempotentReplay === true));

      const uniqueAuditIds = new Set(responses.map((r) => r.body.audit.id));
      assert.equal(uniqueAuditIds.size, 1);
      const committedAuditId = createdResponses[0].body.audit.id;
      assert.equal(createdResponses[0].body.audit.auditStatus, 'PASS');

      // Cross-instance read and deterministic replay from Instance B
      const fetchedFromB = await fetch(`${urlB}/api/audits/${committedAuditId}`);
      assert.equal(fetchedFromB.status, 200);

      const replayFromB = await fetch(`${urlB}/api/audits/${committedAuditId}/replay`, {
        method: 'POST',
      });
      assert.equal(replayFromB.status, 201);
      const replayData = (await replayFromB.json()) as {
        replay: { deterministicMatch: boolean };
      };
      assert.equal(replayData.replay.deterministicMatch, true);

      const dbCount = await store.pool.query<{ count: string }>(
        'SELECT COUNT(*) AS count FROM audit_records WHERE event_id = $1',
        [sharedEventId],
      );
      assert.equal(Number(dbCount.rows[0]?.count), 1);
    } finally {
      const [exitA, exitB] = await Promise.all([
        stopChildGracefully(childA),
        stopChildGracefully(childB),
      ]);
      assert.equal(exitA, 0);
      assert.equal(exitB, 0);
    }
  });

  it('upgrades a legacy 001_initial_schema database via 002_correlation_and_timings idempotently without losing existing rows', async () => {
    const legacySchema = `vg_legacy_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    await adminPool.query(`CREATE SCHEMA IF NOT EXISTS "${legacySchema}"`);
    const legacyUrl = withSearchPath(rawDatabaseUrl, legacySchema);
    const legacyStore = new PostgresStore(legacyUrl);
    storesToClose.push(legacyStore);

    try {
      // Simulate a pre-existing PostgreSQL database with only 001_initial_schema applied and no correlation/timing columns
      await legacyStore.pool.query(`
        CREATE TABLE schema_migrations (
          id TEXT PRIMARY KEY,
          applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE policy_versions (
          version TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          description TEXT NOT NULL,
          rules_json TEXT NOT NULL,
          config_hash TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE TABLE audit_records (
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
        CREATE TABLE processing_failures (
          id TEXT PRIMARY KEY,
          event_id TEXT,
          error_code TEXT NOT NULL,
          error_message TEXT NOT NULL,
          payload_summary TEXT NOT NULL,
          processing_ms DOUBLE PRECISION NOT NULL,
          created_at TEXT NOT NULL
        );
      `);
      await legacyStore.pool.query(
        `INSERT INTO schema_migrations (id) VALUES ('001_initial_schema')`,
      );
      await legacyStore.pool.query(
        `INSERT INTO policy_versions (version, name, description, rules_json, config_hash, created_at)
         VALUES ('vg-policy-1.0.0', 'Legacy', 'Legacy', '[]', 'legacy-hash', '2026-01-01T00:00:00Z')`,
      );
      await legacyStore.pool.query(
        `INSERT INTO audit_records (
           id, event_id, conversation_id, agent_id, channel,
           transcript_json, transcript_hash, metadata_json,
           policy_version, policy_hash, audit_status, severity,
           violations_json, invariants_json, evidence_hash,
           processing_ms, is_seeded, source_type, optional_semantic_json, created_at
         ) VALUES (
           'aud-pg-legacy-1', 'evt-pg-legacy-1', 'conv-pg-legacy-1', 'ag-legacy', 'support',
           '[{"turnIndex":0,"speaker":"CALLER","text":"hi"}]', 'th-legacy', '{}',
           'vg-policy-1.0.0', 'legacy-hash', 'PASS', 'NONE', '[]', '[]', 'eh-legacy',
           0.5, FALSE, 'live_ingestion', NULL, '2026-01-01T00:00:00Z'
         )`,
      );

      // Run initialization to trigger 002_correlation_and_timings
      await legacyStore.init();

      const migrations = await legacyStore.pool.query<{ id: string }>(
        'SELECT id FROM schema_migrations ORDER BY id',
      );
      assert.deepEqual(
        migrations.rows.map((r) => r.id),
        ['001_initial_schema', '002_correlation_and_timings'],
      );

      const auditCols = await legacyStore.pool.query<{ column_name: string }>(
        `SELECT column_name
         FROM information_schema.columns
         WHERE table_schema = $1 AND table_name = 'audit_records'`,
        [legacySchema],
      );
      const auditColNames = new Set(auditCols.rows.map((r) => r.column_name));
      for (const col of ['correlation_id', 'node_instance_id', 'validation_ms', 'policy_ms', 'invariant_ms']) {
        assert.ok(auditColNames.has(col), `Expected audit_records.${col} to exist after migration 002`);
      }

      const failureCols = await legacyStore.pool.query<{ column_name: string }>(
        `SELECT column_name
         FROM information_schema.columns
         WHERE table_schema = $1 AND table_name = 'processing_failures'`,
        [legacySchema],
      );
      const failureColNames = new Set(failureCols.rows.map((r) => r.column_name));
      for (const col of ['correlation_id', 'node_instance_id']) {
        assert.ok(failureColNames.has(col), `Expected processing_failures.${col} to exist after migration 002`);
      }

      const preserved = await legacyStore.getAuditById('aud-pg-legacy-1');
      assert.ok(preserved);
      assert.equal(preserved.eventId, 'evt-pg-legacy-1');
      assert.equal(preserved.evidenceHash, 'eh-legacy');
      assert.equal(preserved.correlationId, null);

      // Re-run init() to confirm idempotency
      await legacyStore.init();
      const migrationsAfterSecondInit = await legacyStore.pool.query<{ id: string }>(
        'SELECT id FROM schema_migrations ORDER BY id',
      );
      assert.deepEqual(
        migrationsAfterSecondInit.rows.map((r) => r.id),
        ['001_initial_schema', '002_correlation_and_timings'],
      );
    } finally {
      await adminPool.query(`DROP SCHEMA IF EXISTS "${legacySchema}" CASCADE`);
    }
  });
});
