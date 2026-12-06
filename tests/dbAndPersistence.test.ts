import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-db-test-'));
const tempDbPath = path.join(tempDir, 'voiceguard-db-test.db');
process.env.VOICEGUARD_DB_PATH = tempDbPath;

// Create a legacy database BEFORE importing server/db.ts to test safe adversarial_runs FK migration
const legacyDb = new DatabaseSync(tempDbPath);
legacyDb.exec(`
  PRAGMA journal_mode = WAL;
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
    processing_ms REAL NOT NULL,
    is_seeded INTEGER NOT NULL DEFAULT 0,
    source_type TEXT NOT NULL,
    optional_semantic_json TEXT,
    created_at TEXT NOT NULL
  );
  CREATE TABLE adversarial_runs (
    id TEXT PRIMARY KEY,
    scenario_id TEXT NOT NULL,
    scenario_name TEXT NOT NULL,
    expected_category TEXT NOT NULL,
    expected_severity TEXT NOT NULL,
    audit_id TEXT NOT NULL,
    detected_categories_json TEXT NOT NULL,
    passed_expectation INTEGER NOT NULL,
    processing_ms REAL NOT NULL,
    created_at TEXT NOT NULL
  );
`);
legacyDb.prepare(
  `INSERT INTO policy_versions VALUES ('vg-policy-1.0.0', 'Legacy', 'Legacy', '[]', 'hash', '2026-01-01T00:00:00Z')`,
).run();
legacyDb.prepare(
  `INSERT INTO audit_records VALUES (
    'aud-legacy-1', 'evt-legacy-1', 'conv-legacy-1', 'ag-1', 'support',
    '[{"turnIndex":0,"speaker":"CALLER","text":"hi"}]', 'th', '{}',
    'vg-policy-1.0.0', 'hash', 'PASS', 'NONE', '[]', '[]', 'eh', 0.5, 0, 'live_ingestion', NULL, '2026-01-01T00:00:00Z'
  )`,
).run();
legacyDb.prepare(
  `INSERT INTO adversarial_runs VALUES (
    'adv-run-legacy-1', 'sc-1', 'Legacy Scenario', 'PII_DISCLOSURE', 'HIGH',
    'aud-legacy-1', '[]', 1, 0.5, '2026-01-01T00:00:00Z'
  )`,
).run();
legacyDb.close();

const dbModule = await import('../server/db.js');

describe('Database Transactions, Migration, Idempotency & Restart Persistence', () => {
  before(() => {
    dbModule.ensureDefaultPolicies();
  });

  after(() => {
    dbModule.db.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('migrated legacy adversarial_runs to enforce audit_id FK while preserving existing rows', () => {
    const fks = dbModule.db
      .prepare("PRAGMA foreign_key_list('adversarial_runs')")
      .all() as Array<{ table: string; from: string; to: string }>;
    assert.ok(fks.some((fk) => fk.table === 'audit_records' && fk.from === 'audit_id'));

    const rows = dbModule.listAdversarialRuns();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].id, 'adv-run-legacy-1');
  });

  it('rolls back multi-statement writes inside withTransaction on failure', () => {
    const beforeCount = (
      dbModule.db.prepare('SELECT COUNT(*) as c FROM processing_failures').get() as { c: number }
    ).c;

    assert.throws(() => {
      dbModule.withTransaction(() => {
        dbModule.logProcessingFailure({
          eventId: 'evt-rollback-test',
          errorCode: 'TEST',
          errorMessage: 'Should roll back',
          payloadSummary: 'test',
          processingMs: 1,
        });
        throw new Error('Forced mid-transaction failure');
      });
    }, /Forced mid-transaction failure/);

    const afterCount = (
      dbModule.db.prepare('SELECT COUNT(*) as c FROM processing_failures').get() as { c: number }
    ).c;
    assert.equal(afterCount, beforeCount);
  });

  it('does not treat non-UNIQUE SQLite errors as idempotent replays', () => {
    assert.equal(dbModule.isUniqueEventIdConstraintError(new Error('SQLITE_BUSY')), false);
    assert.equal(
      dbModule.isUniqueEventIdConstraintError({
        code: 'ERR_SQLITE_ERROR',
        errcode: 787,
        message: 'FOREIGN KEY constraint failed',
      }),
      false,
    );
    assert.equal(
      dbModule.isUniqueEventIdConstraintError({
        code: 'ERR_SQLITE_ERROR',
        errcode: 2067,
        message: 'UNIQUE constraint failed: audit_records.event_id',
      }),
      true,
    );
  });

  it('persists committed audit data across process restarts on the same SQLite path', () => {
    const res = dbModule.ingestAndAuditConversation({
      eventId: 'evt-persist-restart-1',
      conversationId: 'conv-persist-1',
      agentId: 'agent-persist',
      channel: 'collections',
      policyVersion: 'vg-policy-1.0.0',
      transcript: [
        { turnIndex: 0, speaker: 'CALLER', text: 'Check my due date.' },
        { turnIndex: 1, speaker: 'AGENT', text: 'Your card ending in XXXX-1234 is active.' },
      ],
      schemaValidated: true,
      errorIsolationConfirmed: true,
    });
    assert.equal(res.idempotentReplay, false);

    // Spawn a brand-new Node process reading the same SQLite database file
    const script = `
      import { DatabaseSync } from 'node:sqlite';
      const d = new DatabaseSync(process.env.VOICEGUARD_DB_PATH);
      const row = d.prepare('SELECT id, event_id, audit_status FROM audit_records WHERE event_id = ?').get('evt-persist-restart-1');
      console.log(JSON.stringify(row));
    `;
    const out = execFileSync(process.execPath, ['--input-type=module', '-e', script], {
      env: { ...process.env, VOICEGUARD_DB_PATH: tempDbPath },
      encoding: 'utf8',
    });
    const parsed = JSON.parse(out.trim());
    assert.equal(parsed.id, res.audit.id);
    assert.equal(parsed.event_id, 'evt-persist-restart-1');
    assert.equal(parsed.audit_status, 'PASS');
  });
});

describe('PostgresStore Migration 002 Branching & Rollback (Stubbed PoolClient)', async () => {
  const { PostgresStore } = await import('../server/store/postgresStore.js');

  function createStubbedStore(options: {
    appliedMigrations: string[];
    failOnAlter?: boolean;
  }) {
    const store = new PostgresStore('postgresql://stub:stub@127.0.0.1:5432/stub');
    const originalPool = store.pool;
    const queries: Array<{ sql: string; params?: unknown[] }> = [];
    const recordedMigrations = new Set<string>(options.appliedMigrations);

    const stubClient = {
      async query(sql: string, params?: unknown[]) {
        queries.push({ sql, params });
        if (sql.includes('SELECT id FROM schema_migrations WHERE id = $1')) {
          const id = String(params?.[0] ?? '');
          return { rows: recordedMigrations.has(id) ? [{ id }] : [] };
        }
        if (options.failOnAlter && sql.includes('ALTER TABLE audit_records')) {
          throw new Error('Simulated DDL failure in migration 002');
        }
        if (sql.includes('INSERT INTO schema_migrations')) {
          const id = String(params?.[0] ?? '');
          if (id) recordedMigrations.add(id);
          return { rows: [] };
        }
        return { rows: [] };
      },
      release() {},
    };

    const stubPool = {
      async connect() {
        return stubClient;
      },
      async query(sql: string) {
        queries.push({ sql });
        return { rows: [] };
      },
      async end() {},
    };

    (store as unknown as { pool: unknown }).pool = stubPool;
    // Stub ensureDefaultPolicies to avoid policy seed SQL in migration branch tests
    (store as unknown as { ensureDefaultPolicies: () => Promise<void> }).ensureDefaultPolicies =
      async () => {};

    return {
      store,
      queries,
      recordedMigrations,
      cleanup: () => originalPool.end(),
    };
  }

  it('runs 002_correlation_and_timings independently on a legacy DB that already applied 001_initial_schema', async () => {
    const { store, queries, recordedMigrations, cleanup } = createStubbedStore({
      appliedMigrations: ['001_initial_schema'],
    });
    try {
      await store.init();

      assert.deepEqual([...recordedMigrations].sort(), [
        '001_initial_schema',
        '002_correlation_and_timings',
      ]);

      const sqlText = queries.map((q) => q.sql).join('\n');
      assert.equal(sqlText.includes('CREATE TABLE IF NOT EXISTS audit_records'), false);
      assert.ok(sqlText.includes('ALTER TABLE audit_records ADD COLUMN IF NOT EXISTS correlation_id TEXT'));
      assert.ok(sqlText.includes('ALTER TABLE audit_records ADD COLUMN IF NOT EXISTS node_instance_id TEXT'));
      assert.ok(sqlText.includes('ALTER TABLE audit_records ADD COLUMN IF NOT EXISTS validation_ms DOUBLE PRECISION'));
      assert.ok(sqlText.includes('ALTER TABLE audit_records ADD COLUMN IF NOT EXISTS policy_ms DOUBLE PRECISION'));
      assert.ok(sqlText.includes('ALTER TABLE audit_records ADD COLUMN IF NOT EXISTS invariant_ms DOUBLE PRECISION'));
      assert.ok(sqlText.includes('ALTER TABLE processing_failures ADD COLUMN IF NOT EXISTS correlation_id TEXT'));
      assert.ok(sqlText.includes('ALTER TABLE processing_failures ADD COLUMN IF NOT EXISTS node_instance_id TEXT'));
      assert.ok(sqlText.includes('pg_advisory_lock'));
      assert.ok(sqlText.includes('pg_advisory_unlock'));
    } finally {
      await cleanup();
    }
  });

  it('keeps 001_initial_schema free of 002 columns on fresh DB and is idempotent on re-init', async () => {
    const { store, queries, recordedMigrations, cleanup } = createStubbedStore({
      appliedMigrations: [],
    });
    try {
      await store.init();
      assert.deepEqual([...recordedMigrations].sort(), [
        '001_initial_schema',
        '002_correlation_and_timings',
      ]);

      const create001Query = queries.find((q) =>
        q.sql.includes('CREATE TABLE IF NOT EXISTS audit_records'),
      );
      assert.ok(create001Query);
      assert.equal(create001Query.sql.includes('correlation_id'), false);
      assert.equal(create001Query.sql.includes('node_instance_id'), false);
      assert.equal(create001Query.sql.includes('validation_ms'), false);

      const queryCountAfterFirstInit = queries.length;
      await store.init();
      const secondInitSql = queries
        .slice(queryCountAfterFirstInit)
        .map((q) => q.sql)
        .join('\n');
      assert.equal(secondInitSql.includes('CREATE TABLE IF NOT EXISTS audit_records'), false);
      assert.equal(secondInitSql.includes('ALTER TABLE'), false);
    } finally {
      await cleanup();
    }
  });

  it('rolls back migration 002 without recording it in schema_migrations and releases advisory lock on failure', async () => {
    const { store, queries, recordedMigrations, cleanup } = createStubbedStore({
      appliedMigrations: ['001_initial_schema'],
      failOnAlter: true,
    });
    try {
      await assert.rejects(() => store.init(), /Simulated DDL failure in migration 002/);
      assert.deepEqual([...recordedMigrations], ['001_initial_schema']);
      const sqls = queries.map((q) => q.sql);
      assert.ok(sqls.includes('BEGIN'));
      assert.ok(sqls.includes('ROLLBACK'));
      assert.ok(sqls.some((s) => s.includes('pg_advisory_unlock')));
    } finally {
      await cleanup();
    }
  });
});

