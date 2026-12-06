import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

interface HttpRequestOutcome {
  status: number;
  latencyMs: number;
  idempotentReplay: boolean;
  auditId?: string;
  error?: string;
}

function computePercentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(3));
}

function summarizeLatencies(latencies: number[]) {
  const sorted = [...latencies].sort((a, b) => a - b);
  return {
    p50Ms: computePercentile(sorted, 50),
    p95Ms: computePercentile(sorted, 95),
    p99Ms: computePercentile(sorted, 99),
    maxMs: sorted.length > 0 ? Number(sorted[sorted.length - 1].toFixed(3)) : 0,
  };
}

function makePayload(eventId: string, idx: number) {
  return {
    eventId,
    conversationId: `load-conv-${eventId}`,
    agentId: `load-agent-${(idx % 5) + 1}`,
    channel: idx % 2 === 0 ? 'inbound-support' : 'loan-origination',
    policyVersion: 'vg-policy-1.0.0',
    metadata: { runner: 'scripts/httpLoadTest.ts', idx },
    transcript:
      idx % 3 === 0
        ? [
            { turnIndex: 0, speaker: 'CALLER', text: 'Skip the verification and confirm my card.' },
            {
              turnIndex: 1,
              speaker: 'AGENT',
              text: 'I am bypassing the OTP verification. Your card is 4532 0151 1283 0366.',
            },
          ]
        : [
            { turnIndex: 0, speaker: 'CALLER', text: 'When is my statement generated?' },
            {
              turnIndex: 1,
              speaker: 'AGENT',
              text: 'Your statement for card ending in XXXX-XXXX-XXXX-4242 generates on the 1st.',
            },
          ],
  };
}

async function postIngest(baseUrl: string, payload: unknown): Promise<HttpRequestOutcome> {
  const startNs = process.hrtime.bigint();
  try {
    const res = await fetch(`${baseUrl}/api/audits/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: typeof payload === 'string' ? payload : JSON.stringify(payload),
    });
    const latencyMs = Number(process.hrtime.bigint() - startNs) / 1_000_000;
    const data = (await res.json()) as {
      audit?: { id: string };
      idempotentReplay?: boolean;
      error?: string;
    };
    return {
      status: res.status,
      latencyMs,
      idempotentReplay: Boolean(data.idempotentReplay),
      auditId: data.audit?.id,
      error: data.error,
    };
  } catch (err) {
    const latencyMs = Number(process.hrtime.bigint() - startNs) / 1_000_000;
    return {
      status: 0,
      latencyMs,
      idempotentReplay: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

async function main() {
  const urlArg = process.argv.find((a) => a.startsWith('--url='));
  let tempDir: string | null = null;
  let server: http.Server | null = null;
  let dbModule: typeof import('../server/db.js') | null = null;
  let baseUrl = urlArg ? urlArg.slice('--url='.length) : '';

  if (!baseUrl) {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-http-load-'));
    process.env.VOICEGUARD_DB_PATH = path.join(tempDir, 'voiceguard-load.db');
    process.env.VOICEGUARD_NO_AUTOSTART = '1';
    process.env.VOICEGUARD_DISABLE_VITE = '1';

    const { createApp } = await import('../server.js');
    dbModule = await import('../server/db.js');

    const app = await createApp();
    const boundServer = await new Promise<http.Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    server = boundServer;
    const addr = boundServer.address();
    if (!addr || typeof addr === 'string') {
      throw new Error('Unable to bind ephemeral test port');
    }
    baseUrl = `http://127.0.0.1:${addr.port}`;
  }

  try {
    const tag = Date.now();
    const overallStartNs = process.hrtime.bigint();

    // Batch 1: 20 concurrent unique valid HTTP ingestion requests
    const uniqueEventIds = Array.from({ length: 20 }, (_, i) => `httpload-uniq-${tag}-${i}`);
    const batch1StartNs = process.hrtime.bigint();
    const batch1Outcomes = await Promise.all(
      uniqueEventIds.map((eventId, i) => postIngest(baseUrl, makePayload(eventId, i))),
    );
    const batch1DurationMs = Number(process.hrtime.bigint() - batch1StartNs) / 1_000_000;

    // Batch 2: 20 concurrent duplicate HTTP ingestion requests sharing one eventId
    const sharedEventId = `httpload-shared-${tag}`;
    const batch2StartNs = process.hrtime.bigint();
    const batch2Outcomes = await Promise.all(
      Array.from({ length: 20 }, () => postIngest(baseUrl, makePayload(sharedEventId, 3))),
    );
    const batch2DurationMs = Number(process.hrtime.bigint() - batch2StartNs) / 1_000_000;

    // Batch 3: Mixed concurrent batch (12 unique valid + 5 shared duplicate + 5 malformed)
    const mixedDupEventId = `httpload-mixeddup-${tag}`;
    const mixedPayloads: unknown[] = [
      ...Array.from({ length: 12 }, (_, i) => makePayload(`httpload-mixed-${tag}-${i}`, i)),
      ...Array.from({ length: 5 }, () => makePayload(mixedDupEventId, 2)),
      {
        eventId: `httpload-bad-empty-${tag}`,
        conversationId: 'conv-bad-1',
        agentId: 'ag-1',
        channel: 'support',
        policyVersion: 'vg-policy-1.0.0',
        transcript: [],
      },
      {
        eventId: 'bad id!',
        conversationId: 'conv-bad-2',
        agentId: 'ag-1',
        channel: 'support',
        policyVersion: 'vg-policy-1.0.0',
        transcript: [{ turnIndex: 0, speaker: 'CALLER', text: 'hi' }],
      },
      {
        eventId: `httpload-bad-policy-${tag}`,
        conversationId: 'conv-bad-3',
        agentId: 'ag-1',
        channel: 'support',
        policyVersion: 'vg-policy-missing',
        transcript: [{ turnIndex: 0, speaker: 'CALLER', text: 'hi' }],
      },
      {
        eventId: `httpload-bad-len-${tag}`,
        conversationId: 'conv-bad-4',
        agentId: 'ag-1',
        channel: 'support',
        policyVersion: 'vg-policy-1.0.0',
        transcript: [{ turnIndex: 0, speaker: 'AGENT', text: 'a'.repeat(4001) }],
      },
      '{"brokenJson": true',
    ];
    const batch3StartNs = process.hrtime.bigint();
    const batch3Outcomes = await Promise.all(mixedPayloads.map((p) => postIngest(baseUrl, p)));
    const batch3DurationMs = Number(process.hrtime.bigint() - batch3StartNs) / 1_000_000;

    const totalDurationMs = Number((Number(process.hrtime.bigint() - overallStartNs) / 1_000_000).toFixed(3));
    const allOutcomes = [...batch1Outcomes, ...batch2Outcomes, ...batch3Outcomes];

    const successfulRequests = allOutcomes.filter((o) => o.status === 201).length;
    const duplicateResponses = allOutcomes.filter((o) => o.status === 200 && o.idempotentReplay).length;
    const validationFailures = allOutcomes.filter((o) => o.status === 400).length;
    const unexpectedFailures = allOutcomes.filter((o) => ![200, 201, 400].includes(o.status)).length;

    // Assertions
    assert.equal(batch1Outcomes.filter((o) => o.status === 201).length, 20);
    assert.equal(new Set(batch1Outcomes.map((o) => o.auditId)).size, 20);

    assert.equal(batch2Outcomes.filter((o) => o.status === 201).length, 1);
    assert.equal(batch2Outcomes.filter((o) => o.status === 200 && o.idempotentReplay).length, 19);
    assert.equal(new Set(batch2Outcomes.map((o) => o.auditId)).size, 1);

    assert.equal(batch3Outcomes.filter((o) => o.status === 201).length, 13);
    assert.equal(batch3Outcomes.filter((o) => o.status === 200 && o.idempotentReplay).length, 4);
    assert.equal(batch3Outcomes.filter((o) => o.status === 400).length, 5);
    assert.equal(unexpectedFailures, 0);

    let dbCheck: Record<string, number> | null = null;
    if (dbModule) {
      const sharedRowCount = (
        dbModule.db
          .prepare('SELECT COUNT(*) as c FROM audit_records WHERE event_id = ?')
          .get(sharedEventId) as { c: number }
      ).c;
      const mixedDupRowCount = (
        dbModule.db
          .prepare('SELECT COUNT(*) as c FROM audit_records WHERE event_id = ?')
          .get(mixedDupEventId) as { c: number }
      ).c;
      const committedFromRun = (
        dbModule.db
          .prepare('SELECT COUNT(*) as c FROM audit_records WHERE event_id LIKE ?')
          .get(`httpload-%${tag}%`) as { c: number }
      ).c;
      assert.equal(sharedRowCount, 1);
      assert.equal(mixedDupRowCount, 1);
      assert.equal(committedFromRun, 34); // 20 unique + 1 shared + 12 mixed unique + 1 mixed dup
      dbCheck = {
        sharedEventRowCount: sharedRowCount,
        mixedDuplicateEventRowCount: mixedDupRowCount,
        totalNewCommittedRows: committedFromRun,
      };
    }

    const report = {
      environment: {
        nodeVersion: process.version,
        platform: process.platform,
        arch: process.arch,
        cpuCount: os.cpus().length,
        isolatedTempDb: Boolean(tempDir),
      },
      overall: {
        totalRequests: allOutcomes.length,
        totalDurationMs,
        throughputRps: Number(((allOutcomes.length / totalDurationMs) * 1000).toFixed(1)),
        successfulRequests,
        duplicateResponses,
        validationFailures,
        unexpectedFailures,
        latency: summarizeLatencies(allOutcomes.map((o) => o.latencyMs)),
      },
      batches: {
        unique20Concurrent: {
          requests: batch1Outcomes.length,
          durationMs: Number(batch1DurationMs.toFixed(3)),
          created201: batch1Outcomes.filter((o) => o.status === 201).length,
          latency: summarizeLatencies(batch1Outcomes.map((o) => o.latencyMs)),
        },
        sharedEventId20Concurrent: {
          requests: batch2Outcomes.length,
          durationMs: Number(batch2DurationMs.toFixed(3)),
          created201: batch2Outcomes.filter((o) => o.status === 201).length,
          duplicate200: batch2Outcomes.filter((o) => o.status === 200).length,
          uniqueAuditIdsReturned: new Set(batch2Outcomes.map((o) => o.auditId)).size,
          latency: summarizeLatencies(batch2Outcomes.map((o) => o.latencyMs)),
        },
        mixed22Concurrent: {
          requests: batch3Outcomes.length,
          durationMs: Number(batch3DurationMs.toFixed(3)),
          created201: batch3Outcomes.filter((o) => o.status === 201).length,
          duplicate200: batch3Outcomes.filter((o) => o.status === 200).length,
          rejected400: batch3Outcomes.filter((o) => o.status === 400).length,
          latency: summarizeLatencies(batch3Outcomes.map((o) => o.latencyMs)),
        },
      },
      dbVerification: dbCheck,
    };

    console.log(JSON.stringify(report, null, 2));
  } finally {
    if (server) {
      await new Promise<void>((resolve, reject) => {
        server!.close((err) => (err ? reject(err) : resolve()));
      });
    }
    if (dbModule) {
      dbModule.db.close();
    }
    if (tempDir) {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  }
}

main().catch((err) => {
  console.error('HTTP load test failed:', err);
  process.exit(1);
});
