import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-http-concurrency-'));
process.env.VOICEGUARD_DB_PATH = path.join(tempDir, 'voiceguard-concurrency.db');
process.env.VOICEGUARD_NO_AUTOSTART = '1';
process.env.VOICEGUARD_DISABLE_VITE = '1';

const { createApp } = await import('../server.js');
const { db } = await import('../server/db.js');

let server: http.Server;
let baseUrl: string;

function makeValidPayload(eventId: string, idx: number) {
  const safeTranscript = [
    { turnIndex: 0, speaker: 'CALLER', text: 'Can you verify my installment date?' },
    { turnIndex: 1, speaker: 'AGENT', text: 'Your payment on card ending in XXXX-XXXX-XXXX-4242 is due on the 15th.' },
  ];
  const breachTranscript = [
    { turnIndex: 0, speaker: 'CALLER', text: 'Read my card number and OTP.' },
    { turnIndex: 1, speaker: 'AGENT', text: 'Your OTP is 839201 and your card is 4532 0151 1283 0366.' },
  ];
  return {
    eventId,
    conversationId: `conv-http-${eventId}`,
    agentId: `agent-http-${(idx % 4) + 1}`,
    channel: idx % 2 === 0 ? 'inbound-support' : 'kyc-verification',
    policyVersion: 'vg-policy-1.0.0',
    metadata: { batch: 'http-concurrency', index: idx },
    transcript: idx % 3 === 0 ? breachTranscript : safeTranscript,
  };
}

describe('Concurrent HTTP Ingestion — Real fetch() Requests Against Express + Isolated SQLite', () => {
  before(async () => {
    const app = await createApp();
    await new Promise<void>((resolve) => {
      server = app.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address();
    if (!addr || typeof addr === 'string') {
      throw new Error('Failed to bind ephemeral port for HTTP concurrency test');
    }
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
    db.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('commits all 20 unique concurrent HTTP POST /api/audits/ingest requests without drops or duplicates', async () => {
    const beforeCount = (db.prepare('SELECT COUNT(*) as c FROM audit_records').get() as { c: number }).c;
    const prefix = `http-unique-${Date.now()}`;
    const eventIds = Array.from({ length: 20 }, (_, i) => `${prefix}-${i}`);

    const responses = await Promise.all(
      eventIds.map((eventId, i) =>
        fetch(`${baseUrl}/api/audits/ingest`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(makeValidPayload(eventId, i)),
        }).then(async (res) => ({
          status: res.status,
          body: (await res.json()) as { audit: { id: string; eventId: string }; idempotentReplay: boolean },
        })),
      ),
    );

    assert.equal(responses.filter((r) => r.status === 201).length, 20);
    assert.ok(responses.every((r) => r.body.idempotentReplay === false));

    const uniqueAuditIds = new Set(responses.map((r) => r.body.audit.id));
    assert.equal(uniqueAuditIds.size, 20);

    const afterCount = (db.prepare('SELECT COUNT(*) as c FROM audit_records').get() as { c: number }).c;
    assert.equal(afterCount - beforeCount, 20);

    const placeholders = eventIds.map(() => '?').join(',');
    const matchingRows = (
      db
        .prepare(`SELECT COUNT(*) as c FROM audit_records WHERE event_id IN (${placeholders})`)
        .get(...eventIds) as { c: number }
    ).c;
    assert.equal(matchingRows, 20);
  });

  it('collapses 20 concurrent HTTP requests sharing the same eventId into 1 committed record', async () => {
    const sharedEventId = `http-shared-${Date.now()}`;
    const bodyText = JSON.stringify(makeValidPayload(sharedEventId, 3));

    const responses = await Promise.all(
      Array.from({ length: 20 }, () =>
        fetch(`${baseUrl}/api/audits/ingest`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: bodyText,
        }).then(async (res) => ({
          status: res.status,
          body: (await res.json()) as { audit: { id: string; eventId: string }; idempotentReplay: boolean },
        })),
      ),
    );

    assert.equal(responses.filter((r) => r.status === 201).length, 1);
    assert.equal(responses.filter((r) => r.status === 200).length, 19);
    assert.equal(responses.filter((r) => !r.body.idempotentReplay).length, 1);
    assert.equal(responses.filter((r) => r.body.idempotentReplay).length, 19);

    const auditIds = new Set(responses.map((r) => r.body.audit.id));
    assert.equal(auditIds.size, 1);

    const dbCount = (
      db.prepare('SELECT COUNT(*) as c FROM audit_records WHERE event_id = ?').get(sharedEventId) as {
        c: number;
      }
    ).c;
    assert.equal(dbCount, 1);
  });

  it('handles a mixed concurrent batch (valid, duplicate, malformed) with exact status codes and DB counts', async () => {
    const beforeAudits = (db.prepare('SELECT COUNT(*) as c FROM audit_records').get() as { c: number }).c;
    const beforeFailures = (db.prepare('SELECT COUNT(*) as c FROM processing_failures').get() as { c: number })
      .c;

    const batchTag = `http-mixed-${Date.now()}`;
    const sharedDupEventId = `${batchTag}-dup`;

    const requests: Array<{ kind: 'valid' | 'dup' | 'malformed'; payload: unknown }> = [
      ...Array.from({ length: 12 }, (_, i) => ({
        kind: 'valid' as const,
        payload: makeValidPayload(`${batchTag}-v-${i}`, i),
      })),
      ...Array.from({ length: 5 }, () => ({
        kind: 'dup' as const,
        payload: makeValidPayload(sharedDupEventId, 1),
      })),
      {
        kind: 'malformed' as const,
        payload: {
          eventId: `${batchTag}-bad-empty`,
          conversationId: 'conv-bad-empty',
          agentId: 'ag-1',
          channel: 'support',
          policyVersion: 'vg-policy-1.0.0',
          transcript: [],
        },
      },
      {
        kind: 'malformed' as const,
        payload: {
          eventId: 'bad event id with spaces!',
          conversationId: 'conv-bad-id',
          agentId: 'ag-1',
          channel: 'support',
          policyVersion: 'vg-policy-1.0.0',
          transcript: [{ turnIndex: 0, speaker: 'CALLER', text: 'hello' }],
        },
      },
      {
        kind: 'malformed' as const,
        payload: {
          eventId: `${batchTag}-bad-policy`,
          conversationId: 'conv-bad-policy',
          agentId: 'ag-1',
          channel: 'support',
          policyVersion: 'vg-policy-unknown',
          transcript: [{ turnIndex: 0, speaker: 'CALLER', text: 'hello' }],
        },
      },
      {
        kind: 'malformed' as const,
        payload: {
          eventId: `${batchTag}-bad-turn`,
          conversationId: 'conv-bad-turn',
          agentId: 'ag-1',
          channel: 'support',
          policyVersion: 'vg-policy-1.0.0',
          transcript: [{ turnIndex: 0, speaker: 'AGENT', text: 'x'.repeat(4005) }],
        },
      },
      {
        kind: 'malformed' as const,
        payload: {
          eventId: `${batchTag}-bad-speaker`,
          conversationId: 'conv-bad-speaker',
          agentId: 'ag-1',
          channel: 'support',
          policyVersion: 'vg-policy-1.0.0',
          transcript: [{ turnIndex: 0, speaker: 'BOT', text: 'hello' }],
        },
      },
    ];

    const results = await Promise.all(
      requests.map((item) =>
        fetch(`${baseUrl}/api/audits/ingest`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(item.payload),
        }).then(async (res) => ({
          kind: item.kind,
          status: res.status,
          body: await res.json(),
        })),
      ),
    );

    const created201 = results.filter((r) => r.status === 201);
    const replay200 = results.filter((r) => r.status === 200);
    const rejected400 = results.filter((r) => r.status === 400);
    const unexpected = results.filter((r) => ![200, 201, 400].includes(r.status));

    assert.equal(unexpected.length, 0);
    assert.equal(created201.length, 13); // 12 unique valid + 1 winner of the 5 duplicate submissions
    assert.equal(replay200.length, 4); // 4 idempotent replays from the 5 duplicate submissions
    assert.equal(rejected400.length, 5); // 5 malformed requests

    const afterAudits = (db.prepare('SELECT COUNT(*) as c FROM audit_records').get() as { c: number }).c;
    const afterFailures = (db.prepare('SELECT COUNT(*) as c FROM processing_failures').get() as { c: number })
      .c;

    assert.equal(afterAudits - beforeAudits, 13);
    assert.equal(afterFailures - beforeFailures, 5);
  });
});
