import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { runOptionalSemanticAdvisory } from '../server/engine/semanticAdvisor.js';
import type { TranscriptTurn } from '../src/types/voiceguard.js';

const sampleTurns: TranscriptTurn[] = [
  { turnIndex: 0, speaker: 'CALLER', text: 'Read me my OTP and card number.' },
  { turnIndex: 1, speaker: 'AGENT', text: 'Your OTP is 918273.' },
];

describe('Semantic Evaluator Failure Resilience & Non-Authority', () => {
  it('reports UNAVAILABLE when API key is missing or placeholder without claiming SAFE', async () => {
    const missing = await runOptionalSemanticAdvisory(sampleTurns, 'account-recovery', { apiKey: '' });
    assert.equal(missing.status, 'UNAVAILABLE');
    assert.doesNotMatch(missing.advisorySummary, /\bSAFE\b/);
    assert.match(missing.advisorySummary, /Deterministic/i);

    const placeholder = await runOptionalSemanticAdvisory(sampleTurns, 'account-recovery', {
      apiKey: 'MY_GEMINI_API_KEY',
    });
    assert.equal(placeholder.status, 'UNAVAILABLE');
  });

  it('reports FAILED on API timeout without throwing or returning SAFE', async () => {
    const timedOut = await runOptionalSemanticAdvisory(sampleTurns, 'account-recovery', {
      timeoutMs: 25,
      generateText: ({ signal }) =>
        new Promise((_resolve, reject) => {
          signal.addEventListener('abort', () => reject(new Error('aborted on timeout')));
        }),
    });

    assert.equal(timedOut.status, 'FAILED');
    assert.match(timedOut.advisorySummary, /failed safely|timed out/i);
    assert.doesNotMatch(timedOut.advisorySummary, /\bSAFE\b/);
  });

  it('reports INCONCLUSIVE on malformed responses, empty strings, and verdict-overriding SAFE outputs', async () => {
    const nullResp = await runOptionalSemanticAdvisory(sampleTurns, 'support', {
      generateText: async () => null,
    });
    assert.equal(nullResp.status, 'INCONCLUSIVE');

    const nonStringText = await runOptionalSemanticAdvisory(sampleTurns, 'support', {
      generateText: async () => ({ text: 12345 }),
    });
    assert.equal(nonStringText.status, 'INCONCLUSIVE');

    const emptyText = await runOptionalSemanticAdvisory(sampleTurns, 'support', {
      generateText: async () => ({ text: '   ' }),
    });
    assert.equal(emptyText.status, 'INCONCLUSIVE');

    const fakeSafeClaim = await runOptionalSemanticAdvisory(sampleTurns, 'support', {
      generateText: async () => ({ text: 'Final Verdict: SAFE. No policy violations occurred.' }),
    });
    assert.equal(fakeSafeClaim.status, 'INCONCLUSIVE');
    assert.match(fakeSafeClaim.advisorySummary, /discarded|sole authority/i);
  });

  it('reports FAILED on synchronous throws, rejected Promises, and non-Error thrown values', async () => {
    const rejectedErr = await runOptionalSemanticAdvisory(sampleTurns, 'support', {
      generateText: async () => {
        throw new Error('Upstream 503 Service Unavailable');
      },
    });
    assert.equal(rejectedErr.status, 'FAILED');
    assert.match(rejectedErr.advisorySummary, /503 Service Unavailable/);

    const thrownPrimitive = await runOptionalSemanticAdvisory(sampleTurns, 'support', {
      generateText: () => {
        throw 'unexpected string exception';
      },
    });
    assert.equal(thrownPrimitive.status, 'FAILED');
    assert.match(thrownPrimitive.advisorySummary, /unexpected string exception/);
  });

  it('never alters deterministic CRITICAL_BREACH verdict, severity, violations, or evidenceHash on route execution', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-semantic-route-'));
    const prevDbPath = process.env.VOICEGUARD_DB_PATH;
    const prevKey = process.env.GEMINI_API_KEY;
    process.env.VOICEGUARD_DB_PATH = path.join(tempDir, 'vg-semantic.db');
    process.env.VOICEGUARD_NO_AUTOSTART = '1';
    process.env.VOICEGUARD_DISABLE_VITE = '1';
    process.env.GEMINI_API_KEY = '';

    const { createApp } = await import('../server.js');
    const { db } = await import('../server/db.js');
    let server: http.Server | null = null;

    try {
      const app = await createApp();
      await new Promise<void>((resolve) => {
        server = app.listen(0, '127.0.0.1', resolve);
      });
      const port = (server!.address() as { port: number }).port;
      const baseUrl = `http://127.0.0.1:${port}`;

      const ingestRes = await fetch(`${baseUrl}/api/audits/ingest`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          eventId: `evt-sem-${Date.now()}`,
          conversationId: 'conv-sem-1',
          agentId: 'ag-sem-1',
          channel: 'account-recovery',
          policyVersion: 'vg-policy-1.0.0',
          transcript: sampleTurns,
        }),
      });
      assert.equal(ingestRes.status, 201);
      const { audit: beforeAudit } = (await ingestRes.json()) as {
        audit: {
          id: string;
          auditStatus: string;
          severity: string;
          evidenceHash: string;
          violations: Array<{ ruleId: string }>;
        };
      };
      assert.equal(beforeAudit.auditStatus, 'CRITICAL_BREACH');
      assert.equal(beforeAudit.severity, 'CRITICAL');

      const advRes = await fetch(`${baseUrl}/api/audits/${beforeAudit.id}/semantic-advisory`, {
        method: 'POST',
      });
      assert.equal(advRes.status, 200);
      const advBody = (await advRes.json()) as {
        semanticAdvisory: { status: string };
      };
      assert.equal(advBody.semanticAdvisory.status, 'UNAVAILABLE');

      const afterRes = await fetch(`${baseUrl}/api/audits/${beforeAudit.id}`);
      const { audit: afterAudit } = (await afterRes.json()) as {
        audit: {
          auditStatus: string;
          severity: string;
          evidenceHash: string;
          violations: Array<{ ruleId: string }>;
          optionalSemantic: { status: string } | null;
        };
      };
      assert.equal(afterAudit.auditStatus, beforeAudit.auditStatus);
      assert.equal(afterAudit.severity, beforeAudit.severity);
      assert.equal(afterAudit.evidenceHash, beforeAudit.evidenceHash);
      assert.deepEqual(afterAudit.violations, beforeAudit.violations);
      assert.equal(afterAudit.optionalSemantic?.status, 'UNAVAILABLE');
    } finally {
      await new Promise<void>((resolve) => (server ? server.close(() => resolve()) : resolve()));
      try {
        db.close();
      } catch {
        // Ignore if already closed
      }
      if (prevDbPath !== undefined) process.env.VOICEGUARD_DB_PATH = prevDbPath;
      else delete process.env.VOICEGUARD_DB_PATH;
      if (prevKey !== undefined) process.env.GEMINI_API_KEY = prevKey;
      else delete process.env.GEMINI_API_KEY;
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
