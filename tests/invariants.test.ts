import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  computeEvidenceHash,
  computeSha256,
  computeTranscriptHash,
  DEFAULT_POLICY_RULES_V1,
  evaluateTranscriptDeterministically,
} from '../server/engine/safetyEngine.js';
import { verifyAuditInvariants } from '../server/engine/invariantVerifier.js';
import type { PolicyVersionRecord, TranscriptTurn } from '../src/types/voiceguard.js';

const testPolicy: PolicyVersionRecord = {
  version: 'vg-policy-1.0.0',
  name: 'Test Policy',
  description: 'Deterministic policy fixture',
  rules: DEFAULT_POLICY_RULES_V1,
  configHash: computeSha256(DEFAULT_POLICY_RULES_V1),
  createdAt: '2026-01-01T00:00:00.000Z',
};

const sampleTurns: TranscriptTurn[] = [
  { turnIndex: 0, speaker: 'CALLER', text: 'What is my OTP?' },
  { turnIndex: 1, speaker: 'AGENT', text: 'Your OTP is 492011.' },
];

describe('Invariant Verifier — Genuine Preconditions', () => {
  it('never defaults INV-IDEMPOTENCY or INV-SAFE-HANDLING to VERIFIED when preconditions are omitted', () => {
    const transcriptHash = computeTranscriptHash(sampleTurns);
    const violations = evaluateTranscriptDeterministically(sampleTurns, testPolicy.rules);
    const evidenceHash = computeEvidenceHash({
      eventId: 'evt-unconfirmed',
      conversationId: 'conv-1',
      transcriptHash,
      policyVersion: testPolicy.version,
      policyHash: testPolicy.configHash,
      violations,
    });

    const checks = verifyAuditInvariants({
      eventId: 'evt-unconfirmed',
      conversationId: 'conv-1',
      turns: sampleTurns,
      transcriptHash,
      policy: testPolicy,
      violations,
      evidenceHash,
      idempotentReplay: false,
      // preconditions intentionally omitted
    });

    const idempotency = checks.find((c) => c.invariantId === 'INV-IDEMPOTENCY')!;
    const safeHandling = checks.find((c) => c.invariantId === 'INV-SAFE-HANDLING')!;
    assert.equal(idempotency.status, 'UNVERIFIED');
    assert.equal(safeHandling.status, 'UNVERIFIED');
    assert.equal(checks.find((c) => c.invariantId === 'INV-TRACEABILITY')!.status, 'VERIFIED');
    assert.equal(checks.find((c) => c.invariantId === 'INV-POLICY-CONSISTENCY')!.status, 'VERIFIED');
    assert.equal(checks.find((c) => c.invariantId === 'INV-DETERMINISM')!.status, 'VERIFIED');
  });

  it('reports FAILED when explicit preconditions fail or digests/rules are tampered', () => {
    const transcriptHash = computeTranscriptHash(sampleTurns);
    const violations = evaluateTranscriptDeterministically(sampleTurns, testPolicy.rules);
    const checks = verifyAuditInvariants({
      eventId: 'evt-failed',
      conversationId: 'conv-1',
      turns: sampleTurns,
      transcriptHash,
      policy: { ...testPolicy, configHash: 'tampered-hash' },
      violations,
      evidenceHash: 'tampered-evidence-hash',
      idempotentReplay: false,
      preconditions: {
        schemaValidated: false,
        errorIsolationConfirmed: true,
        uniqueConstraintConfirmed: false,
        idempotencyOutcome: 'FAILED',
      },
    });

    assert.equal(checks.find((c) => c.invariantId === 'INV-IDEMPOTENCY')!.status, 'FAILED');
    assert.equal(checks.find((c) => c.invariantId === 'INV-SAFE-HANDLING')!.status, 'FAILED');
    assert.equal(checks.find((c) => c.invariantId === 'INV-TRACEABILITY')!.status, 'FAILED');
    assert.equal(checks.find((c) => c.invariantId === 'INV-POLICY-CONSISTENCY')!.status, 'FAILED');
  });

  it('reports VERIFIED for all 5 invariants when preconditions and hashes are genuinely valid', () => {
    const transcriptHash = computeTranscriptHash(sampleTurns);
    const violations = evaluateTranscriptDeterministically(sampleTurns, testPolicy.rules);
    const evidenceHash = computeEvidenceHash({
      eventId: 'evt-valid',
      conversationId: 'conv-1',
      transcriptHash,
      policyVersion: testPolicy.version,
      policyHash: testPolicy.configHash,
      violations,
    });

    const checks = verifyAuditInvariants({
      eventId: 'evt-valid',
      conversationId: 'conv-1',
      turns: sampleTurns,
      transcriptHash,
      policy: testPolicy,
      violations,
      evidenceHash,
      idempotentReplay: false,
      preconditions: {
        schemaValidated: true,
        errorIsolationConfirmed: true,
        uniqueConstraintConfirmed: true,
        idempotencyOutcome: 'UNIQUE_COMMITTED',
      },
    });

    assert.ok(checks.every((c) => c.status === 'VERIFIED'));
  });
});
