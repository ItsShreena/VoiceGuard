import type {
  InvariantCheckResult,
  InvariantStatus,
  PolicyVersionRecord,
  TranscriptTurn,
  ViolationFinding,
} from '../../src/types/voiceguard.js';
import {
  computeEvidenceHash,
  computeSha256,
  computeTranscriptHash,
  evaluateTranscriptDeterministically,
} from './safetyEngine.js';

export interface InvariantPreconditions {
  schemaValidated?: boolean;
  validationDetail?: string;
  errorIsolationConfirmed?: boolean;
  uniqueConstraintConfirmed?: boolean;
  idempotencyOutcome?: 'UNIQUE_COMMITTED' | 'IDEMPOTENT_REPLAY' | 'FAILED';
}

export function verifyAuditInvariants(params: {
  eventId: string;
  conversationId: string;
  turns: TranscriptTurn[];
  transcriptHash: string;
  policy: PolicyVersionRecord;
  violations: ViolationFinding[];
  evidenceHash: string;
  idempotentReplay: boolean;
  preconditions?: InvariantPreconditions;
}): InvariantCheckResult[] {
  const {
    eventId,
    conversationId,
    turns,
    transcriptHash,
    policy,
    violations,
    evidenceHash,
    idempotentReplay,
    preconditions,
  } = params;

  // 1. Idempotency invariant (only VERIFIED when DB UNIQUE constraint & outcome are explicitly confirmed)
  let idempotencyStatus: InvariantStatus = 'UNVERIFIED';
  let idempotencyDetail =
    'Idempotency precondition unconfirmed: database UNIQUE constraint verification was not provided.';

  if (preconditions?.idempotencyOutcome === 'FAILED' || preconditions?.uniqueConstraintConfirmed === false) {
    idempotencyStatus = 'FAILED';
    idempotencyDetail = `Idempotency check failed for event_id "${eventId}": UNIQUE constraint or single-record guarantee could not be upheld.`;
  } else if (
    preconditions?.uniqueConstraintConfirmed === true &&
    (preconditions.idempotencyOutcome === 'UNIQUE_COMMITTED' ||
      preconditions.idempotencyOutcome === 'IDEMPOTENT_REPLAY')
  ) {
    idempotencyStatus = 'VERIFIED';
    idempotencyDetail =
      idempotentReplay || preconditions.idempotencyOutcome === 'IDEMPOTENT_REPLAY'
        ? `Duplicate event_id "${eventId}" resolved to existing committed record under verified UNIQUE index.`
        : `Unique event_id "${eventId}" verified against database UNIQUE index before commit.`;
  }

  const idempotencyCheck: InvariantCheckResult = {
    invariantId: 'INV-IDEMPOTENCY',
    name: 'Duplicate Event Idempotency',
    status: idempotencyStatus,
    detail: idempotencyDetail,
  };

  // 2. Evidence traceability invariant
  let traceabilityStatus: InvariantStatus = 'VERIFIED';
  let traceabilityDetail = `All ${violations.length} finding(s) trace verbatim to valid transcript turns and SHA-256 evidence digest.`;

  if (turns.length === 0 || !transcriptHash || !evidenceHash) {
    traceabilityStatus = 'UNVERIFIED';
    traceabilityDetail = 'Cannot verify traceability without non-empty transcript and SHA-256 digests.';
  } else {
    for (const v of violations) {
      const turn = turns.find((t) => t.turnIndex === v.turnIndex);
      if (!turn || turn.speaker !== v.speaker || !v.matchedExcerpt || !turn.text.includes(v.matchedExcerpt)) {
        traceabilityStatus = 'FAILED';
        traceabilityDetail = `Finding ${v.ruleId} failed verbatim excerpt or speaker check at turn ${v.turnIndex}.`;
        break;
      }
    }
    if (traceabilityStatus === 'VERIFIED') {
      const expectedTranscriptHash = computeTranscriptHash(turns);
      const expectedEvidenceHash = computeEvidenceHash({
        eventId,
        conversationId,
        transcriptHash: expectedTranscriptHash,
        policyVersion: policy.version,
        policyHash: policy.configHash,
        violations,
      });

      if (transcriptHash !== expectedTranscriptHash || evidenceHash !== expectedEvidenceHash) {
        traceabilityStatus = 'FAILED';
        traceabilityDetail = 'Evidence or transcript SHA-256 digest mismatch detected.';
      }
    }
  }

  const traceabilityCheck: InvariantCheckResult = {
    invariantId: 'INV-TRACEABILITY',
    name: 'Audit Evidence Traceability',
    status: traceabilityStatus,
    detail: traceabilityDetail,
  };

  // 3. Policy version consistency invariant
  let policyStatus: InvariantStatus = 'UNVERIFIED';
  let policyDetail = 'Policy consistency cannot be verified without rule definitions and config hash.';
  if (policy && Array.isArray(policy.rules) && policy.rules.length > 0 && policy.configHash) {
    const computedPolicyHash = computeSha256(policy.rules);
    const policyConsistent = computedPolicyHash === policy.configHash;
    policyStatus = policyConsistent ? 'VERIFIED' : 'FAILED';
    policyDetail = policyConsistent
      ? `Policy ${policy.version} rules match immutable config hash ${policy.configHash.slice(0, 12)}...`
      : `Policy ${policy.version} rules diverged from recorded config hash.`;
  }

  const policyCheck: InvariantCheckResult = {
    invariantId: 'INV-POLICY-CONSISTENCY',
    name: 'Policy Version Consistency',
    status: policyStatus,
    detail: policyDetail,
  };

  // 4. Deterministic evaluation invariant
  let determinismStatus: InvariantStatus = 'UNVERIFIED';
  let determinismDetail = 'Deterministic evaluation requires valid transcript turns and policy rules.';
  if (turns.length > 0 && policy && Array.isArray(policy.rules) && policy.rules.length > 0) {
    const reEvaluated = evaluateTranscriptDeterministically(turns, policy.rules);
    const deterministicMatch = JSON.stringify(reEvaluated) === JSON.stringify(violations);
    determinismStatus = deterministicMatch ? 'VERIFIED' : 'FAILED';
    determinismDetail = deterministicMatch
      ? `Independent re-evaluation under ${policy.version} produced identical ${violations.length} finding(s).`
      : 'Re-evaluation output diverged from committed findings.';
  }

  const determinismCheck: InvariantCheckResult = {
    invariantId: 'INV-DETERMINISM',
    name: 'Deterministic Policy Evaluation',
    status: determinismStatus,
    detail: determinismDetail,
  };

  // 5. Safe input & failure isolation invariant (never defaults to VERIFIED without explicit checks)
  let safeHandlingStatus: InvariantStatus = 'UNVERIFIED';
  let safeHandlingDetail =
    'Input validation and error-isolation preconditions were not explicitly confirmed.';

  if (preconditions?.schemaValidated === false || preconditions?.errorIsolationConfirmed === false) {
    safeHandlingStatus = 'FAILED';
    safeHandlingDetail =
      preconditions.validationDetail ||
      'Input schema validation or error-isolation precondition failed.';
  } else if (
    preconditions?.schemaValidated === true &&
    preconditions?.errorIsolationConfirmed === true
  ) {
    safeHandlingStatus = 'VERIFIED';
    safeHandlingDetail =
      preconditions.validationDetail ||
      `Schema validated (${turns.length} turn(s)); deterministic engine isolated from external network/LLM faults.`;
  }

  const safeHandlingCheck: InvariantCheckResult = {
    invariantId: 'INV-SAFE-HANDLING',
    name: 'Validated Input & Failure Isolation',
    status: safeHandlingStatus,
    detail: safeHandlingDetail,
  };

  return [
    idempotencyCheck,
    traceabilityCheck,
    policyCheck,
    determinismCheck,
    safeHandlingCheck,
  ];
}
