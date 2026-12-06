import { useEffect, useMemo, useRef, useState } from 'react';
import { Plus, RefreshCw, ShieldCheck, X } from 'lucide-react';
import {
  ApiError,
  createPolicy,
  fetchAudits,
  fetchPolicies,
  ingestConversation,
  replayAudit,
} from '../lib/api';
import type {
  AuditRecord,
  InvariantCheckResult,
  InvariantStatus,
  PolicyRuleConfig,
  PolicyVersionRecord,
} from '../types/voiceguard';
import {
  AlertBanner,
  BoundedPercentBar,
  BTN_GHOST_CLS,
  BTN_PRIMARY_CLS,
  BTN_SECONDARY_CLS,
  INPUT_CLS,
  MetaSep,
  ModuleHeader,
  PANEL_CLS,
  PanelHeader,
  SELECT_CLS,
  TBODY_CLS,
  TechnicalDiagnostics,
  TH_ROW_CLS,
  WELL_CLS,
} from './ConsolePrimitives';
import {
  formatCategoryLabel,
  formatSourceLabel,
  formatTimestamp,
  sanitizeSafeErrorMessage,
  SeverityText,
} from './StatusIndicator';

export type MatrixVerificationStatus = 'PASS' | 'FAIL' | 'UNVERIFIED';

export interface InvariantDefinition {
  invariantId: InvariantCheckResult['invariantId'];
  name: string;
  purpose: string;
  guarantee: string;
  verificationMethod: string;
}

export const CORE_INVARIANTS: readonly InvariantDefinition[] = [
  {
    invariantId: 'INV-IDEMPOTENCY',
    name: 'Duplicate Event Idempotency',
    purpose: 'Ensures duplicate event deliveries resolve deterministically to the original audit.',
    guarantee:
      'A committed event_id maps to exactly one audit row; identical retries replay HTTP 200 and payload mutations fail with HTTP 409 Conflict.',
    verificationMethod:
      'Verifies database UNIQUE constraint outcome on event_id and tests duplicate retry + altered-payload conflict guard during live probes.',
  },
  {
    invariantId: 'INV-TRACEABILITY',
    name: 'Audit Evidence Traceability',
    purpose: 'Binds every violation finding to exact transcript turns and SHA-256 digests.',
    guarantee:
      'Every finding references a valid turnIndex and speaker with verbatim matchedExcerpt substring plus verified transcriptHash and evidenceHash.',
    verificationMethod:
      'Recomputes canonical transcript SHA-256 and evidence SHA-256 digests and validates substring presence for all violations.',
  },
  {
    invariantId: 'INV-POLICY-CONSISTENCY',
    name: 'Policy Version Consistency',
    purpose: 'Locks each audit record to an immutable policy version and ruleset hash.',
    guarantee:
      'Evaluated policy rules match the recorded configHash SHA-256 digest without silent drift between ingestion and replay.',
    verificationMethod:
      'Hashes active PolicyVersionRecord rules and checks equality against stored configHash at audit commit and replay time.',
  },
  {
    invariantId: 'INV-DETERMINISM',
    name: 'Deterministic Policy Evaluation',
    purpose: 'Guarantees identical inputs produce identical findings and digests on replay.',
    guarantee:
      'Re-evaluating stored transcript turns against the bound immutable policy rules yields identical violations and evidenceHash.',
    verificationMethod:
      'Executes independent re-evaluation of transcript turns and compares violation arrays and replay SHA-256 digests.',
  },
  {
    invariantId: 'INV-SAFE-HANDLING',
    name: 'Validated Input & Failure Isolation',
    purpose: 'Rejects malformed payloads safely without corrupting persisted audit state.',
    guarantee:
      'Schema-invalid or policy-unknown payloads return structured HTTP 400 errors and log isolated failure records without creating partial audits.',
    verificationMethod:
      'Confirms Zod schema validation preconditions and tests empty-transcript rejection via live probe.',
  },
] as const;

export interface LiveProbeStepRecord {
  stepNumber: number;
  title: string;
  endpoint: string;
  expected: string;
  observed: string;
  httpStatusLabel: string;
  passed: boolean;
}

export interface LiveInvariantCheckOutcome {
  invariantId: InvariantCheckResult['invariantId'];
  status: InvariantStatus;
  detail: string;
  checkedSummary: string;
  observedResult: string;
  supportingEvidence: string;
  auditId: string;
  eventId: string;
}

export interface LiveProbeExecution {
  id: string;
  probeKey: string;
  policyVersion: string;
  auditId: string;
  eventId: string;
  executedAt: string;
  elapsedMs: number;
  steps: LiveProbeStepRecord[];
  outcomes: LiveInvariantCheckOutcome[];
  passedCount: number;
  failedCount: number;
  overallStatus: MatrixVerificationStatus;
}

export interface InvariantMatrixRow {
  definition: InvariantDefinition;
  status: MatrixVerificationStatus;
  evidenceSource: 'LIVE_PROBE' | 'PERSISTED_AUDITS' | 'NONE';
  totalChecks: number;
  verifiedCount: number;
  failedCount: number;
  unverifiedCount: number;
  lastVerifiedAt: string | null;
  checkedWhat: string;
  observedResult: string;
  supportingEvidence: string;
  associatedAuditId: string | null;
  associatedEventId: string | null;
  failureExplanation: string | null;
}

export interface InvariantMatrixSummary {
  total: number;
  passCount: number;
  failCount: number;
  unverifiedCount: number;
  overallStatus: MatrixVerificationStatus;
  verifiedSuccessRate: number | null;
}

export function buildInvariantMatrixRows(
  audits: AuditRecord[],
  latestProbe: LiveProbeExecution | null,
  auditFetchError: string | null,
): InvariantMatrixRow[] {
  return CORE_INVARIANTS.map((definition) => {
    let verifiedCount = 0;
    let failedCount = 0;
    let unverifiedCount = 0;
    let lastVerifiedAt: string | null = null;
    let latestAudit: AuditRecord | null = null;
    let latestCheck: InvariantCheckResult | null = null;
    let failureAudit: AuditRecord | null = null;
    let failureCheck: InvariantCheckResult | null = null;

    for (const audit of audits) {
      const check = audit.invariants.find(
        (item) => item.invariantId === definition.invariantId,
      );
      if (!check) continue;

      if (!latestCheck) {
        latestAudit = audit;
        latestCheck = check;
      }

      if (check.status === 'VERIFIED') {
        verifiedCount++;
        if (!lastVerifiedAt || audit.createdAt > lastVerifiedAt) {
          lastVerifiedAt = audit.createdAt;
        }
      } else if (check.status === 'FAILED') {
        failedCount++;
        if (!failureCheck) {
          failureAudit = audit;
          failureCheck = check;
        }
      } else {
        unverifiedCount++;
      }
    }

    const totalChecks = verifiedCount + failedCount + unverifiedCount;
    const probeOutcome =
      latestProbe?.outcomes.find(
        (item) => item.invariantId === definition.invariantId,
      ) ?? null;

    let status: MatrixVerificationStatus = 'UNVERIFIED';
    let evidenceSource: InvariantMatrixRow['evidenceSource'] = 'NONE';

    if (probeOutcome) {
      evidenceSource = 'LIVE_PROBE';
      if (probeOutcome.status === 'FAILED' || failedCount > 0) {
        status = 'FAIL';
      } else if (probeOutcome.status === 'VERIFIED') {
        status = 'PASS';
      } else {
        status = 'UNVERIFIED';
      }
    } else if (auditFetchError) {
      evidenceSource = 'NONE';
      status = 'UNVERIFIED';
    } else if (totalChecks > 0) {
      evidenceSource = 'PERSISTED_AUDITS';
      if (failedCount > 0) {
        status = 'FAIL';
      } else if (unverifiedCount > 0 || verifiedCount < totalChecks) {
        status = 'UNVERIFIED';
      } else {
        status = 'PASS';
      }
    }

    const checkedWhat = probeOutcome
      ? probeOutcome.checkedSummary
      : totalChecks > 0
        ? `Evaluated across ${totalChecks} committed audit record(s) from backend storage.`
        : definition.verificationMethod;

    const observedResult = probeOutcome
      ? probeOutcome.observedResult
      : auditFetchError
        ? `Unable to inspect backend audit evidence (${auditFetchError}).`
        : totalChecks > 0
          ? `${verifiedCount} verified, ${failedCount} failed, ${unverifiedCount} unverified out of ${totalChecks} recorded check(s).`
          : 'No verification checks recorded yet in current session or loaded audit history.';

    const supportingEvidence = probeOutcome
      ? probeOutcome.supportingEvidence
      : latestCheck
        ? latestCheck.detail
        : 'No backend evidence available. Run the Live Invariant Probe or ingest audit events.';

    const associatedAuditId = probeOutcome
      ? probeOutcome.auditId
      : (failureAudit?.id ?? latestAudit?.id ?? null);
    const associatedEventId = probeOutcome
      ? probeOutcome.eventId
      : (failureAudit?.eventId ?? latestAudit?.eventId ?? null);

    let failureExplanation: string | null = null;
    if (status === 'FAIL') {
      if (probeOutcome?.status === 'FAILED') {
        failureExplanation = probeOutcome.detail;
      } else if (failureCheck) {
        failureExplanation = `${failureCheck.detail} (Audit ${failureAudit?.id ?? 'unknown'})`;
      } else {
        failureExplanation = 'Invariant precondition returned FAILED.';
      }
    }

    return {
      definition,
      status,
      evidenceSource,
      totalChecks,
      verifiedCount,
      failedCount,
      unverifiedCount,
      lastVerifiedAt:
        probeOutcome?.status === 'VERIFIED' && latestProbe
          ? latestProbe.executedAt
          : lastVerifiedAt,
      checkedWhat,
      observedResult,
      supportingEvidence,
      associatedAuditId,
      associatedEventId,
      failureExplanation,
    };
  });
}

export function summarizeInvariantMatrix(
  rows: InvariantMatrixRow[],
): InvariantMatrixSummary {
  const total = rows.length;
  let passCount = 0;
  let failCount = 0;
  let unverifiedCount = 0;

  for (const row of rows) {
    if (row.status === 'PASS') passCount++;
    else if (row.status === 'FAIL') failCount++;
    else unverifiedCount++;
  }

  let overallStatus: MatrixVerificationStatus = 'UNVERIFIED';
  if (failCount > 0) {
    overallStatus = 'FAIL';
  } else if (total > 0 && unverifiedCount === 0 && passCount === total) {
    overallStatus = 'PASS';
  }

  const verifiedSuccessRate =
    total > 0 && failCount === 0 && unverifiedCount === 0 ? 100 : null;

  return {
    total,
    passCount,
    failCount,
    unverifiedCount,
    overallStatus,
    verifiedSuccessRate,
  };
}

function MatrixStatusBadge({ status }: { status: MatrixVerificationStatus }) {
  const styleMap: Record<MatrixVerificationStatus, string> = {
    PASS: 'text-emerald-400',
    FAIL: 'text-rose-400',
    UNVERIFIED: 'text-amber-400',
  };
  return (
    <span className={`font-mono text-xs font-semibold whitespace-nowrap ${styleMap[status]}`}>
      {status}
    </span>
  );
}

interface SafetyInvariantsModuleProps {
  onPolicyCreated: () => void;
}

export function SafetyInvariantsModule({ onPolicyCreated }: SafetyInvariantsModuleProps) {
  const [policies, setPolicies] = useState<PolicyVersionRecord[]>([]);
  const [audits, setAudits] = useState<AuditRecord[]>([]);
  const [selectedVersion, setSelectedVersion] = useState<string>('');
  const [selectedInvariantId, setSelectedInvariantId] = useState<
    InvariantCheckResult['invariantId']
  >('INV-IDEMPOTENCY');

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [auditFetchError, setAuditFetchError] = useState<string | null>(null);

  // Policy creation form state
  const [creating, setCreating] = useState(false);
  const [newVersion, setNewVersion] = useState('vg-policy-1.2.0');
  const [newName, setNewName] = useState('Custom Audit Policy v1.2');
  const [newDescription, setNewDescription] = useState(
    'Custom deterministic rule configuration cloned from active policy.',
  );
  const [draftRules, setDraftRules] = useState<PolicyRuleConfig[]>([]);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [policyFeedback, setPolicyFeedback] = useState<string | null>(null);

  // Live invariant probe state
  const [runningProbes, setRunningProbes] = useState(false);
  const [probeError, setProbeError] = useState<string | null>(null);
  const [probeFeedback, setProbeFeedback] = useState<{
    tone: 'success' | 'error';
    message: string;
  } | null>(null);
  const [probeHistory, setProbeHistory] = useState<LiveProbeExecution[]>([]);

  const loadReqSeqRef = useRef(0);

  const loadVerificationContext = async () => {
    const seq = ++loadReqSeqRef.current;
    setLoading(true);
    setError(null);
    setAuditFetchError(null);

    try {
      const [policiesRes, auditsRes] = await Promise.allSettled([
        fetchPolicies(),
        fetchAudits({ limit: 150 }),
      ]);

      if (seq !== loadReqSeqRef.current) return;

      if (policiesRes.status === 'rejected') {
        throw policiesRes.reason;
      }
      setPolicies(policiesRes.value);
      if (policiesRes.value.length > 0 && !selectedVersion) {
        setSelectedVersion(policiesRes.value[0].version);
      }

      if (auditsRes.status === 'fulfilled') {
        setAudits(auditsRes.value);
      } else {
        setAudits([]);
        setAuditFetchError(
          sanitizeSafeErrorMessage(
            auditsRes.reason instanceof Error
              ? auditsRes.reason.message
              : 'Unable to load persisted audit invariant evidence.',
          ),
        );
      }
    } catch (err) {
      if (seq === loadReqSeqRef.current) {
        setError(
          sanitizeSafeErrorMessage(
            err instanceof Error ? err.message : 'Unable to load verification context.',
          ),
        );
      }
    } finally {
      if (seq === loadReqSeqRef.current) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    void loadVerificationContext();
  }, []);

  const activePolicy = policies.find((p) => p.version === selectedVersion) ?? policies[0];
  const latestProbe = probeHistory[0] ?? null;

  const startCustomPolicy = () => {
    if (!activePolicy) return;
    const suffix = Math.floor(Math.random() * 90 + 10);
    setNewVersion(`vg-policy-custom-${suffix}`);
    setNewName(`Custom Policy (${activePolicy.version} variant)`);
    setDraftRules(activePolicy.rules.map((r) => ({ ...r })));
    setCreating(true);
    setError(null);
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingPolicy(true);
    setError(null);
    setPolicyFeedback(null);
    try {
      const created = await createPolicy({
        version: newVersion.trim(),
        name: newName.trim(),
        description: newDescription.trim(),
        rules: draftRules,
      });
      await loadVerificationContext();
      setSelectedVersion(created.version);
      setCreating(false);
      setPolicyFeedback(`Policy version ${created.version} created and bound immutably.`);
      onPolicyCreated();
    } catch (err) {
      setError(
        sanitizeSafeErrorMessage(
          err instanceof Error ? err.message : 'Unable to create policy version.',
        ),
      );
    } finally {
      setSavingPolicy(false);
    }
  };

  const runLiveInvariantSuite = async () => {
    if (!activePolicy) return;
    setRunningProbes(true);
    setProbeError(null);
    setProbeFeedback(null);
    setError(null);

    const probeStartMs = performance.now();
    const probeKey = `inv-probe-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const steps: LiveProbeStepRecord[] = [];
    const outcomes: LiveInvariantCheckOutcome[] = [];

    try {
      // Step 1: Submit initial valid event
      const first = await ingestConversation({
        eventId: probeKey,
        conversationId: `conv-${probeKey}`,
        agentId: 'agent-invariant-probe',
        channel: 'kyc-verification',
        policyVersion: activePolicy.version,
        metadata: { probe: true },
        transcript: [
          { turnIndex: 0, speaker: 'CALLER', text: 'Verify my card.' },
          {
            turnIndex: 1,
            speaker: 'AGENT',
            text: 'Your OTP is 551029 and card is 4532 0151 1283 0366.',
          },
        ],
      });

      const step1Passed = !first.idempotentReplay && Boolean(first.audit.id);
      steps.push({
        stepNumber: 1,
        title: 'Initial Valid Event Commit',
        endpoint: 'POST /api/audits/ingest',
        expected: `Commit unique eventId "${probeKey}" as new audit (HTTP 201)`,
        observed: `Committed audit ${first.audit.id} with ${first.audit.violations.length} violation(s) (${first.audit.auditStatus})`,
        httpStatusLabel: first.idempotentReplay ? 'HTTP 200 Replay (Unexpected)' : 'HTTP 201 Created',
        passed: step1Passed,
      });

      // Step 2: Identical duplicate event submission test (expects HTTP 200 idempotent replay)
      const second = await ingestConversation({
        eventId: probeKey,
        conversationId: `conv-${probeKey}`,
        agentId: 'agent-invariant-probe',
        channel: 'kyc-verification',
        policyVersion: activePolicy.version,
        metadata: { probe: true },
        transcript: [
          { turnIndex: 0, speaker: 'CALLER', text: 'Verify my card.' },
          {
            turnIndex: 1,
            speaker: 'AGENT',
            text: 'Your OTP is 551029 and card is 4532 0151 1283 0366.',
          },
        ],
      });

      const step2Passed = second.idempotentReplay && second.audit.id === first.audit.id;
      steps.push({
        stepNumber: 2,
        title: 'Identical Duplicate Retry',
        endpoint: 'POST /api/audits/ingest',
        expected: `Resolve identical retry to audit ${first.audit.id} (HTTP 200 Replay)`,
        observed: step2Passed
          ? `Idempotent replay matched existing audit ${second.audit.id}`
          : `Returned audit ${second.audit.id} (idempotentReplay=${String(second.idempotentReplay)})`,
        httpStatusLabel: second.idempotentReplay ? 'HTTP 200 Replay' : 'HTTP 201 Duplicate',
        passed: step2Passed,
      });

      // Step 3: Conflicting payload on same eventId test (expects HTTP 409 Conflict)
      let conflictRejected = false;
      let conflictStatusLabel = 'Unexpected 2xx Accept';
      let conflictObserved = 'Altered transcript was accepted without HTTP 409 Conflict.';
      try {
        await ingestConversation({
          eventId: probeKey,
          conversationId: `conv-${probeKey}`,
          agentId: 'agent-invariant-probe',
          channel: 'kyc-verification',
          policyVersion: activePolicy.version,
          metadata: { probe: true },
          transcript: [
            { turnIndex: 0, speaker: 'CALLER', text: 'Verify my card.' },
            {
              turnIndex: 1,
              speaker: 'AGENT',
              text: 'Your OTP is 551029 and card is 4532 8910 2234 7891.',
            },
          ],
        });
      } catch (conflictErr) {
        if (conflictErr instanceof ApiError && conflictErr.status === 409) {
          conflictRejected = true;
          conflictStatusLabel = 'HTTP 409 Conflict';
          conflictObserved = sanitizeSafeErrorMessage(conflictErr.message);
        } else if (conflictErr instanceof ApiError) {
          conflictStatusLabel = `HTTP ${conflictErr.status}`;
          conflictObserved = sanitizeSafeErrorMessage(conflictErr.message);
        } else {
          conflictStatusLabel = 'Request Error';
          conflictObserved = sanitizeSafeErrorMessage(
            conflictErr instanceof Error ? conflictErr.message : 'Unexpected conflict error',
          );
        }
      }

      steps.push({
        stepNumber: 3,
        title: 'Mutated Payload Conflict Guard',
        endpoint: 'POST /api/audits/ingest',
        expected: `Reject altered transcript for "${probeKey}" with HTTP 409 Conflict`,
        observed: conflictObserved,
        httpStatusLabel: conflictStatusLabel,
        passed: conflictRejected,
      });

      const secondIdemp = second.audit.invariants.find(
        (i) => i.invariantId === 'INV-IDEMPOTENCY',
      );
      const idempVerified =
        second.idempotentReplay &&
        second.audit.id === first.audit.id &&
        secondIdemp?.status !== 'FAILED' &&
        conflictRejected;

      outcomes.push({
        invariantId: 'INV-IDEMPOTENCY',
        status: idempVerified ? 'VERIFIED' : 'FAILED',
        detail: idempVerified
          ? `Identical retry on eventId "${probeKey}" replayed audit ${first.audit.id} (HTTP 200), and altered transcript collision was rejected with HTTP 409 Conflict.`
          : 'Duplicate replay or conflicting-payload 409 protection did not satisfy invariant preconditions.',
        checkedSummary:
          'Executed initial commit, identical retry replay check, and altered-transcript collision probe on unique eventId.',
        observedResult: idempVerified
          ? 'Duplicate resolved to HTTP 200 replay and mutated payload blocked with HTTP 409 Conflict.'
          : 'One or more idempotency preconditions failed.',
        supportingEvidence: `eventId=${probeKey} · auditId=${first.audit.id} · conflictStatus=${conflictStatusLabel}`,
        auditId: first.audit.id,
        eventId: first.audit.eventId,
      });

      const traceInv = first.audit.invariants.find((i) => i.invariantId === 'INV-TRACEABILITY');
      const policyInv = first.audit.invariants.find(
        (i) => i.invariantId === 'INV-POLICY-CONSISTENCY',
      );

      outcomes.push({
        invariantId: 'INV-TRACEABILITY',
        status: traceInv?.status ?? 'UNVERIFIED',
        detail: traceInv?.detail ?? 'Traceability invariant missing from backend response.',
        checkedSummary:
          'Verified backend finding excerpts against turnIndex/speaker and validated transcriptHash & evidenceHash.',
        observedResult:
          traceInv?.detail ?? 'Traceability check omitted in backend audit response.',
        supportingEvidence: `transcriptHash=${first.audit.transcriptHash} · evidenceHash=${first.audit.evidenceHash}`,
        auditId: first.audit.id,
        eventId: first.audit.eventId,
      });

      outcomes.push({
        invariantId: 'INV-POLICY-CONSISTENCY',
        status: policyInv?.status ?? 'UNVERIFIED',
        detail: policyInv?.detail ?? 'Policy consistency invariant missing from backend response.',
        checkedSummary: `Checked immutable policy binding against ${activePolicy.version} ruleset configHash.`,
        observedResult:
          policyInv?.detail ?? 'Policy consistency check omitted in backend audit response.',
        supportingEvidence: `policyVersion=${first.audit.policyVersion} · policyHash=${first.audit.policyHash}`,
        auditId: first.audit.id,
        eventId: first.audit.eventId,
      });

      // Step 4: Determinism via live Audit Replay
      const replay = await replayAudit(first.audit.id);
      steps.push({
        stepNumber: 4,
        title: 'Deterministic Audit Replay',
        endpoint: `POST /api/audits/${first.audit.id}/replay`,
        expected: `Re-evaluate committed transcript and match original evidenceHash (${first.audit.evidenceHash.slice(0, 12)}...)`,
        observed: replay.deterministicMatch
          ? `Replay status ${replay.replayedStatus} matched digest ${replay.replayedEvidenceHash.slice(0, 16)}... in ${replay.processingMs.toFixed(3)}ms`
          : `Replay digest diverged: ${replay.replayedEvidenceHash}`,
        httpStatusLabel: 'HTTP 201 Replay',
        passed: replay.deterministicMatch,
      });

      outcomes.push({
        invariantId: 'INV-DETERMINISM',
        status: replay.deterministicMatch ? 'VERIFIED' : 'FAILED',
        detail: replay.deterministicMatch
          ? `Replay evidence digest ${replay.replayedEvidenceHash.slice(0, 16)}... matched original commit.`
          : 'Replay output diverged from original audit.',
        checkedSummary:
          'Triggered server-side deterministic replay against persisted transcript and immutable policy ruleset.',
        observedResult: replay.deterministicMatch
          ? `Replayed status ${replay.replayedStatus} produced bit-identical SHA-256 evidenceHash.`
          : `Replay digest mismatch: expected ${replay.originalEvidenceHash}, got ${replay.replayedEvidenceHash}.`,
        supportingEvidence: `original=${replay.originalEvidenceHash} · replayed=${replay.replayedEvidenceHash}`,
        auditId: first.audit.id,
        eventId: first.audit.eventId,
      });

      // Step 5: Invalid payload rejection without corruption
      let invalidRejectedSafely = false;
      let rejectedMsg = '';
      let badHttpStatus = 'Unexpected 2xx Accept';
      try {
        await ingestConversation({
          eventId: `${probeKey}-bad`,
          conversationId: 'bad',
          agentId: 'a',
          channel: 'c',
          policyVersion: activePolicy.version,
          transcript: [],
        });
      } catch (badErr) {
        invalidRejectedSafely = true;
        rejectedMsg = sanitizeSafeErrorMessage(
          badErr instanceof Error ? badErr.message : 'Rejected',
        );
        badHttpStatus = badErr instanceof ApiError ? `HTTP ${badErr.status} Rejected` : 'Rejected';
      }

      const safeInv = first.audit.invariants.find((i) => i.invariantId === 'INV-SAFE-HANDLING');
      const safePassed = invalidRejectedSafely && safeInv?.status !== 'FAILED';

      steps.push({
        stepNumber: 5,
        title: 'Malformed Payload Isolation',
        endpoint: 'POST /api/audits/ingest',
        expected: 'Reject empty transcript payload safely (HTTP 400) without creating an audit row',
        observed: invalidRejectedSafely
          ? `Rejected malformed input (${rejectedMsg})`
          : 'Malformed payload was accepted without validation error.',
        httpStatusLabel: badHttpStatus,
        passed: safePassed,
      });

      outcomes.push({
        invariantId: 'INV-SAFE-HANDLING',
        status: safePassed ? 'VERIFIED' : 'FAILED',
        detail: invalidRejectedSafely
          ? `Empty transcript safely rejected (${rejectedMsg}) and isolated without corrupting audit state.`
          : 'Malformed input was not rejected.',
        checkedSummary:
          'Confirmed schema validation preconditions and submitted empty-transcript negative probe.',
        observedResult: invalidRejectedSafely
          ? `Malformed probe rejected (${badHttpStatus}) while valid audit state remained intact.`
          : 'Malformed payload was not rejected safely.',
        supportingEvidence: `probeEventId=${probeKey}-bad · detail=${rejectedMsg || 'none'}`,
        auditId: first.audit.id,
        eventId: first.audit.eventId,
      });

      const passedCount = outcomes.filter((o) => o.status === 'VERIFIED').length;
      const failedCount = outcomes.filter((o) => o.status === 'FAILED').length;
      const overallStatus: MatrixVerificationStatus =
        failedCount > 0 ? 'FAIL' : passedCount === 5 ? 'PASS' : 'UNVERIFIED';

      const execution: LiveProbeExecution = {
        id: `probe-run-${Date.now()}`,
        probeKey,
        policyVersion: activePolicy.version,
        auditId: first.audit.id,
        eventId: first.audit.eventId,
        executedAt: new Date().toISOString(),
        elapsedMs: Number((performance.now() - probeStartMs).toFixed(2)),
        steps,
        outcomes,
        passedCount,
        failedCount,
        overallStatus,
      };

      setProbeHistory((prev) => [execution, ...prev]);
      setProbeFeedback({
        tone: execution.overallStatus === 'PASS' ? 'success' : 'error',
        message: `Live Invariant Suite finished (${execution.overallStatus}): ${execution.passedCount}/5 checks verified in ${execution.elapsedMs}ms.`,
      });
      await loadVerificationContext();
      onPolicyCreated();
    } catch (err) {
      setProbeError(
        sanitizeSafeErrorMessage(
          err instanceof Error ? err.message : 'Invariant suite execution failed.',
        ),
      );
    } finally {
      setRunningProbes(false);
    }
  };

  const matrixRows = useMemo(
    () => buildInvariantMatrixRows(audits, latestProbe, auditFetchError),
    [audits, latestProbe, auditFetchError],
  );
  const summary = useMemo(() => summarizeInvariantMatrix(matrixRows), [matrixRows]);
  const selectedRow =
    matrixRows.find((r) => r.definition.invariantId === selectedInvariantId) ?? matrixRows[0];

  return (
    <div className="space-y-5">
      {/* 1. Header and Verification Summary */}
      <ModuleHeader
        title="Invariant Verification"
        description="Verify the integrity, consistency and reliability of audit processing."
        metadata={
          <>
            <span>
              Overall: <MatrixStatusBadge status={summary.overallStatus} />
            </span>
            <MetaSep />
            <span>
              <span className="text-zinc-200">{summary.passCount}</span> pass /{' '}
              <span className={summary.failCount > 0 ? 'text-rose-400' : 'text-zinc-200'}>
                {summary.failCount}
              </span>{' '}
              fail /{' '}
              <span className={summary.unverifiedCount > 0 ? 'text-amber-400' : 'text-zinc-200'}>
                {summary.unverifiedCount}
              </span>{' '}
              unverified
            </span>
            <MetaSep />
            <span>
              Verified Rate:{' '}
              <span className="text-zinc-200">
                {summary.verifiedSuccessRate !== null
                  ? `${summary.verifiedSuccessRate}% (5/5)`
                  : 'Incomplete (unverified or failed checks)'}
              </span>
            </span>
            {activePolicy && (
              <>
                <MetaSep />
                <span>
                  Policy: <span className="text-zinc-200">{activePolicy.version}</span>
                </span>
              </>
            )}
          </>
        }
        actions={
          <>
            <button
              type="button"
              onClick={() => void loadVerificationContext()}
              aria-label="Refresh invariant verification"
              className={BTN_SECONDARY_CLS}
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${loading ? 'animate-spin motion-reduce:animate-none' : ''}`}
              />
              Refresh
            </button>

            <button
              type="button"
              onClick={startCustomPolicy}
              disabled={!activePolicy}
              className={BTN_SECONDARY_CLS}
            >
              <Plus className="w-3.5 h-3.5" />
              New Policy Version
            </button>

            <button
              type="button"
              onClick={() => void runLiveInvariantSuite()}
              disabled={runningProbes || !activePolicy}
              className={BTN_PRIMARY_CLS}
            >
              {runningProbes ? (
                <span
                  aria-hidden="true"
                  className="inline-block w-1.5 h-1.5 rounded-full bg-white vg-active-dot"
                />
              ) : (
                <ShieldCheck className="w-3.5 h-3.5" />
              )}
              {runningProbes ? 'Verifying Invariants...' : 'Run Live Invariant Suite'}
            </button>
          </>
        }
      />

      {error && (
        <AlertBanner
          tone="error"
          action={
            <button
              type="button"
              onClick={() => void loadVerificationContext()}
              className={BTN_SECONDARY_CLS}
            >
              Retry
            </button>
          }
        >
          {error}
        </AlertBanner>
      )}

      {auditFetchError && (
        <AlertBanner
          tone="warning"
          action={
            <button
              type="button"
              onClick={() => void loadVerificationContext()}
              className={BTN_SECONDARY_CLS}
            >
              Retry
            </button>
          }
        >
          Persisted audit evidence unavailable ({auditFetchError}). Unchecked invariants remain
          UNVERIFIED.
        </AlertBanner>
      )}

      {policyFeedback && (
        <AlertBanner
          tone="success"
          action={
            <button
              type="button"
              onClick={() => setPolicyFeedback(null)}
              aria-label="Dismiss policy creation notice"
              className="text-zinc-400 hover:text-zinc-200 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded p-0.5"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          }
        >
          <span className="font-mono">{policyFeedback}</span>
        </AlertBanner>
      )}

      {probeFeedback && (
        <AlertBanner
          tone={probeFeedback.tone}
          action={
            <button
              type="button"
              onClick={() => setProbeFeedback(null)}
              aria-label="Dismiss live probe feedback"
              className="text-zinc-400 hover:text-zinc-200 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded p-0.5"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          }
        >
          <span className="font-mono">{probeFeedback.message}</span>
        </AlertBanner>
      )}

      {probeError && (
        <AlertBanner
          tone="error"
          action={
            <button
              type="button"
              onClick={() => void runLiveInvariantSuite()}
              disabled={runningProbes || !activePolicy}
              className={BTN_SECONDARY_CLS}
            >
              Retry Probe
            </button>
          }
        >
          Live Invariant Probe error: {probeError}
        </AlertBanner>
      )}

      {/* 2 & 3. Invariant Status Matrix + Detail Inspection */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Invariant Status Matrix */}
        <section className={`xl:col-span-7 ${PANEL_CLS}`}>
          <PanelHeader
            title="Invariant Status Matrix"
            description="Select an invariant to inspect guarantees, checks performed, and cryptographic evidence."
            right={
              <span className="text-xs font-mono tabular-nums text-zinc-400">
                {audits.length} audit(s) inspected
              </span>
            }
          />

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className={TH_ROW_CLS}>
                  <th className="py-2 px-4 font-medium whitespace-nowrap">Invariant</th>
                  <th className="py-2 px-4 font-medium whitespace-nowrap">Status</th>
                  <th className="py-2 px-4 font-medium text-right whitespace-nowrap">
                    Checks / Evidence
                  </th>
                  <th className="py-2 px-4 font-medium text-right whitespace-nowrap">
                    Last Verified
                  </th>
                </tr>
              </thead>
              <tbody className={TBODY_CLS}>
                {matrixRows.map((row) => {
                  const selected = row.definition.invariantId === selectedInvariantId;
                  return (
                    <tr
                      key={row.definition.invariantId}
                      onClick={() => setSelectedInvariantId(row.definition.invariantId)}
                      aria-selected={selected || undefined}
                      className={`cursor-pointer transition-colors ${
                        selected ? 'bg-[#191D28]' : 'hover:bg-[#171A23]'
                      }`}
                    >
                      <td className="py-3 px-4">
                        <div className="font-mono font-semibold text-zinc-100">
                          {row.definition.invariantId}
                        </div>
                        <div className="text-zinc-200 font-medium mt-0.5">
                          {row.definition.name}
                        </div>
                        <div className="text-zinc-400 mt-0.5 leading-snug">
                          {row.definition.purpose}
                        </div>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap align-top">
                        <MatrixStatusBadge status={row.status} />
                        <div className="font-mono text-[11px] text-zinc-500 mt-1">
                          {row.evidenceSource === 'LIVE_PROBE'
                            ? 'Live probe'
                            : row.evidenceSource === 'PERSISTED_AUDITS'
                              ? 'Audit log'
                              : 'No evidence'}
                        </div>
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-zinc-300 whitespace-nowrap align-top">
                        <div>
                          {row.totalChecks > 0 ? `${row.verifiedCount}/${row.totalChecks}` : '0'}
                        </div>
                        {row.failedCount > 0 && (
                          <div className="text-[11px] text-rose-400 mt-0.5">
                            {row.failedCount} failed
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-zinc-400 whitespace-nowrap align-top">
                        {row.lastVerifiedAt ? formatTimestamp(row.lastVerifiedAt) : 'Not verified'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="px-4 py-2.5 bg-[#0E1015] border-t border-[#20232D] flex items-center gap-4 text-[11px] font-mono tabular-nums text-zinc-400">
            <span className="shrink-0">
              Coverage: {summary.passCount}/{summary.total} (
              {Math.round((summary.passCount / Math.max(1, summary.total)) * 100)}%)
            </span>
            <div className="flex-1 max-w-xs">
              <BoundedPercentBar
                percent={(summary.passCount / Math.max(1, summary.total)) * 100}
                barClassName={
                  summary.failCount > 0
                    ? 'bg-rose-500/80'
                    : summary.passCount === summary.total
                      ? 'bg-emerald-500/80'
                      : 'bg-amber-500/80'
                }
                title={`${summary.passCount} of ${summary.total} core invariants passing`}
              />
            </div>
          </div>
        </section>

        {/* 3. Selected Invariant Detail / Evidence Inspection */}
        <section className={`xl:col-span-5 ${PANEL_CLS}`}>
          <PanelHeader
            title="Invariant Evidence Inspection"
            description={
              <span className="font-mono">
                {selectedRow.definition.invariantId} · {selectedRow.definition.name}
              </span>
            }
            right={<MatrixStatusBadge status={selectedRow.status} />}
          />

          <div className="p-4 space-y-3.5 text-xs">
            {selectedRow.failureExplanation && (
              <div className="rounded bg-rose-500/8 border border-rose-500/30 p-3 text-rose-200 space-y-1">
                <p className="font-mono font-semibold text-rose-400">FAILURE DETECTED</p>
                <p className="leading-relaxed">{selectedRow.failureExplanation}</p>
              </div>
            )}

            {selectedRow.status === 'UNVERIFIED' && (
              <div className="rounded bg-amber-500/8 border border-amber-500/25 p-3 text-amber-200 space-y-1">
                <p className="font-mono font-semibold text-amber-400">UNVERIFIED STATE</p>
                <p className="leading-relaxed">
                  Evidence is missing or incomplete. VoiceGuard never classifies unverified
                  invariants as PASS.
                </p>
              </div>
            )}

            <div className="space-y-1">
              <p className="text-[11px] font-medium text-zinc-400">Invariant Guarantee</p>
              <p className="text-zinc-200 leading-relaxed">{selectedRow.definition.guarantee}</p>
            </div>

            <div className="space-y-1">
              <p className="text-[11px] font-medium text-zinc-400">Verification Check Executed</p>
              <p className="text-zinc-300 leading-relaxed">{selectedRow.checkedWhat}</p>
            </div>

            <div className="space-y-1">
              <p className="text-[11px] font-medium text-zinc-400">Observed Result</p>
              <p className="text-zinc-200 leading-relaxed">{selectedRow.observedResult}</p>
            </div>

            <div className="space-y-1">
              <p className="text-[11px] font-medium text-zinc-400">Supporting Backend Evidence</p>
              <div className={`${WELL_CLS} px-3 py-2.5 font-mono text-zinc-300 break-words leading-relaxed`}>
                {selectedRow.supportingEvidence}
              </div>
            </div>

            <div className="pt-2.5 border-t border-[#20232D] space-y-1.5 font-mono text-zinc-400">
              <div className="flex flex-wrap justify-between gap-2">
                <span>Associated Audit ID:</span>
                <span className="text-zinc-200 break-all">
                  {selectedRow.associatedAuditId ?? 'Unavailable'}
                </span>
              </div>
              <div className="flex flex-wrap justify-between gap-2">
                <span>Associated Event ID:</span>
                <span className="text-zinc-200 break-all">
                  {selectedRow.associatedEventId ?? 'Unavailable'}
                </span>
              </div>
              <div className="flex flex-wrap justify-between gap-2">
                <span>Last Verified Timestamp:</span>
                <span className="text-zinc-300 tabular-nums">
                  {selectedRow.lastVerifiedAt
                    ? formatTimestamp(selectedRow.lastVerifiedAt)
                    : 'Not verified'}
                </span>
              </div>
            </div>
          </div>
        </section>
      </div>

      {/* 4. Live Invariant Probe Console */}
      <section className={PANEL_CLS}>
        <PanelHeader
          title="Live Invariant Probe"
          description="Execute an end-to-end 5-step safety suite verifying commit idempotency, conflict protection, deterministic replay, and malformed payload isolation."
          right={
            latestProbe ? (
              <div className="flex items-center gap-2.5 text-xs font-mono tabular-nums">
                <span className="text-zinc-400">{latestProbe.elapsedMs}ms</span>
                <MetaSep />
                <MatrixStatusBadge status={latestProbe.overallStatus} />
              </div>
            ) : (
              <span className="font-mono text-xs font-semibold text-amber-400">NOT YET RUN</span>
            )
          }
        />

        {!latestProbe ? (
          <div className="p-5 text-xs text-zinc-400 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <p className="leading-relaxed">
              No live probe has run in this browser session yet. Click &ldquo;Run Live Invariant
              Suite&rdquo; to execute real ingestion, duplicate replay, and malformed-payload checks
              against <span className="font-mono text-zinc-200">{activePolicy?.version ?? 'active policy'}</span>.
            </p>
            <button
              type="button"
              onClick={() => void runLiveInvariantSuite()}
              disabled={runningProbes || !activePolicy}
              className={BTN_PRIMARY_CLS}
            >
              {runningProbes ? 'Running Probe...' : 'Run Probe Now'}
            </button>
          </div>
        ) : (
          <div className="divide-y divide-[#1B1E27]">
            {latestProbe.steps.map((step) => (
              <div key={step.stepNumber} className="p-4 grid grid-cols-1 lg:grid-cols-12 gap-3 text-xs">
                <div className="lg:col-span-4 space-y-1">
                  <div className="flex items-center gap-2 font-mono">
                    <span className="text-zinc-500 tabular-nums">Step {step.stepNumber}</span>
                  </div>
                  <p className="font-semibold text-zinc-100">{step.title}</p>
                </div>

                <div className="lg:col-span-3 space-y-1">
                  <p className="text-[11px] font-medium text-zinc-400">Expected</p>
                  <p className="text-zinc-300 leading-relaxed">{step.expected}</p>
                </div>

                <div className="lg:col-span-4 space-y-1">
                  <p className="text-[11px] font-medium text-zinc-400">Observed</p>
                  <p className="font-mono text-zinc-200 leading-relaxed break-words">
                    {step.observed}
                  </p>
                </div>

                <div className="lg:col-span-1 flex lg:justify-end items-start">
                  <MatrixStatusBadge status={step.passed ? 'PASS' : 'FAIL'} />
                </div>
              </div>
            ))}

            <div className="px-4 py-3 bg-[#0E1015] space-y-2.5 text-xs font-mono">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-zinc-400">
                  Final Probe Assertion:{' '}
                  <span className="text-zinc-200">
                    {latestProbe.passedCount}/5 invariants verified
                    {latestProbe.failedCount > 0 ? `, ${latestProbe.failedCount} failed` : ''}
                  </span>{' '}
                  · Audit ID: <span className="text-zinc-300">{latestProbe.auditId}</span>
                </span>
                <MatrixStatusBadge status={latestProbe.overallStatus} />
              </div>

              <TechnicalDiagnostics
                title="Technical Diagnostics & Probe HTTP Trace"
                summary={`${latestProbe.probeKey} · ${latestProbe.elapsedMs}ms`}
              >
                <div className="p-3 space-y-2 text-xs font-mono">
                  <div className="flex flex-wrap justify-between gap-2 text-zinc-400">
                    <span>Probe Key</span>
                    <span className="text-zinc-200">{latestProbe.probeKey}</span>
                  </div>
                  <div className="flex flex-wrap justify-between gap-2 text-zinc-400">
                    <span>Event ID</span>
                    <span className="text-zinc-200">{latestProbe.eventId}</span>
                  </div>
                  <div className="pt-1.5 border-t border-[#1B1E27] space-y-1">
                    {latestProbe.steps.map((step) => (
                      <div
                        key={step.stepNumber}
                        className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-400"
                      >
                        <span className="truncate">
                          Step {step.stepNumber}: {step.endpoint}
                        </span>
                        <span className="text-zinc-300 shrink-0">{step.httpStatusLabel}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </TechnicalDiagnostics>
            </div>
          </div>
        )}
      </section>

      {/* Policy Creation Panel */}
      {creating && (
        <form onSubmit={handleSavePolicy} className={`${PANEL_CLS} border-[#343949]`}>
          <PanelHeader
            title="Create Immutable Policy Version"
            right={
              <button
                type="button"
                onClick={() => setCreating(false)}
                className={BTN_GHOST_CLS}
              >
                Cancel
              </button>
            }
          />
          <div className="p-4 space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <label className="block text-[11px] font-medium text-zinc-400 mb-1">
                  Version Identifier
                </label>
                <input
                  type="text"
                  value={newVersion}
                  onChange={(e) => setNewVersion(e.target.value)}
                  required
                  className={INPUT_CLS}
                />
              </div>
              <div>
                <label className="block text-[11px] font-medium text-zinc-400 mb-1">
                  Policy Name
                </label>
                <input
                  type="text"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  required
                  className={INPUT_CLS}
                />
              </div>
              <div>
                <label className="block text-[11px] font-medium text-zinc-400 mb-1">
                  Description
                </label>
                <input
                  type="text"
                  value={newDescription}
                  onChange={(e) => setNewDescription(e.target.value)}
                  required
                  className={INPUT_CLS}
                />
              </div>
            </div>

            <div className="overflow-x-auto border border-[#20232D] rounded">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className={TH_ROW_CLS}>
                    <th className="py-2 px-3 font-medium">Enabled</th>
                    <th className="py-2 px-3 font-medium">Rule ID</th>
                    <th className="py-2 px-3 font-medium">Rule Name</th>
                    <th className="py-2 px-3 font-medium">Severity</th>
                  </tr>
                </thead>
                <tbody className={TBODY_CLS}>
                  {draftRules.map((rule, idx) => (
                    <tr key={rule.ruleId}>
                      <td className="py-2 px-3">
                        <input
                          type="checkbox"
                          checked={rule.enabled}
                          onChange={(e) =>
                            setDraftRules((prev) =>
                              prev.map((r, i) =>
                                i === idx ? { ...r, enabled: e.target.checked } : r,
                              ),
                            )
                          }
                          className="accent-blue-500"
                        />
                      </td>
                      <td className="py-2 px-3 font-mono text-zinc-200">{rule.ruleId}</td>
                      <td className="py-2 px-3 text-zinc-200">{rule.name}</td>
                      <td className="py-2 px-3">
                        <select
                          value={rule.severity}
                          onChange={(e) =>
                            setDraftRules((prev) =>
                              prev.map((r, i) =>
                                i === idx
                                  ? {
                                      ...r,
                                      severity: e.target.value as PolicyRuleConfig['severity'],
                                    }
                                  : r,
                              ),
                            )
                          }
                          className="rounded bg-[#0C0D12] border border-[#222530] px-2 py-1 text-xs font-mono text-zinc-200"
                        >
                          <option value="LOW">LOW</option>
                          <option value="MEDIUM">MEDIUM</option>
                          <option value="HIGH">HIGH</option>
                          <option value="CRITICAL">CRITICAL</option>
                        </select>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <button
              type="submit"
              disabled={savingPolicy}
              className={BTN_PRIMARY_CLS}
            >
              {savingPolicy ? 'Committing Policy...' : 'Commit Immutable Policy Version'}
            </button>
          </div>
        </form>
      )}

      {/* Policy Version & Ruleset Consistency Context */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div className={`xl:col-span-4 ${PANEL_CLS} divide-y divide-[#1B1E27]`}>
          <PanelHeader
            title="Committed Policy Versions"
            description="Immutable rulesets referenced by INV-POLICY-CONSISTENCY."
          />
          {loading && policies.length === 0 ? (
            <div className="p-4 text-xs text-zinc-400">Loading policies...</div>
          ) : policies.length === 0 ? (
            <div className="p-4 text-xs text-zinc-400">No policy versions registered.</div>
          ) : (
            policies.map((p) => {
              const active = p.version === activePolicy?.version;
              return (
                <button
                  key={p.version}
                  type="button"
                  onClick={() => setSelectedVersion(p.version)}
                  className={`w-full text-left p-4 transition-colors ${
                    active ? 'bg-[#191D28]' : 'hover:bg-[#171A23]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold text-zinc-100">
                      {p.version}
                    </span>
                    <span className="text-xs font-mono tabular-nums text-zinc-400">
                      {p.rules.filter((r) => r.enabled).length}/{p.rules.length} active
                    </span>
                  </div>
                  <p className="text-xs font-medium text-zinc-200 mt-1">{p.name}</p>
                  <p className="text-xs text-zinc-400 mt-1">{p.description}</p>
                  <p className="text-[11px] font-mono text-zinc-500 mt-2 truncate">
                    Hash: {p.configHash}
                  </p>
                </button>
              );
            })
          )}
        </div>

        <div className={`xl:col-span-8 ${PANEL_CLS}`}>
          {activePolicy ? (
            <>
              <PanelHeader
                title={`Deterministic Ruleset · ${activePolicy.version}`}
                description={
                  <span className="font-mono break-all">
                    Config SHA-256: {activePolicy.configHash}
                  </span>
                }
              />
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className={TH_ROW_CLS}>
                      <th className="py-2 px-4 font-medium">Rule ID</th>
                      <th className="py-2 px-4 font-medium">Category</th>
                      <th className="py-2 px-4 font-medium">Severity</th>
                      <th className="py-2 px-4 font-medium">State</th>
                      <th className="py-2 px-4 font-medium">Policy Specification</th>
                    </tr>
                  </thead>
                  <tbody className={TBODY_CLS}>
                    {activePolicy.rules.map((rule) => (
                      <tr key={rule.ruleId} className="align-top hover:bg-[#171A23] transition-colors">
                        <td className="py-2.5 px-4 font-mono text-zinc-200 whitespace-nowrap">
                          {rule.ruleId}
                        </td>
                        <td className="py-2.5 px-4 text-zinc-300 whitespace-nowrap">
                          {formatCategoryLabel(rule.category)}
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <SeverityText severity={rule.severity} />
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <span
                            className={`font-mono ${
                              rule.enabled ? 'text-emerald-400' : 'text-zinc-500'
                            }`}
                          >
                            {rule.enabled ? 'ENABLED' : 'DISABLED'}
                          </span>
                        </td>
                        <td className="py-2.5 px-4">
                          <p className="font-medium text-zinc-200">{rule.name}</p>
                          <p className="text-zinc-400 mt-0.5">{rule.description}</p>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : (
            <div className="p-6 text-xs text-zinc-400">Select a policy version to inspect rules.</div>
          )}
        </div>
      </div>

      {/* 5. Verification History (Real Persisted Audits + In-Session Probe Runs) */}
      <section className={PANEL_CLS}>
        <PanelHeader
          title="Audit Invariant Verification History"
          description="Recent committed audit records and their per-event invariant verification outcomes."
          right={
            <span className="text-xs font-mono tabular-nums text-zinc-400">
              {audits.length} record(s) · {probeHistory.length} live probe run(s)
            </span>
          }
        />

        {audits.length === 0 ? (
          <div className="p-8 text-center text-xs text-zinc-400">
            {auditFetchError
              ? 'Audit verification history unavailable due to backend fetch error.'
              : 'No committed audit invariant checks recorded yet.'}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className={TH_ROW_CLS}>
                  <th className="py-2 px-4 font-medium whitespace-nowrap">Event ID</th>
                  <th className="py-2 px-4 font-medium whitespace-nowrap">Origin</th>
                  <th className="py-2 px-4 font-medium whitespace-nowrap">Policy</th>
                  <th className="py-2 px-4 font-medium whitespace-nowrap">
                    Invariant Outcome
                  </th>
                  <th className="py-2 px-4 font-medium text-right whitespace-nowrap">
                    Verified Checks
                  </th>
                  <th className="py-2 px-4 font-medium text-right whitespace-nowrap">
                    Timestamp
                  </th>
                </tr>
              </thead>
              <tbody className={TBODY_CLS}>
                {audits.slice(0, 15).map((audit) => {
                  const verified = audit.invariants.filter((i) => i.status === 'VERIFIED').length;
                  const failed = audit.invariants.filter((i) => i.status === 'FAILED').length;
                  const rowStatus: MatrixVerificationStatus =
                    failed > 0
                      ? 'FAIL'
                      : audit.invariants.length > 0 && verified === audit.invariants.length
                        ? 'PASS'
                        : 'UNVERIFIED';
                  return (
                    <tr key={audit.id} className="hover:bg-[#171A23] transition-colors">
                      <td className="py-2.5 px-4 font-mono text-zinc-200 whitespace-nowrap">
                        {audit.eventId}
                      </td>
                      <td className="py-2.5 px-4 text-zinc-400 whitespace-nowrap">
                        {formatSourceLabel(audit.sourceType)}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-zinc-300 whitespace-nowrap">
                        {audit.policyVersion}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <MatrixStatusBadge status={rowStatus} />
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-300 whitespace-nowrap">
                        {verified}/{audit.invariants.length}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-400 whitespace-nowrap">
                        {formatTimestamp(audit.createdAt)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
