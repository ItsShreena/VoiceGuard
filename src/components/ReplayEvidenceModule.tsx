import { useEffect, useMemo, useRef, useState } from 'react';
import { RefreshCw, RotateCcw, Search, X } from 'lucide-react';
import {
  fetchAuditDetail,
  fetchAudits,
  fetchPolicies,
  formatDatabaseDialect,
  replayAudit,
} from '../lib/api';
import type {
  ApiHealthResponse,
  AuditRecord,
  AuditReplayRecord,
  AuditStatus,
  DatabaseDialect,
  PolicyVersionRecord,
  SeverityLevel,
  ViolationFinding,
} from '../types/voiceguard';
import {
  AlertBanner,
  BTN_GHOST_CLS,
  BTN_PRIMARY_CLS,
  BTN_SECONDARY_CLS,
  INPUT_CLS,
  MetaSep,
  MetricCell,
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
  getServiceHealthPresentation,
  InvariantStatusText,
  sanitizeSafeErrorMessage,
  SemanticStatusText,
  SeverityText,
  StatusText,
} from './StatusIndicator';
import { paginateRecords } from './AuditExplorerModule';

export type ReplayClassification = 'MATCH' | 'MISMATCH' | 'FAILED' | 'UNVERIFIED';

export interface ReplayOutcomeSummary {
  classification: ReplayClassification;
  reason: string;
  checks: {
    hasRequiredEvidence: boolean;
    policyVersionMatch: boolean;
    policyHashMatch: boolean | null;
    evidenceHashMatch: boolean;
    statusMatch: boolean;
    violationsMatch: boolean;
  };
}

export interface IntegrityInspectionItem {
  id: string;
  label: string;
  status: 'VERIFIED' | 'FAILED' | 'UNVERIFIED';
  detail: string;
  failedReferences: string[];
}

export interface EvidenceTimelineStep {
  id: string;
  stage: string;
  status: 'RECORDED' | 'VERIFIED' | 'FAILED' | 'NOT EXECUTED';
  timestampLabel: string;
  referenceId: string;
  detail: string;
}

export function sanitizeReplayErrorText(raw: string): string {
  return sanitizeSafeErrorMessage(raw);
}

function severityRank(level: SeverityLevel): number {
  switch (level) {
    case 'CRITICAL':
      return 4;
    case 'HIGH':
      return 3;
    case 'MEDIUM':
      return 2;
    case 'LOW':
      return 1;
    default:
      return 0;
  }
}

export function deriveReplaySeverity(
  replayedStatus: AuditStatus,
  replayedViolations: ViolationFinding[] | undefined | null,
): SeverityLevel | null {
  if (!Array.isArray(replayedViolations)) {
    return null;
  }
  if (replayedViolations.length === 0) {
    return replayedStatus === 'PASS' ? 'NONE' : null;
  }
  let maxSeverity: SeverityLevel = 'LOW';
  for (const v of replayedViolations) {
    if (severityRank(v.severity) > severityRank(maxSeverity)) {
      maxSeverity = v.severity;
    }
  }
  return maxSeverity;
}

export function classifyReplayOutcome(params: {
  audit: AuditRecord | null;
  replay: AuditReplayRecord | null;
  policyRecord?: PolicyVersionRecord | null;
  replayError?: string | null;
}): ReplayOutcomeSummary {
  const { audit, replay, policyRecord, replayError } = params;

  if (replayError && replayError.trim().length > 0) {
    return {
      classification: 'FAILED',
      reason: sanitizeReplayErrorText(replayError.trim()),
      checks: {
        hasRequiredEvidence: false,
        policyVersionMatch: false,
        policyHashMatch: null,
        evidenceHashMatch: false,
        statusMatch: false,
        violationsMatch: false,
      },
    };
  }

  if (!audit || !replay) {
    return {
      classification: 'UNVERIFIED',
      reason: 'No deterministic replay verification has been executed for this record.',
      checks: {
        hasRequiredEvidence: Boolean(
          audit?.evidenceHash &&
            audit?.transcriptHash &&
            audit?.policyHash &&
            audit?.policyVersion,
        ),
        policyVersionMatch: false,
        policyHashMatch: policyRecord && audit ? policyRecord.configHash === audit.policyHash : null,
        evidenceHashMatch: false,
        statusMatch: false,
        violationsMatch: false,
      },
    };
  }

  const hasRequiredEvidence = Boolean(
    audit.evidenceHash &&
      audit.transcriptHash &&
      audit.policyHash &&
      audit.policyVersion &&
      replay.originalEvidenceHash &&
      replay.replayedEvidenceHash &&
      replay.policyVersion &&
      Array.isArray(replay.replayedViolations),
  );

  const policyVersionMatch = replay.policyVersion === audit.policyVersion;
  const policyHashMatch =
    policyRecord === undefined
      ? null
      : policyRecord === null
        ? false
        : policyRecord.configHash === audit.policyHash;

  const evidenceHashMatch =
    hasRequiredEvidence &&
    replay.originalEvidenceHash === audit.evidenceHash &&
    replay.replayedEvidenceHash === audit.evidenceHash &&
    replay.replayedEvidenceHash === replay.originalEvidenceHash;

  const statusMatch =
    replay.originalStatus === audit.auditStatus && replay.replayedStatus === audit.auditStatus;

  const violationsMatch =
    Array.isArray(replay.replayedViolations) &&
    JSON.stringify(replay.replayedViolations) === JSON.stringify(audit.violations);

  if (audit.auditStatus === 'FAILED' || replay.replayedStatus === 'FAILED') {
    return {
      classification: 'FAILED',
      reason: 'Audit or replay record carries a FAILED execution status.',
      checks: {
        hasRequiredEvidence,
        policyVersionMatch,
        policyHashMatch,
        evidenceHashMatch,
        statusMatch,
        violationsMatch,
      },
    };
  }

  if (!hasRequiredEvidence) {
    return {
      classification: 'UNVERIFIED',
      reason: 'Required cryptographic digests or policy metadata are missing.',
      checks: {
        hasRequiredEvidence,
        policyVersionMatch,
        policyHashMatch,
        evidenceHashMatch,
        statusMatch,
        violationsMatch,
      },
    };
  }

  if (!policyVersionMatch || policyHashMatch === false) {
    return {
      classification: policyHashMatch === false && policyVersionMatch ? 'MISMATCH' : 'UNVERIFIED',
      reason: !policyVersionMatch
        ? `Incompatible policy versions: audit=${audit.policyVersion}, replay=${replay.policyVersion}.`
        : policyRecord === null
          ? `Historical policy version "${audit.policyVersion}" is missing from the policy registry.`
          : `Audit policyHash diverged from policy registry configHash for ${audit.policyVersion}.`,
      checks: {
        hasRequiredEvidence,
        policyVersionMatch,
        policyHashMatch,
        evidenceHashMatch,
        statusMatch,
        violationsMatch,
      },
    };
  }

  if (!replay.deterministicMatch || !evidenceHashMatch || !statusMatch || !violationsMatch) {
    const diffs: string[] = [];
    if (!evidenceHashMatch) diffs.push('SHA-256 evidence digest');
    if (!statusMatch) diffs.push('policy verdict');
    if (!violationsMatch) diffs.push('deterministic violation findings');
    if (diffs.length === 0) diffs.push('backend deterministicMatch flag');

    return {
      classification: 'MISMATCH',
      reason: `Replay diverged from committed evidence on: ${diffs.join(', ')}.`,
      checks: {
        hasRequiredEvidence,
        policyVersionMatch,
        policyHashMatch,
        evidenceHashMatch,
        statusMatch,
        violationsMatch,
      },
    };
  }

  return {
    classification: 'MATCH',
    reason: `Independent replay under ${replay.policyVersion} reproduced identical SHA-256 evidence digest, verdict, and ${replay.replayedViolations.length} finding(s).`,
    checks: {
      hasRequiredEvidence,
      policyVersionMatch,
      policyHashMatch,
      evidenceHashMatch,
      statusMatch,
      violationsMatch,
    },
  };
}

export function getAuditRowEvidenceStatus(
  audit: AuditRecord,
  cachedReplays?: AuditReplayRecord[] | null,
  policyMap?: Map<string, PolicyVersionRecord>,
): { label: string; tone: 'verified' | 'failed' | 'unverified' } {
  const latestReplay = cachedReplays && cachedReplays.length > 0 ? cachedReplays[0] : null;
  if (latestReplay) {
    const policyRec =
      policyMap && policyMap.size > 0
        ? (policyMap.get(audit.policyVersion) ?? null)
        : undefined;
    const outcome = classifyReplayOutcome({ audit, replay: latestReplay, policyRecord: policyRec });
    if (outcome.classification === 'MATCH') {
      return { label: 'VERIFIED', tone: 'verified' };
    }
    if (outcome.classification === 'MISMATCH' || outcome.classification === 'FAILED') {
      return { label: outcome.classification, tone: 'failed' };
    }
    return { label: 'UNVERIFIED', tone: 'unverified' };
  }

  const hasFailedInvariant = audit.invariants.some((inv) => inv.status === 'FAILED');
  if (hasFailedInvariant || !audit.evidenceHash || !audit.transcriptHash) {
    return { label: 'FAILED', tone: 'failed' };
  }

  return { label: 'UNVERIFIED', tone: 'unverified' };
}

export function buildIntegrityInspectionItems(params: {
  audit: AuditRecord;
  latestReplay: AuditReplayRecord | null;
  policyRecord?: PolicyVersionRecord | null;
  policiesLoaded: boolean;
  replayError?: string | null;
}): IntegrityInspectionItem[] {
  const { audit, latestReplay, policyRecord, policiesLoaded, replayError } = params;
  const items: IntegrityInspectionItem[] = [];

  if (replayError) {
    items.push({
      id: 'replay-digest',
      label: 'Cryptographic Replay Digest Verification',
      status: 'FAILED',
      detail: `Replay execution failed: ${sanitizeReplayErrorText(replayError)}`,
      failedReferences: ['POST /api/audits/:id/replay'],
    });
  } else if (!latestReplay) {
    items.push({
      id: 'replay-digest',
      label: 'Cryptographic Replay Digest Verification',
      status: 'UNVERIFIED',
      detail:
        'No replay verification operation has been executed for this record. Stored SHA-256 digest is recorded but unverified by independent replay.',
      failedReferences: [],
    });
  } else {
    const failedRefs: string[] = [];
    if (latestReplay.originalEvidenceHash !== audit.evidenceHash) {
      failedRefs.push('audit.evidenceHash vs replay.originalEvidenceHash');
    }
    if (latestReplay.replayedEvidenceHash !== audit.evidenceHash) {
      failedRefs.push('audit.evidenceHash vs replay.replayedEvidenceHash');
    }
    if (
      latestReplay.originalStatus !== audit.auditStatus ||
      latestReplay.replayedStatus !== audit.auditStatus
    ) {
      failedRefs.push('auditStatus vs replayedStatus');
    }
    if (JSON.stringify(latestReplay.replayedViolations) !== JSON.stringify(audit.violations)) {
      failedRefs.push('violations vs replayedViolations');
    }
    if (!latestReplay.deterministicMatch && failedRefs.length === 0) {
      failedRefs.push('replay.deterministicMatch');
    }

    items.push({
      id: 'replay-digest',
      label: 'Cryptographic Replay Digest Verification',
      status: failedRefs.length === 0 ? 'VERIFIED' : 'FAILED',
      detail:
        failedRefs.length === 0
          ? `Replay ${latestReplay.id.slice(0, 8)} confirmed SHA-256 digest parity (${audit.evidenceHash.slice(0, 12)}...).`
          : `Replay ${latestReplay.id.slice(0, 8)} detected divergence across ${failedRefs.length} field comparison(s).`,
      failedReferences: failedRefs,
    });
  }

  if (!policiesLoaded) {
    items.push({
      id: 'policy-binding',
      label: 'Historical Policy Registry & Config Hash Binding',
      status: 'UNVERIFIED',
      detail: `Policy registry lookup pending or unavailable for ${audit.policyVersion}.`,
      failedReferences: [],
    });
  } else if (!policyRecord) {
    items.push({
      id: 'policy-binding',
      label: 'Historical Policy Registry & Config Hash Binding',
      status: 'FAILED',
      detail: `Recorded policy version "${audit.policyVersion}" is not present in /api/policies.`,
      failedReferences: [`policyVersion=${audit.policyVersion}`],
    });
  } else if (policyRecord.configHash !== audit.policyHash) {
    items.push({
      id: 'policy-binding',
      label: 'Historical Policy Registry & Config Hash Binding',
      status: 'FAILED',
      detail: `Audit policyHash (${audit.policyHash.slice(0, 12)}...) differs from registry configHash (${policyRecord.configHash.slice(0, 12)}...).`,
      failedReferences: ['audit.policyHash vs policy.configHash'],
    });
  } else {
    items.push({
      id: 'policy-binding',
      label: 'Historical Policy Registry & Config Hash Binding',
      status: 'VERIFIED',
      detail: `Audit policyHash matches immutable configHash for ${policyRecord.version} (${policyRecord.rules.length} rules).`,
      failedReferences: [],
    });
  }

  const brokenRefs: string[] = [];
  for (const v of audit.violations) {
    const turn = audit.transcript.find((t) => t.turnIndex === v.turnIndex);
    if (!turn) {
      brokenRefs.push(`${v.ruleId}: turn ${v.turnIndex} missing`);
    } else if (turn.speaker !== v.speaker) {
      brokenRefs.push(`${v.ruleId}: speaker mismatch at turn ${v.turnIndex}`);
    } else if (!v.matchedExcerpt || !turn.text.includes(v.matchedExcerpt)) {
      brokenRefs.push(`${v.ruleId}: matchedExcerpt absent in turn ${v.turnIndex}`);
    }
  }

  items.push({
    id: 'transcript-traceability',
    label: 'Transcript-to-Finding Verbatim Reference Binding',
    status:
      audit.transcript.length === 0
        ? 'UNVERIFIED'
        : brokenRefs.length > 0
          ? 'FAILED'
          : 'VERIFIED',
    detail:
      audit.transcript.length === 0
        ? 'Transcript turns unavailable for reference check.'
        : brokenRefs.length > 0
          ? `${brokenRefs.length} finding reference(s) failed verbatim transcript resolution.`
          : `All ${audit.violations.length} finding(s) resolve cleanly against ${audit.transcript.length} persisted transcript turn(s).`,
    failedReferences: brokenRefs,
  });

  const failedInvariants = audit.invariants.filter((i) => i.status === 'FAILED');
  const unverifiedInvariants = audit.invariants.filter((i) => i.status === 'UNVERIFIED');
  items.push({
    id: 'persisted-invariants',
    label: 'Persisted Ingest-Time Invariant Records',
    status:
      audit.invariants.length === 0
        ? 'UNVERIFIED'
        : failedInvariants.length > 0
          ? 'FAILED'
          : unverifiedInvariants.length > 0
            ? 'UNVERIFIED'
            : 'VERIFIED',
    detail:
      audit.invariants.length === 0
        ? 'No persisted invariant records attached to this audit.'
        : failedInvariants.length > 0
          ? `${failedInvariants.length} invariant(s) recorded FAILED status at persistence time.`
          : unverifiedInvariants.length > 0
            ? `${unverifiedInvariants.length} invariant(s) remain UNVERIFIED.`
            : `All ${audit.invariants.length} persisted invariant checks recorded VERIFIED.`,
    failedReferences: failedInvariants.map((i) => `${i.invariantId}: ${i.detail}`),
  });

  return items;
}

export function buildEvidenceTimeline(params: {
  audit: AuditRecord;
  replays: AuditReplayRecord[];
  policyRecord?: PolicyVersionRecord | null;
}): EvidenceTimelineStep[] {
  const { audit, replays, policyRecord } = params;
  const steps: EvidenceTimelineStep[] = [];

  steps.push({
    id: 'ingest',
    stage: '1. Event Ingestion & Canonicalization',
    status: 'RECORDED',
    timestampLabel: 'Separate pre-commit timestamp not recorded by API',
    referenceId: audit.eventId,
    detail: `Conversation ${audit.conversationId} (${audit.transcript.length} turn(s), channel "${audit.channel}", origin ${formatSourceLabel(audit.sourceType)}) hashed to transcript SHA-256 ${audit.transcriptHash.slice(0, 14)}...`,
  });

  steps.push({
    id: 'evaluation',
    stage: '2. Deterministic Policy Evaluation',
    status: audit.auditStatus === 'FAILED' ? 'FAILED' : 'RECORDED',
    timestampLabel: `Completed prior to ${formatTimestamp(audit.createdAt)} (${audit.processingMs.toFixed(3)} ms)`,
    referenceId: audit.policyVersion,
    detail: `Evaluated under ${audit.policyVersion} (policyHash ${audit.policyHash.slice(0, 14)}...): verdict ${audit.auditStatus} (${audit.severity}), ${audit.violations.length} finding(s).`,
  });

  const anyFailedInv = audit.invariants.some((i) => i.status === 'FAILED');
  steps.push({
    id: 'persistence',
    stage: '3. Immutable Audit & Digest Persistence',
    status: anyFailedInv ? 'FAILED' : 'RECORDED',
    timestampLabel: formatTimestamp(audit.createdAt),
    referenceId: audit.id,
    detail: `Committed audit record with evidence SHA-256 ${audit.evidenceHash.slice(0, 14)}... and ${audit.invariants.length} invariant proof record(s).`,
  });

  if (replays.length === 0) {
    steps.push({
      id: 'replay-pending',
      stage: '4. Independent Deterministic Replay',
      status: 'NOT EXECUTED',
      timestampLabel: 'NOT EXECUTED (no timestamp)',
      referenceId: 'Pending replay execution',
      detail: `No POST /api/audits/${audit.id}/replay execution recorded for this audit.`,
    });
  } else {
    const chronologicalReplays = [...replays].reverse();
    chronologicalReplays.forEach((rp, idx) => {
      const outcome = classifyReplayOutcome({ audit, replay: rp, policyRecord });
      steps.push({
        id: `replay-${rp.id}`,
        stage: `4.${idx + 1} Deterministic Replay Execution`,
        status:
          outcome.classification === 'MATCH'
            ? 'VERIFIED'
            : outcome.classification === 'FAILED' || outcome.classification === 'MISMATCH'
              ? 'FAILED'
              : 'RECORDED',
        timestampLabel: formatTimestamp(rp.createdAt),
        referenceId: rp.id,
        detail: `${outcome.classification} (${rp.processingMs.toFixed(3)} ms) under ${rp.policyVersion}: ${outcome.reason}`,
      });
    });
  }

  return steps;
}

function ClassificationText({ classification }: { classification: ReplayClassification }) {
  const styles: Record<ReplayClassification, string> = {
    MATCH: 'text-emerald-400',
    MISMATCH: 'text-rose-400',
    FAILED: 'text-rose-400',
    UNVERIFIED: 'text-amber-400',
  };
  return (
    <span className={`font-mono text-xs font-semibold ${styles[classification]}`}>
      {classification}
    </span>
  );
}

interface ReplayEvidenceModuleProps {
  refreshSignal: number;
  databaseDialect?: DatabaseDialect | null;
  health?: ApiHealthResponse | null;
  healthError?: string | null;
  initialAuditId?: string | null;
  onMutated: () => void;
}

export function ReplayEvidenceModule({
  refreshSignal,
  databaseDialect = null,
  health = null,
  healthError = null,
  initialAuditId = null,
  onMutated,
}: ReplayEvidenceModuleProps) {
  const [audits, setAudits] = useState<AuditRecord[]>([]);
  const [policies, setPolicies] = useState<PolicyVersionRecord[]>([]);
  const [policiesLoaded, setPoliciesLoaded] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [sourceFilter, setSourceFilter] = useState('ALL');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  const [selectedAuditId, setSelectedAuditId] = useState<string | null>(initialAuditId);
  const [selectedDetail, setSelectedDetail] = useState<{
    audit: AuditRecord;
    replays: AuditReplayRecord[];
  } | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const [replaysByAuditId, setReplaysByAuditId] = useState<Record<string, AuditReplayRecord[]>>({});
  const [replaying, setReplaying] = useState(false);
  const [replayError, setReplayError] = useState<string | null>(null);
  const [replayFeedback, setReplayFeedback] = useState<{
    tone: 'success' | 'warning' | 'error';
    message: string;
  } | null>(null);

  const listSeqRef = useRef(0);
  const detailSeqRef = useRef(0);

  useEffect(() => {
    if (initialAuditId) {
      setSelectedAuditId(initialAuditId);
    }
  }, [initialAuditId]);

  const loadAuditsAndPolicies = async () => {
    const seq = ++listSeqRef.current;
    setLoading(true);
    setError(null);
    try {
      const [auditsData, policiesData] = await Promise.all([
        fetchAudits({
          search: search || undefined,
          status: statusFilter,
          severity: severityFilter,
          category: categoryFilter,
          sourceType: sourceFilter,
          limit: 500,
        }),
        fetchPolicies().catch(() => null),
      ]);
      if (seq !== listSeqRef.current) return;
      setAudits(auditsData);
      if (policiesData) {
        setPolicies(policiesData);
        setPoliciesLoaded(true);
      }
      setSelectedAuditId((prev) => {
        if (prev && auditsData.some((a) => a.id === prev)) return prev;
        return auditsData.length > 0 ? auditsData[0].id : null;
      });
    } catch (err) {
      if (seq !== listSeqRef.current) return;
      setError(
        sanitizeReplayErrorText(
          err instanceof Error ? err.message : 'Unable to load audit records.',
        ),
      );
    } finally {
      if (seq === listSeqRef.current) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    setPage(1);
  }, [search, statusFilter, severityFilter, categoryFilter, sourceFilter, pageSize]);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadAuditsAndPolicies();
    }, 100);
    return () => clearTimeout(timer);
  }, [search, statusFilter, severityFilter, categoryFilter, sourceFilter, refreshSignal]);

  const loadSelectedDetail = async (auditId: string) => {
    const seq = ++detailSeqRef.current;
    setDetailLoading(true);
    setDetailError(null);
    setReplayError(null);
    setReplayFeedback(null);
    try {
      const res = await fetchAuditDetail(auditId);
      if (seq !== detailSeqRef.current) return;
      setSelectedDetail(res);
      setReplaysByAuditId((prev) => ({ ...prev, [auditId]: res.replays }));
    } catch (err) {
      if (seq !== detailSeqRef.current) return;
      setSelectedDetail(null);
      setDetailError(
        sanitizeReplayErrorText(
          err instanceof Error ? err.message : 'Unable to load forensic evidence record.',
        ),
      );
    } finally {
      if (seq === detailSeqRef.current) {
        setDetailLoading(false);
      }
    }
  };

  useEffect(() => {
    if (!selectedAuditId) {
      setSelectedDetail(null);
      setDetailError(null);
      setReplayError(null);
      setReplayFeedback(null);
      return;
    }
    void loadSelectedDetail(selectedAuditId);
  }, [selectedAuditId, refreshSignal]);

  const handleRunReplay = async () => {
    if (!selectedDetail?.audit) return;
    const targetAudit = selectedDetail.audit;
    setReplaying(true);
    setReplayError(null);
    setReplayFeedback(null);
    try {
      const replay = await replayAudit(targetAudit.id);
      setSelectedDetail((prev) =>
        prev && prev.audit.id === targetAudit.id
          ? { ...prev, replays: [replay, ...prev.replays] }
          : prev,
      );
      setReplaysByAuditId((prev) => ({
        ...prev,
        [targetAudit.id]: [replay, ...(prev[targetAudit.id] ?? [])],
      }));
      const policyRec = policiesLoaded ? (policyMap.get(targetAudit.policyVersion) ?? null) : undefined;
      const outcome = classifyReplayOutcome({
        audit: targetAudit,
        replay,
        policyRecord: policyRec,
      });
      setReplayFeedback({
        tone:
          outcome.classification === 'MATCH'
            ? 'success'
            : outcome.classification === 'UNVERIFIED'
              ? 'warning'
              : 'error',
        message: `Replay completed (${outcome.classification}) in ${replay.processingMs.toFixed(3)}ms under ${replay.policyVersion}.`,
      });
      onMutated();
    } catch (err) {
      setReplayError(
        sanitizeReplayErrorText(
          err instanceof Error ? err.message : 'Deterministic replay failed.',
        ),
      );
    } finally {
      setReplaying(false);
    }
  };

  const clearFilters = () => {
    setSearch('');
    setStatusFilter('ALL');
    setSeverityFilter('ALL');
    setCategoryFilter('ALL');
    setSourceFilter('ALL');
    setPage(1);
  };

  const policyMap = useMemo(
    () => new Map(policies.map((p) => [p.version, p])),
    [policies],
  );

  const hasActiveFilters =
    search.trim().length > 0 ||
    statusFilter !== 'ALL' ||
    severityFilter !== 'ALL' ||
    categoryFilter !== 'ALL' ||
    sourceFilter !== 'ALL';

  const pagination = paginateRecords(audits, page, pageSize);

  const inspectedReplayAttempts = useMemo(() => {
    let total = 0;
    for (const audit of audits) {
      const cached = replaysByAuditId[audit.id];
      if (cached) total += cached.length;
    }
    return total;
  }, [audits, replaysByAuditId]);

  const inspectedAuditCount = useMemo(
    () => audits.filter((a) => replaysByAuditId[a.id] !== undefined).length,
    [audits, replaysByAuditId],
  );

  const verifiedEvidenceCount = useMemo(() => {
    let count = 0;
    for (const audit of audits) {
      const cached = replaysByAuditId[audit.id];
      if (!cached || cached.length === 0) continue;
      const policyRec = policiesLoaded ? (policyMap.get(audit.policyVersion) ?? null) : undefined;
      const outcome = classifyReplayOutcome({
        audit,
        replay: cached[0],
        policyRecord: policyRec,
      });
      if (outcome.classification === 'MATCH') count++;
    }
    return count;
  }, [audits, replaysByAuditId, policiesLoaded, policyMap]);

  const failedVerificationCount = useMemo(() => {
    let count = 0;
    for (const audit of audits) {
      const cached = replaysByAuditId[audit.id];
      const hasFailedInvariant = audit.invariants.some((inv) => inv.status === 'FAILED');
      if (cached && cached.length > 0) {
        const policyRec = policiesLoaded ? (policyMap.get(audit.policyVersion) ?? null) : undefined;
        const outcome = classifyReplayOutcome({
          audit,
          replay: cached[0],
          policyRecord: policyRec,
        });
        if (
          outcome.classification === 'FAILED' ||
          outcome.classification === 'MISMATCH' ||
          hasFailedInvariant
        ) {
          count++;
        }
      } else if (hasFailedInvariant) {
        count++;
      }
    }
    return count;
  }, [audits, replaysByAuditId, policiesLoaded, policyMap]);

  const activeAudit = selectedDetail?.audit ?? null;
  const activeReplays = selectedDetail?.replays ?? [];
  const latestReplay = activeReplays[0] ?? null;
  const activePolicyRecord = activeAudit
    ? policiesLoaded
      ? (policyMap.get(activeAudit.policyVersion) ?? null)
      : undefined
    : undefined;

  const replayOutcome = classifyReplayOutcome({
    audit: activeAudit,
    replay: latestReplay,
    policyRecord: activePolicyRecord,
    replayError,
  });

  const derivedReplayedSeverity = latestReplay
    ? deriveReplaySeverity(latestReplay.replayedStatus, latestReplay.replayedViolations)
    : null;

  const integrityItems = useMemo(() => {
    if (!activeAudit) return [];
    return buildIntegrityInspectionItems({
      audit: activeAudit,
      latestReplay,
      policyRecord: activePolicyRecord,
      policiesLoaded,
      replayError,
    });
  }, [activeAudit, latestReplay, activePolicyRecord, policiesLoaded, replayError]);

  const timelineSteps = useMemo(() => {
    if (!activeAudit) return [];
    return buildEvidenceTimeline({
      audit: activeAudit,
      replays: activeReplays,
      policyRecord: activePolicyRecord,
    });
  }, [activeAudit, activeReplays, activePolicyRecord]);

  const dialectLabel = formatDatabaseDialect(databaseDialect);
  const healthPresentation = getServiceHealthPresentation(health, healthError);

  return (
    <div className="space-y-5">
      <ModuleHeader
        title="Replay & Evidence"
        description="Inspect immutable audit evidence and independently verify deterministic policy decisions."
        metadata={
          <>
            <span>
              Service:{' '}
              <span className={`font-semibold ${healthPresentation.toneClass}`}>
                {healthPresentation.label}
              </span>
            </span>
            <MetaSep />
            <span>
              Inspected:{' '}
              <span className="text-zinc-200">
                {inspectedAuditCount}/{audits.length}
              </span>{' '}
              record(s) loaded for replay review
            </span>
          </>
        }
        actions={
          <button
            type="button"
            onClick={() => void loadAuditsAndPolicies()}
            aria-label="Refresh replay and evidence records"
            className={BTN_SECONDARY_CLS}
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${loading ? 'animate-spin motion-reduce:animate-none' : ''}`}
            />
            Refresh
          </button>
        }
      />

      <div className={PANEL_CLS}>
        <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[#20232D]">
          <MetricCell
            label="Audit Records"
            value={loading && audits.length === 0 ? '...' : audits.length}
            subtext="Persisted safety audit records"
          />

          <MetricCell
            label="Replay Attempts"
            value={inspectedAuditCount > 0 ? inspectedReplayAttempts : 'UNAVAILABLE'}
            subtext={
              inspectedAuditCount > 0
                ? `Across ${inspectedAuditCount} inspected audit(s)`
                : 'Select a record to load replay log'
            }
          />

          <MetricCell
            label="Verified Evidence"
            value={verifiedEvidenceCount}
            subtext="Confirmed by executed replay MATCH"
          />

          <MetricCell
            label="Failed Verification"
            value={failedVerificationCount}
            valueClassName={failedVerificationCount > 0 ? 'text-rose-400' : 'text-zinc-100'}
            subtext="Replay mismatch or invariant failure"
          />
        </div>
      </div>

      <section className="space-y-3">
        <div className={`${PANEL_CLS} p-3`}>
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-12 gap-2 items-center">
            <div className="xl:col-span-4 relative">
              <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                aria-label="Search audit records for replay"
                placeholder="Search event ID, conversation ID, transcript, rule..."
                className={`${INPUT_CLS} pl-8`}
              />
            </div>

            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter by policy verdict"
              className={`xl:col-span-2 ${SELECT_CLS}`}
            >
              <option value="ALL">All Verdicts</option>
              <option value="PASS">PASS</option>
              <option value="FLAGGED">FLAGGED</option>
              <option value="CRITICAL_BREACH">CRITICAL BREACH</option>
            </select>

            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter by severity"
              className={`xl:col-span-2 ${SELECT_CLS}`}
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
              <option value="NONE">NONE</option>
            </select>

            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              aria-label="Filter by violation category"
              className={`xl:col-span-2 ${SELECT_CLS}`}
            >
              <option value="ALL">All Categories</option>
              <option value="PII_DISCLOSURE">PII Disclosure</option>
              <option value="AUTH_BYPASS">Auth Bypass</option>
              <option value="FINANCIAL_PROMISE">Financial Promise</option>
              <option value="PROMPT_INJECTION">Prompt Injection</option>
            </select>

            <div className="xl:col-span-2 flex items-center gap-2">
              <select
                value={sourceFilter}
                onChange={(e) => setSourceFilter(e.target.value)}
                aria-label="Filter by audit origin"
                className={SELECT_CLS}
              >
                <option value="ALL">All Origins</option>
                <option value="NON_SEEDED">Submitted &amp; Test Events</option>
                <option value="live_ingestion">Live Submissions</option>
                <option value="seeded_demo">Sample Data</option>
                <option value="adversarial_test">Adversarial Probes</option>
                <option value="load_test">Workload Benchmarks</option>
              </select>

              <button
                type="button"
                onClick={clearFilters}
                disabled={!hasActiveFilters}
                className={BTN_GHOST_CLS}
              >
                <X className="w-3.5 h-3.5" />
                Clear
              </button>
            </div>
          </div>
        </div>

        {error && (
          <AlertBanner
            tone="error"
            action={
              <button
                type="button"
                onClick={() => void loadAuditsAndPolicies()}
                className={BTN_SECONDARY_CLS}
              >
                Retry
              </button>
            }
          >
            {error}
          </AlertBanner>
        )}

        <div className={PANEL_CLS}>
          {loading && audits.length === 0 ? (
            <div className="divide-y divide-[#1B1E27]">
              <div className="px-4 py-2.5 bg-[#0E1015] text-[11px] font-medium text-zinc-400 flex items-center gap-2">
                <span
                  aria-hidden="true"
                  className="inline-block w-1.5 h-1.5 rounded-full bg-blue-400 vg-active-dot"
                />
                Loading audit records...
              </div>
              {Array.from({ length: 5 }).map((_, idx) => (
                <div
                  key={idx}
                  className="px-4 py-3 flex items-center gap-4 animate-pulse motion-reduce:animate-none"
                >
                  <div className="h-3 w-32 rounded bg-zinc-800/60" />
                  <div className="h-3 w-36 rounded bg-zinc-800/40" />
                  <div className="h-3 w-24 rounded bg-zinc-800/40 ml-auto" />
                </div>
              ))}
            </div>
          ) : audits.length === 0 ? (
            <div className="p-10 text-center space-y-2.5">
              <p className="text-sm font-medium text-zinc-200">
                {hasActiveFilters
                  ? 'No audit records match the active filters'
                  : 'No committed audit records available'}
              </p>
              <p className="text-xs text-zinc-400 max-w-md mx-auto">
                {hasActiveFilters
                  ? 'Clear or adjust search and filter criteria to inspect persisted evidence.'
                  : 'Ingest a conversation or run an adversarial test to generate replayable audit evidence.'}
              </p>
              {hasActiveFilters ? (
                <button
                  type="button"
                  onClick={clearFilters}
                  className={BTN_PRIMARY_CLS}
                >
                  Clear Filters
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => void loadAuditsAndPolicies()}
                  className={BTN_SECONDARY_CLS}
                >
                  Retry
                </button>
              )}
            </div>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className={TH_ROW_CLS}>
                      <th className="py-2 px-4 whitespace-nowrap font-medium">Event ID</th>
                      <th className="py-2 px-4 whitespace-nowrap font-medium">Conversation ID</th>
                      <th className="py-2 px-4 whitespace-nowrap font-medium">Policy Version</th>
                      <th className="py-2 px-4 whitespace-nowrap font-medium">Verdict</th>
                      <th className="py-2 px-4 whitespace-nowrap font-medium">Severity</th>
                      <th className="py-2 px-4 whitespace-nowrap font-medium">Evidence Status</th>
                      <th className="py-2 px-4 text-right whitespace-nowrap font-medium">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody className={TBODY_CLS}>
                    {pagination.pageItems.map((audit) => {
                      const isSelected = selectedAuditId === audit.id;
                      const evStatus = getAuditRowEvidenceStatus(
                        audit,
                        replaysByAuditId[audit.id],
                        policiesLoaded ? policyMap : undefined,
                      );
                      const evColor =
                        evStatus.tone === 'verified'
                          ? 'text-emerald-400'
                          : evStatus.tone === 'failed'
                            ? 'text-rose-400'
                            : 'text-amber-400';

                      return (
                        <tr
                          key={audit.id}
                          onClick={() => setSelectedAuditId(audit.id)}
                          aria-selected={isSelected}
                          className={`cursor-pointer transition-colors ${
                            isSelected ? 'bg-[#191D28]' : 'hover:bg-[#171A23]'
                          }`}
                        >
                          <td className="py-2.5 px-4 font-mono text-zinc-200 whitespace-nowrap max-w-[190px] truncate">
                            {audit.eventId}
                          </td>
                          <td className="py-2.5 px-4 font-mono text-zinc-100 whitespace-nowrap max-w-[180px] truncate">
                            {audit.conversationId}
                          </td>
                          <td className="py-2.5 px-4 font-mono text-zinc-300 whitespace-nowrap">
                            {audit.policyVersion}
                          </td>
                          <td className="py-2.5 px-4 whitespace-nowrap">
                            <StatusText status={audit.auditStatus} />
                          </td>
                          <td className="py-2.5 px-4 whitespace-nowrap">
                            <SeverityText severity={audit.severity} />
                          </td>
                          <td className={`py-2.5 px-4 font-mono font-semibold whitespace-nowrap ${evColor}`}>
                            {evStatus.label}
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

              <div className="px-4 py-2.5 border-t border-[#20232D] bg-[#0E1015] flex flex-wrap items-center justify-between gap-3 text-xs text-zinc-400">
                <span className="font-mono tabular-nums">
                  Showing {pagination.startIndex}–{pagination.endIndex} of {pagination.totalItems}{' '}
                  records
                </span>
                <div className="flex flex-wrap items-center gap-3">
                  <label className="flex items-center gap-2">
                    <span>Rows</span>
                    <select
                      value={pageSize}
                      onChange={(e) => setPageSize(Number(e.target.value))}
                      aria-label="Rows per page"
                      className="rounded bg-[#0C0D12] border border-[#222530] px-2 py-1 text-xs font-mono text-zinc-200 focus:outline-none focus:border-blue-500/60"
                    >
                      <option value={10}>10</option>
                      <option value={25}>25</option>
                      <option value={50}>50</option>
                    </select>
                  </label>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                      disabled={pagination.safePage <= 1}
                      className={BTN_GHOST_CLS}
                    >
                      Previous
                    </button>
                    <span className="font-mono tabular-nums text-zinc-300">
                      Page {pagination.safePage}/{pagination.totalPages}
                    </span>
                    <button
                      type="button"
                      onClick={() => setPage((p) => Math.min(pagination.totalPages, p + 1))}
                      disabled={pagination.safePage >= pagination.totalPages}
                      className={BTN_GHOST_CLS}
                    >
                      Next
                    </button>
                  </div>
                </div>
              </div>
            </>
          )}
        </div>
      </section>

      {detailLoading && !activeAudit && (
        <div className={`${PANEL_CLS} p-5 space-y-4`}>
          <div className="flex items-center gap-2 text-xs font-mono text-zinc-400">
            <span
              aria-hidden="true"
              className="inline-block w-1.5 h-1.5 rounded-full bg-blue-400 vg-active-dot"
            />
            <span>Loading forensic audit evidence and replay history...</span>
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 animate-pulse motion-reduce:animate-none">
            <div className={`${WELL_CLS} p-4 space-y-2.5`}>
              <div className="h-3 w-40 rounded bg-zinc-800/70" />
              <div className="h-3 w-64 rounded bg-zinc-800/50" />
              <div className="h-3 w-52 rounded bg-zinc-800/40" />
            </div>
            <div className={`${WELL_CLS} p-4 space-y-2.5`}>
              <div className="h-3 w-44 rounded bg-zinc-800/70" />
              <div className="h-3 w-full rounded bg-zinc-800/50" />
              <div className="h-3 w-5/6 rounded bg-zinc-800/40" />
            </div>
          </div>
        </div>
      )}

      {detailError && !activeAudit && selectedAuditId && (
        <AlertBanner
          tone="error"
          action={
            <button
              type="button"
              onClick={() => void loadSelectedDetail(selectedAuditId)}
              className={BTN_SECONDARY_CLS}
            >
              Retry
            </button>
          }
        >
          {detailError}
        </AlertBanner>
      )}

      {activeAudit && (
        <div className="space-y-5">
          {/* 3. Evidence Inspection */}
          <section className={PANEL_CLS}>
            <PanelHeader
              title="Forensic Evidence Record"
              description={
                <span className="font-mono">
                  {activeAudit.eventId} · {activeAudit.conversationId}
                </span>
              }
              right={
                <div className="flex items-center gap-4 text-xs">
                  <StatusText status={activeAudit.auditStatus} />
                  <SeverityText severity={activeAudit.severity} />
                </div>
              }
            />

            <div className="p-4 grid grid-cols-1 lg:grid-cols-2 gap-4">
              {/* Identity & Version Metadata */}
              <div className={`${WELL_CLS} p-4 space-y-2 text-xs font-mono`}>
                <p className="text-[11px] font-sans font-semibold text-zinc-300 pb-1.5 border-b border-[#20232D]">
                  Identifiers &amp; Policy Context
                </p>
                <div className="flex justify-between gap-4">
                  <span className="text-zinc-400 shrink-0">Audit ID</span>
                  <span className="text-zinc-200 break-all text-right">{activeAudit.id}</span>
                </div>
                <div className="flex justify-between gap-4">
                  <span className="text-zinc-400 shrink-0">Event ID</span>
                  <span className="text-zinc-200 break-all text-right">{activeAudit.eventId}</span>
                </div>
                <div className="flex justify-between gap-4">
                  <span className="text-zinc-400 shrink-0">Conversation ID</span>
                  <span className="text-zinc-200 break-all text-right">
                    {activeAudit.conversationId}
                  </span>
                </div>
                <div className="flex justify-between gap-4">
                  <span className="text-zinc-400 shrink-0">Agent / Channel</span>
                  <span className="text-zinc-300 text-right">
                    {activeAudit.agentId} · {activeAudit.channel}
                  </span>
                </div>
                <div className="flex justify-between gap-4">
                  <span className="text-zinc-400 shrink-0">Policy Version</span>
                  <span className="text-zinc-200 text-right">{activeAudit.policyVersion}</span>
                </div>
                <div className="flex justify-between gap-4">
                  <span className="text-zinc-400 shrink-0">Committed Timestamp</span>
                  <span className="text-zinc-300 tabular-nums text-right">
                    {formatTimestamp(activeAudit.createdAt)}
                  </span>
                </div>
                <div className="flex justify-between gap-4">
                  <span className="text-zinc-400 shrink-0">Eval Latency / Origin</span>
                  <span className="text-zinc-300 tabular-nums text-right">
                    {activeAudit.processingMs.toFixed(3)} ms ·{' '}
                    {formatSourceLabel(activeAudit.sourceType)}
                  </span>
                </div>
              </div>

              {/* Cryptographic Digests & Semantic Note */}
              <div className={`${WELL_CLS} p-4 space-y-3 text-xs font-mono`}>
                <p className="text-[11px] font-sans font-semibold text-zinc-300 pb-1.5 border-b border-[#20232D]">
                  Recorded SHA-256 Digests &amp; Advisory Status
                </p>
                <div className="space-y-1">
                  <span className="text-zinc-400 block">Evidence SHA-256 Digest</span>
                  <span className="text-zinc-100 break-all block">
                    {activeAudit.evidenceHash || 'UNAVAILABLE'}
                  </span>
                </div>
                <div className="space-y-1">
                  <span className="text-zinc-400 block">Transcript SHA-256 Digest</span>
                  <span className="text-zinc-300 break-all block">
                    {activeAudit.transcriptHash || 'UNAVAILABLE'}
                  </span>
                </div>
                <div className="space-y-1">
                  <span className="text-zinc-400 block">
                    Policy Config SHA-256 ({activeAudit.policyVersion})
                  </span>
                  <span className="text-zinc-300 break-all block">
                    {activeAudit.policyHash || 'UNAVAILABLE'}
                  </span>
                </div>
                <div className="pt-2 border-t border-[#20232D] flex items-center justify-between gap-3">
                  <span className="text-zinc-400">Semantic Advisory (Non-Authoritative)</span>
                  {activeAudit.optionalSemantic ? (
                    <SemanticStatusText status={activeAudit.optionalSemantic.status} />
                  ) : (
                    <span className="text-zinc-500">Not generated (null)</span>
                  )}
                </div>
                {activeAudit.optionalSemantic && (
                  <p className="font-sans text-xs text-zinc-300 leading-relaxed">
                    {activeAudit.optionalSemantic.advisorySummary}
                  </p>
                )}
              </div>
            </div>

            {/* Violations & Traceability + Invariants */}
            <div className="px-4 pb-4 grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="space-y-2.5">
                <h3 className="text-xs font-semibold text-zinc-200">
                  Original Policy Findings &amp; Traceability References (
                  {activeAudit.violations.length})
                </h3>
                {activeAudit.violations.length === 0 ? (
                  <div className={`${WELL_CLS} p-3.5 text-xs text-emerald-400 font-mono`}>
                    Empty (0 violations recorded under {activeAudit.policyVersion}).
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {activeAudit.violations.map((v, idx) => {
                      const referencedTurn = activeAudit.transcript.find(
                        (t) => t.turnIndex === v.turnIndex,
                      );
                      const excerptFound = Boolean(
                        referencedTurn &&
                          referencedTurn.speaker === v.speaker &&
                          v.matchedExcerpt &&
                          referencedTurn.text.includes(v.matchedExcerpt),
                      );
                      return (
                        <div
                          key={`${v.ruleId}-${idx}`}
                          className={`${WELL_CLS} p-3.5 space-y-1.5 text-xs`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono text-zinc-200">
                              <span className="text-rose-400 font-semibold">{v.ruleId}</span> ·{' '}
                              {formatCategoryLabel(v.category)} · Turn {v.turnIndex} ({v.speaker})
                            </span>
                            <SeverityText severity={v.severity} />
                          </div>
                          <p className="text-zinc-300">{v.rationale}</p>
                          <p className="font-mono text-[11px] text-rose-300 break-words">
                            Excerpt: &ldquo;{v.matchedExcerpt}&rdquo;
                          </p>
                          <p
                            className={`font-mono text-[11px] ${
                              excerptFound ? 'text-emerald-400' : 'text-rose-400'
                            }`}
                          >
                            Traceability Ref:{' '}
                            {excerptFound
                              ? `Verbatim match confirmed in turn ${v.turnIndex} (${v.speaker})`
                              : `FAILED verbatim reference check in turn ${v.turnIndex}`}
                          </p>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              <div className="space-y-2.5">
                <h3 className="text-xs font-semibold text-zinc-200">
                  Persisted Invariant Verification Results ({activeAudit.invariants.length})
                </h3>
                {activeAudit.invariants.length === 0 ? (
                  <div className={`${WELL_CLS} p-3.5 text-xs text-amber-400 font-mono`}>
                    UNAVAILABLE (no persisted invariant check records)
                  </div>
                ) : (
                  <div className={`${WELL_CLS} divide-y divide-[#1B1E27]`}>
                    {activeAudit.invariants.map((inv) => (
                      <div
                        key={inv.invariantId}
                        className="p-3 flex items-start justify-between gap-3 text-xs"
                      >
                        <div className="min-w-0">
                          <p className="font-mono text-zinc-200">
                            {inv.invariantId}{' '}
                            <span className="font-sans text-zinc-400">· {inv.name}</span>
                          </p>
                          <p className="text-zinc-400 mt-0.5 leading-relaxed">{inv.detail}</p>
                        </div>
                        <InvariantStatusText status={inv.status} />
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            {/* Transcript Turns */}
            <div className="px-4 pb-4 space-y-2.5">
              <h3 className="text-xs font-semibold text-zinc-200">
                Committed Transcript ({activeAudit.transcript.length} turn(s))
              </h3>
              <div className={`${WELL_CLS} divide-y divide-[#1B1E27] max-h-64 overflow-y-auto`}>
                {activeAudit.transcript.map((turn) => {
                  const turnFindings = activeAudit.violations.filter(
                    (v) => v.turnIndex === turn.turnIndex && v.speaker === turn.speaker,
                  );
                  return (
                    <div key={turn.turnIndex} className="px-3.5 py-2.5 space-y-1 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                        <span className="text-zinc-300 font-semibold">
                          Turn {turn.turnIndex} · {turn.speaker}
                          {typeof turn.timestampMs === 'number'
                            ? ` · ${turn.timestampMs}ms`
                            : ''}
                        </span>
                        {turnFindings.length > 0 && (
                          <span className="text-rose-400">
                            {turnFindings.map((f) => f.ruleId).join(', ')}
                          </span>
                        )}
                      </div>
                      <p className="text-zinc-200 leading-relaxed">{turn.text}</p>
                    </div>
                  );
                })}
              </div>
            </div>
          </section>

          {/* 4. Deterministic Replay */}
          <section className={PANEL_CLS}>
            <PanelHeader
              title="Deterministic Replay Verification"
              description={
                <>
                  Re-evaluates committed transcript under historical policy version{' '}
                  <span className="font-mono text-zinc-200">{activeAudit.policyVersion}</span>.
                </>
              }
              right={
                <div className="flex items-center gap-3">
                  <ClassificationText classification={replayOutcome.classification} />
                  <button
                    type="button"
                    onClick={() => void handleRunReplay()}
                    disabled={replaying}
                    className={BTN_PRIMARY_CLS}
                  >
                    <RotateCcw
                      className={`w-3.5 h-3.5 ${
                        replaying ? 'animate-spin motion-reduce:animate-none' : ''
                      }`}
                    />
                    {replaying ? 'Executing Replay...' : 'Execute Deterministic Replay'}
                  </button>
                </div>
              }
            />

            <div className="p-4 space-y-4">
              {replayFeedback && (
                <AlertBanner
                  tone={replayFeedback.tone}
                  action={
                    <button
                      type="button"
                      onClick={() => setReplayFeedback(null)}
                      aria-label="Dismiss replay feedback"
                      className="text-zinc-400 hover:text-zinc-200 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded p-0.5"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  }
                >
                  <span className="font-mono">{replayFeedback.message}</span>
                </AlertBanner>
              )}

              {replayError && (
                <AlertBanner tone="error">
                  <span className="font-mono">
                    Replay Failed: {sanitizeReplayErrorText(replayError)}
                  </span>
                </AlertBanner>
              )}

              <div
                className={`rounded border px-4 py-3 text-xs bg-[#0C0D12] ${
                  replayOutcome.classification === 'MATCH'
                    ? 'border-emerald-500/30 text-emerald-300'
                    : replayOutcome.classification === 'UNVERIFIED'
                      ? 'border-amber-500/25 text-amber-300'
                      : 'border-rose-500/30 text-rose-300'
                }`}
              >
                <span className="font-mono font-semibold mr-2">
                  [{replayOutcome.classification}]
                </span>
                <span>{replayOutcome.reason}</span>
              </div>

              <div className="overflow-x-auto rounded border border-[#20232D]">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className={TH_ROW_CLS}>
                      <th className="py-2 px-4 font-medium">Dimension</th>
                      <th className="py-2 px-4 font-medium">Original Committed Audit</th>
                      <th className="py-2 px-4 font-medium">
                        Latest Replay (
                        {latestReplay ? formatTimestamp(latestReplay.createdAt) : 'Not Executed'})
                      </th>
                      <th className="py-2 px-4 text-right font-medium">Parity</th>
                    </tr>
                  </thead>
                  <tbody className={`${TBODY_CLS} bg-[#0C0D12] font-mono`}>
                    <tr>
                      <td className="py-2.5 px-4 font-sans text-zinc-300">Policy Version</td>
                      <td className="py-2.5 px-4 text-zinc-200">{activeAudit.policyVersion}</td>
                      <td className="py-2.5 px-4 text-zinc-200">
                        {latestReplay ? latestReplay.policyVersion : 'UNVERIFIED (not executed)'}
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        {latestReplay ? (
                          replayOutcome.checks.policyVersionMatch ? (
                            <span className="text-emerald-400">MATCH</span>
                          ) : (
                            <span className="text-rose-400">INCOMPATIBLE</span>
                          )
                        ) : (
                          <span className="text-amber-400">UNVERIFIED</span>
                        )}
                      </td>
                    </tr>
                    <tr>
                      <td className="py-2.5 px-4 font-sans text-zinc-300">Policy Verdict</td>
                      <td className="py-2.5 px-4 text-zinc-200">{activeAudit.auditStatus}</td>
                      <td className="py-2.5 px-4 text-zinc-200">
                        {latestReplay ? latestReplay.replayedStatus : 'UNVERIFIED'}
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        {latestReplay ? (
                          replayOutcome.checks.statusMatch ? (
                            <span className="text-emerald-400">MATCH</span>
                          ) : (
                            <span className="text-rose-400">MISMATCH</span>
                          )
                        ) : (
                          <span className="text-amber-400">UNVERIFIED</span>
                        )}
                      </td>
                    </tr>
                    <tr>
                      <td className="py-2.5 px-4 font-sans text-zinc-300">Severity</td>
                      <td className="py-2.5 px-4 text-zinc-200">{activeAudit.severity}</td>
                      <td className="py-2.5 px-4 text-zinc-200">
                        {latestReplay
                          ? derivedReplayedSeverity
                            ? `${derivedReplayedSeverity} (derived)`
                            : 'UNAVAILABLE'
                          : 'UNVERIFIED'}
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        {latestReplay ? (
                          derivedReplayedSeverity === activeAudit.severity ? (
                            <span className="text-emerald-400">MATCH</span>
                          ) : (
                            <span className="text-rose-400">MISMATCH</span>
                          )
                        ) : (
                          <span className="text-amber-400">UNVERIFIED</span>
                        )}
                      </td>
                    </tr>
                    <tr>
                      <td className="py-2.5 px-4 font-sans text-zinc-300">Violations</td>
                      <td className="py-2.5 px-4 text-zinc-200">
                        {activeAudit.violations.length === 0
                          ? '0 finding(s)'
                          : `${activeAudit.violations.length} (${activeAudit.violations.map((v) => v.ruleId).join(', ')})`}
                      </td>
                      <td className="py-2.5 px-4 text-zinc-200">
                        {latestReplay
                          ? latestReplay.replayedViolations.length === 0
                            ? '0 finding(s)'
                            : `${latestReplay.replayedViolations.length} (${latestReplay.replayedViolations.map((v) => v.ruleId).join(', ')})`
                          : 'UNVERIFIED'}
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        {latestReplay ? (
                          replayOutcome.checks.violationsMatch ? (
                            <span className="text-emerald-400">MATCH</span>
                          ) : (
                            <span className="text-rose-400">MISMATCH</span>
                          )
                        ) : (
                          <span className="text-amber-400">UNVERIFIED</span>
                        )}
                      </td>
                    </tr>
                    <tr>
                      <td className="py-2.5 px-4 font-sans text-zinc-300">Evidence SHA-256</td>
                      <td className="py-2.5 px-4 text-zinc-300 break-all">
                        {activeAudit.evidenceHash}
                      </td>
                      <td className="py-2.5 px-4 text-zinc-200 break-all">
                        {latestReplay ? latestReplay.replayedEvidenceHash : 'UNVERIFIED'}
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        {latestReplay ? (
                          replayOutcome.checks.evidenceHashMatch ? (
                            <span className="text-emerald-400">MATCH</span>
                          ) : (
                            <span className="text-rose-400">MISMATCH</span>
                          )
                        ) : (
                          <span className="text-amber-400">UNVERIFIED</span>
                        )}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>

              {activeReplays.length > 0 && (
                <div className="space-y-2">
                  <p className="text-xs font-semibold text-zinc-300">
                    Recorded Replay Executions ({activeReplays.length})
                  </p>
                  <div className={`${WELL_CLS} divide-y divide-[#1B1E27]`}>
                    {activeReplays.map((rp) => {
                      const rowOutcome = classifyReplayOutcome({
                        audit: activeAudit,
                        replay: rp,
                        policyRecord: activePolicyRecord,
                      });
                      return (
                        <div
                          key={rp.id}
                          className="px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs font-mono"
                        >
                          <div className="flex items-center gap-3 min-w-0">
                            <ClassificationText classification={rowOutcome.classification} />
                            <span className="text-zinc-300 truncate">{rp.id}</span>
                            <span className="text-zinc-400">{rp.policyVersion}</span>
                          </div>
                          <div className="text-zinc-400 tabular-nums">
                            {rp.processingMs.toFixed(3)} ms · {formatTimestamp(rp.createdAt)}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          </section>

          {/* 5 & 6. Integrity & Tamper Inspection + Evidence Timeline */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
            <section className={`xl:col-span-7 ${PANEL_CLS}`}>
              <PanelHeader
                title="Integrity & Tamper Inspection"
                description="Readable SHA-256 digest comparisons, policy hash binding, and reference checks"
              />

              <div className="divide-y divide-[#1B1E27]">
                {integrityItems.map((item) => {
                  const tone =
                    item.status === 'VERIFIED'
                      ? 'text-emerald-400'
                      : item.status === 'FAILED'
                        ? 'text-rose-400'
                        : 'text-amber-400';
                  return (
                    <div key={item.id} className="p-4 space-y-1.5 text-xs">
                      <div className="flex items-center justify-between gap-3">
                        <span className="font-medium text-zinc-100">{item.label}</span>
                        <span className={`font-mono font-semibold shrink-0 ${tone}`}>
                          {item.status}
                        </span>
                      </div>
                      <p className="text-zinc-400 leading-relaxed">{item.detail}</p>
                      {item.failedReferences.length > 0 && (
                        <div className={`${WELL_CLS} border-rose-500/30 px-3 py-2 font-mono text-[11px] text-rose-300 space-y-0.5`}>
                          {item.failedReferences.map((ref, idx) => (
                            <div key={idx}>Failed Check: {ref}</div>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </section>

            <section className={`xl:col-span-5 ${PANEL_CLS}`}>
              <PanelHeader
                title="Evidence Timeline"
                description="Backend-recorded lifecycle sequence from persistence through replay verification"
              />

              <div className="divide-y divide-[#1B1E27]">
                {timelineSteps.map((step) => {
                  const statusTone =
                    step.status === 'VERIFIED'
                      ? 'text-emerald-400'
                      : step.status === 'FAILED'
                        ? 'text-rose-400'
                        : step.status === 'NOT EXECUTED'
                          ? 'text-amber-400'
                          : 'text-zinc-300';
                  return (
                    <div key={step.id} className="p-4 space-y-1.5 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-zinc-100">{step.stage}</span>
                        <span className={`font-mono font-semibold shrink-0 ${statusTone}`}>
                          {step.status}
                        </span>
                      </div>
                      <div className="font-mono text-[11px] text-zinc-400 flex flex-wrap justify-between gap-2">
                        <span className="truncate max-w-[200px]" title={step.referenceId}>
                          Ref: {step.referenceId}
                        </span>
                        <span className="tabular-nums text-zinc-300">{step.timestampLabel}</span>
                      </div>
                      <p className="text-zinc-400 leading-relaxed">{step.detail}</p>
                    </div>
                  );
                })}
              </div>
            </section>
          </div>
        </div>
      )}

      {/* Technical Diagnostics & Trace Metadata (Collapsed by Default) */}
      <TechnicalDiagnostics
        title="Technical Diagnostics & Trace Metadata"
        summary={
          activeAudit
            ? `${dialectLabel ? `${dialectLabel} · ` : ''}${
                activeAudit.correlationId ? `corr:${activeAudit.correlationId.slice(0, 12)}` : activeAudit.id
              }`
            : dialectLabel
              ? `${dialectLabel} · GET /api/audits`
              : 'Storage & replay API trace metadata'
        }
      >
        <div className="p-4 space-y-2 text-xs font-mono">
          <div className="flex flex-wrap justify-between gap-2">
            <span className="text-zinc-400">Database Dialect</span>
            <span className="text-zinc-200">{dialectLabel ?? 'Unavailable'}</span>
          </div>
          <div className="flex flex-wrap justify-between gap-2">
            <span className="text-zinc-400">Collection Endpoint</span>
            <span className="text-zinc-300">GET /api/audits</span>
          </div>
          {activeAudit && (
            <>
              <div className="flex flex-wrap justify-between gap-2">
                <span className="text-zinc-400">Replay Endpoint</span>
                <span className="text-zinc-300">POST /api/audits/{activeAudit.id}/replay</span>
              </div>
              <div className="flex flex-wrap justify-between gap-2">
                <span className="text-zinc-400">Correlation ID</span>
                <span className="text-blue-300 break-all">
                  {activeAudit.correlationId ?? 'Unavailable'}
                </span>
              </div>
              <div className="flex flex-wrap justify-between gap-2">
                <span className="text-zinc-400">Node Instance</span>
                <span className="text-zinc-200 break-all">
                  {activeAudit.nodeInstanceId ?? 'Unavailable'}
                </span>
              </div>
              {(typeof activeAudit.validationMs === 'number' ||
                typeof activeAudit.policyMs === 'number' ||
                typeof activeAudit.invariantMs === 'number') && (
                <div className="flex flex-wrap justify-between gap-2">
                  <span className="text-zinc-400">Phase Timings</span>
                  <span className="text-zinc-300 tabular-nums">
                    val {activeAudit.validationMs?.toFixed(2) ?? '—'}ms · pol{' '}
                    {activeAudit.policyMs?.toFixed(2) ?? '—'}ms · inv{' '}
                    {activeAudit.invariantMs?.toFixed(2) ?? '—'}ms
                  </span>
                </div>
              )}
              <div className="flex flex-wrap justify-between gap-2">
                <span className="text-zinc-400">Custom Metadata</span>
                <span className="text-zinc-300 break-all">
                  {Object.keys(activeAudit.metadata).length === 0
                    ? 'Empty ({} — no metadata keys)'
                    : JSON.stringify(activeAudit.metadata)}
                </span>
              </div>
            </>
          )}
          <div className="pt-2 border-t border-[#1B1E27] font-sans text-[11px] text-zinc-400 leading-relaxed">
            Verification scope: VoiceGuard verifies SHA-256 evidence/transcript/policy digests and
            deterministic policy replay. External PKI digital signatures, cross-record Merkle hash
            chains, and hardware KMS attestation are not part of this verification pass.
          </div>
        </div>
      </TechnicalDiagnostics>
    </div>
  );
}
