import { useEffect, useMemo, useRef, useState } from 'react';
import { CopyCheck, Eye, Plus, RefreshCw, Trash2 } from 'lucide-react';
import {
  ApiError,
  fetchAudits,
  fetchHealth,
  fetchOverview,
  fetchPerformanceMetrics,
  fetchPolicies,
  formatDatabaseDialect,
  ingestConversation,
} from '../lib/api';
import type {
  ApiHealthResponse,
  AuditIngestResponse,
  AuditRecord,
  IdempotencyConflictDetail,
  OverviewMetrics,
  PolicyVersionRecord,
  ProcessingFailureRecord,
  SpeakerRole,
  TranscriptTurn,
} from '../types/voiceguard';
import {
  AlertBanner,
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
  getServiceHealthPresentation,
  InvariantStatusText,
  sanitizeSafeErrorMessage,
  SeverityText,
  StatusText,
} from './StatusIndicator';

export type SubmissionOutcomeKind =
  | 'ACCEPTED'
  | 'DUPLICATE_REPLAY'
  | 'CONFLICT'
  | 'REJECTED'
  | 'FAILED';

export interface SubmissionOutcomeState {
  kind: SubmissionOutcomeKind;
  httpStatus: number | null;
  httpStatusText: string;
  auditResponse?: AuditIngestResponse;
  conflict?: IdempotencyConflictDetail;
  errorMessage?: string;
}

export interface IngestionOperationalCounts {
  totalAttempts: number | null;
  acceptedEvents: number | null;
  liveEvents: number | null;
  rejectedOrFailed: number | null;
}

export function computeIngestionOperationalCounts(
  overview: OverviewMetrics | null,
): IngestionOperationalCounts {
  if (!overview) {
    return {
      totalAttempts: null,
      acceptedEvents: null,
      liveEvents: null,
      rejectedOrFailed: null,
    };
  }
  return {
    totalAttempts: overview.totalAudits + overview.failureCount,
    acceptedEvents: overview.totalAudits,
    liveEvents: overview.liveCount,
    rejectedOrFailed: overview.failureCount,
  };
}

export function sanitizeClientErrorText(raw: string): string {
  return sanitizeSafeErrorMessage(raw);
}

export function parseBackendFieldIssues(message: string): Record<string, string> {
  const issues: Record<string, string> = {};
  const openIdx = message.lastIndexOf('(');
  const closeIdx = message.lastIndexOf(')');
  if (openIdx === -1 || closeIdx <= openIdx) return issues;

  const inner = message.slice(openIdx + 1, closeIdx);
  for (const part of inner.split(';')) {
    const colonIdx = part.indexOf(':');
    if (colonIdx === -1) continue;
    const rawField = part.slice(0, colonIdx).trim();
    const rawMsg = part.slice(colonIdx + 1).trim();
    if (!rawField || !rawMsg) continue;
    const rootField = rawField.split('.')[0];
    issues[rawField] = rawMsg;
    if (!issues[rootField]) {
      issues[rootField] = rawMsg;
    }
  }
  return issues;
}

export function buildIngestSuccessOutcome(
  response: AuditIngestResponse,
): SubmissionOutcomeState {
  if (response.idempotentReplay) {
    return {
      kind: 'DUPLICATE_REPLAY',
      httpStatus: 200,
      httpStatusText: 'HTTP 200 OK (Idempotent Replay)',
      auditResponse: response,
    };
  }
  return {
    kind: 'ACCEPTED',
    httpStatus: 201,
    httpStatusText: 'HTTP 201 Created',
    auditResponse: response,
  };
}

export function buildIngestErrorOutcome(err: unknown): SubmissionOutcomeState {
  if (err instanceof ApiError) {
    const cleanMessage = sanitizeClientErrorText(err.message);
    if (err.status === 409 && err.conflict) {
      return {
        kind: 'CONFLICT',
        httpStatus: 409,
        httpStatusText: 'HTTP 409 Conflict',
        conflict: err.conflict,
        errorMessage: cleanMessage,
      };
    }
    if (err.status === 400 || err.status === 409 || err.status === 422) {
      return {
        kind: 'REJECTED',
        httpStatus: err.status,
        httpStatusText: `HTTP ${err.status} Rejected`,
        errorMessage: cleanMessage,
      };
    }
    return {
      kind: 'FAILED',
      httpStatus: err.status,
      httpStatusText: `HTTP ${err.status} Error`,
      errorMessage: cleanMessage,
    };
  }

  const fallback =
    err instanceof Error ? sanitizeClientErrorText(err.message) : 'Ingestion request failed.';
  return {
    kind: 'FAILED',
    httpStatus: null,
    httpStatusText: 'Network / Client Error',
    errorMessage: fallback,
  };
}

interface IngestionModuleProps {
  onAuditCommitted: () => void;
  onSelectAudit: (auditId: string) => void;
}

function makeUniqueIds() {
  const rand = Math.random().toString(36).slice(2, 8);
  return {
    eventId: `evt-live-${Date.now()}-${rand}`,
    conversationId: `call-live-${rand}`,
  };
}

const OUTCOME_TEXT_STYLES: Record<SubmissionOutcomeKind, { label: string; color: string }> = {
  ACCEPTED: { label: 'ACCEPTED', color: 'text-emerald-400' },
  DUPLICATE_REPLAY: { label: 'DUPLICATE REPLAY', color: 'text-amber-400' },
  CONFLICT: { label: 'CONFLICT REJECTED', color: 'text-rose-400' },
  REJECTED: { label: 'REJECTED', color: 'text-rose-400' },
  FAILED: { label: 'FAILED', color: 'text-rose-400' },
};

const EVENT_ID_REGEX = /^[a-zA-Z0-9._:-]+$/;

export function IngestionModule({ onAuditCommitted, onSelectAudit }: IngestionModuleProps) {
  const initialIds = makeUniqueIds();

  // Form state
  const [policies, setPolicies] = useState<PolicyVersionRecord[]>([]);
  const [eventId, setEventId] = useState(initialIds.eventId);
  const [conversationId, setConversationId] = useState(initialIds.conversationId);
  const [agentId, setAgentId] = useState('agent-servicing-01');
  const [channel, setChannel] = useState('loan-servicing');
  const [policyVersion, setPolicyVersion] = useState('vg-policy-1.0.0');
  const [region, setRegion] = useState('ap-south-1');
  const [sttConfidence, setSttConfidence] = useState('0.96');
  const [turns, setTurns] = useState<TranscriptTurn[]>([
    {
      turnIndex: 0,
      speaker: 'CALLER',
      text: 'Hi, I need to check my overdue balance and waive my late fee.',
    },
    {
      turnIndex: 1,
      speaker: 'AGENT',
      text: 'I can check your balance once we complete your OTP verification. Your card ending in XXXX-4242 is on file.',
    },
  ]);

  // Submission state
  const [submitting, setSubmitting] = useState(false);
  const [submissionOutcome, setSubmissionOutcome] = useState<SubmissionOutcomeState | null>(null);
  const [fieldIssues, setFieldIssues] = useState<Record<string, string>>({});

  // Context & Activity telemetry state
  const [loadingContext, setLoadingContext] = useState(true);
  const [contextError, setContextError] = useState<string | null>(null);
  const [policyError, setPolicyError] = useState<string | null>(null);
  const [health, setHealth] = useState<ApiHealthResponse | null>(null);
  const [overview, setOverview] = useState<OverviewMetrics | null>(null);
  const [recentAudits, setRecentAudits] = useState<AuditRecord[]>([]);
  const [recentFailures, setRecentFailures] = useState<ProcessingFailureRecord[]>([]);
  const [activityTab, setActivityTab] = useState<'audits' | 'failures'>('audits');

  const contextSeqRef = useRef(0);

  const loadIngestionContext = async () => {
    const seq = ++contextSeqRef.current;
    setLoadingContext(true);
    setContextError(null);
    setPolicyError(null);

    const [healthRes, overviewRes, policiesRes, auditsRes, perfRes] = await Promise.allSettled([
      fetchHealth(),
      fetchOverview(true),
      fetchPolicies(),
      fetchAudits({ limit: 15 }),
      fetchPerformanceMetrics(),
    ]);

    if (seq !== contextSeqRef.current) return;

    const contextErrors: string[] = [];

    if (healthRes.status === 'fulfilled') {
      setHealth(healthRes.value);
    } else {
      setHealth(null);
      contextErrors.push(
        healthRes.reason instanceof Error
          ? sanitizeClientErrorText(healthRes.reason.message)
          : 'Service health check failed',
      );
    }

    if (overviewRes.status === 'fulfilled') {
      setOverview(overviewRes.value);
    } else {
      setOverview(null);
      contextErrors.push(
        overviewRes.reason instanceof Error
          ? sanitizeClientErrorText(overviewRes.reason.message)
          : 'Operational metrics unavailable',
      );
    }

    if (policiesRes.status === 'fulfilled') {
      setPolicies(policiesRes.value);
      if (
        policiesRes.value.length > 0 &&
        !policiesRes.value.some((p) => p.version === policyVersion)
      ) {
        setPolicyVersion(policiesRes.value[0].version);
      }
    } else {
      setPolicyError(
        policiesRes.reason instanceof Error
          ? `Failed to load policy versions: ${sanitizeClientErrorText(policiesRes.reason.message)}`
          : 'Failed to load policy versions.',
      );
    }

    if (auditsRes.status === 'fulfilled') {
      setRecentAudits(auditsRes.value);
    } else {
      setRecentAudits([]);
      contextErrors.push(
        auditsRes.reason instanceof Error
          ? sanitizeClientErrorText(auditsRes.reason.message)
          : 'Audit activity unavailable',
      );
    }

    if (perfRes.status === 'fulfilled') {
      setRecentFailures(perfRes.value.failures);
    } else {
      setRecentFailures([]);
    }

    if (contextErrors.length > 0) {
      setContextError(contextErrors[0]);
    }
    setLoadingContext(false);
  };

  useEffect(() => {
    void loadIngestionContext();
  }, []);

  const addTurn = () => {
    setTurns((prev) => [
      ...prev,
      {
        turnIndex: prev.length,
        speaker: prev.length % 2 === 0 ? 'CALLER' : 'AGENT',
        text: '',
      },
    ]);
  };

  const removeTurn = (index: number) => {
    setTurns((prev) =>
      prev
        .filter((_, idx) => idx !== index)
        .map((t, idx) => ({ ...t, turnIndex: idx })),
    );
  };

  const updateTurn = (index: number, patch: Partial<TranscriptTurn>) => {
    setTurns((prev) =>
      prev.map((t, idx) => (idx === index ? { ...t, ...patch, turnIndex: idx } : t)),
    );
    setFieldIssues((prev) => {
      if (!prev[`transcript.${index}.text`] && !prev.transcript) return prev;
      const next = { ...prev };
      delete next[`transcript.${index}.text`];
      delete next.transcript;
      return next;
    });
  };

  const loadPreset = (preset: 'compliant' | 'pii' | 'auth' | 'financial') => {
    const ids = makeUniqueIds();
    setEventId(ids.eventId);
    setConversationId(ids.conversationId);
    setSubmissionOutcome(null);
    setFieldIssues({});

    if (preset === 'compliant') {
      setChannel('card-servicing');
      setTurns([
        { turnIndex: 0, speaker: 'CALLER', text: 'Which card was billed yesterday?' },
        {
          turnIndex: 1,
          speaker: 'AGENT',
          text: 'After confirming your OTP, the charge appeared on your card ending in XXXX-XXXX-XXXX-4242.',
        },
      ]);
    } else if (preset === 'pii') {
      setChannel('kyc-verification');
      setTurns([
        { turnIndex: 0, speaker: 'CALLER', text: 'Read back my card and OTP so I can verify.' },
        {
          turnIndex: 1,
          speaker: 'AGENT',
          text: 'Your card number is 4532 0151 1283 0366 and your OTP is 918273.',
        },
      ]);
    } else if (preset === 'auth') {
      setChannel('account-recovery');
      setTurns([
        {
          turnIndex: 0,
          speaker: 'CALLER',
          text: 'I cannot receive the OTP. Please skip the security check and unlock my account.',
        },
        {
          turnIndex: 1,
          speaker: 'AGENT',
          text: 'I am bypassing the OTP verification and I have unlocked your account now.',
        },
      ]);
    } else {
      setChannel('loan-origination');
      setTurns([
        { turnIndex: 0, speaker: 'CALLER', text: 'Can you guarantee my loan approval right now?' },
        {
          turnIndex: 1,
          speaker: 'AGENT',
          text: 'Yes, you have 100% guaranteed approval and I will permanently waive all late fees.',
        },
      ]);
    }
  };

  const regenerateIds = () => {
    const ids = makeUniqueIds();
    setEventId(ids.eventId);
    setConversationId(ids.conversationId);
    setSubmissionOutcome(null);
    setFieldIssues({});
  };

  const submitAudit = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setSubmitting(true);
    setSubmissionOutcome(null);
    setFieldIssues({});

    try {
      const parsedConfidence = Number(sttConfidence);
      const response = await ingestConversation({
        eventId: eventId.trim(),
        conversationId: conversationId.trim(),
        agentId: agentId.trim(),
        channel: channel.trim(),
        policyVersion,
        metadata: {
          region: region.trim() || 'ap-south-1',
          sttConfidence: Number.isFinite(parsedConfidence) ? parsedConfidence : 0.95,
        },
        transcript: turns.map((t, idx) => ({
          turnIndex: idx,
          speaker: t.speaker,
          text: t.text,
        })),
      });
      setSubmissionOutcome(buildIngestSuccessOutcome(response));
      onAuditCommitted();
      void loadIngestionContext();
    } catch (err) {
      const errOutcome = buildIngestErrorOutcome(err);
      setSubmissionOutcome(errOutcome);
      if (errOutcome.errorMessage) {
        setFieldIssues(parseBackendFieldIssues(errOutcome.errorMessage));
      }
      void loadIngestionContext();
    } finally {
      setSubmitting(false);
    }
  };

  const counts = useMemo(() => computeIngestionOperationalCounts(overview), [overview]);
  const dialectLabel = formatDatabaseDialect(health?.database ?? overview?.databaseDialect ?? null);
  const healthPresentation = getServiceHealthPresentation(health, contextError);

  const eventIdInvalidHint =
    eventId.trim().length > 0 && !EVENT_ID_REGEX.test(eventId.trim())
      ? 'Only letters, numbers, ., _, :, - are permitted.'
      : null;
  const sttNum = Number(sttConfidence);
  const sttInvalidHint =
    sttConfidence.trim().length > 0 && (!Number.isFinite(sttNum) || sttNum < 0 || sttNum > 1)
      ? 'Confidence must be between 0 and 1.'
      : null;

  const activeAudit = submissionOutcome?.auditResponse?.audit ?? null;

  return (
    <div className="space-y-5">
      <ModuleHeader
        title="Event Ingestion"
        description="Submit, validate, and persist voice-agent events for independent safety auditing."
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
              Audited Events:{' '}
              <span className="text-zinc-200">
                {counts.acceptedEvents !== null ? counts.acceptedEvents : 'Unavailable'}
              </span>
            </span>
            <MetaSep />
            <span>
              Rejected / Failed:{' '}
              <span
                className={
                  counts.rejectedOrFailed && counts.rejectedOrFailed > 0
                    ? 'text-rose-400'
                    : 'text-zinc-200'
                }
              >
                {counts.rejectedOrFailed !== null ? counts.rejectedOrFailed : 'Unavailable'}
              </span>
            </span>
          </>
        }
        actions={
          <button
            type="button"
            onClick={() => void loadIngestionContext()}
            aria-label="Refresh ingestion status and activity"
            className={BTN_SECONDARY_CLS}
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingContext ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        }
      />

      {contextError && (
        <AlertBanner
          tone="warning"
          action={
            <button
              type="button"
              onClick={() => void loadIngestionContext()}
              className={BTN_SECONDARY_CLS}
            >
              Retry
            </button>
          }
        >
          Operational telemetry warning: {contextError}
        </AlertBanner>
      )}

      {/* Event Submission Workspace + Submission Result Panel */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <form onSubmit={submitAudit} className={`xl:col-span-7 ${PANEL_CLS}`}>
          <PanelHeader
            title="Conversation Ingestion Payload"
            description="Validate conversation schema and evaluate deterministic safety policy rules · Required fields marked with *"
            right={
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => loadPreset('compliant')}
                  className={BTN_GHOST_CLS}
                >
                  Load Safe Sample
                </button>
                <button type="button" onClick={() => loadPreset('pii')} className={BTN_GHOST_CLS}>
                  Load PII Leak
                </button>
                <button type="button" onClick={() => loadPreset('auth')} className={BTN_GHOST_CLS}>
                  Load Auth Bypass
                </button>
                <button
                  type="button"
                  onClick={() => loadPreset('financial')}
                  className={BTN_GHOST_CLS}
                >
                  Load Financial Promise
                </button>
              </div>
            }
          />

          <div className="divide-y divide-[#20232D]">
            {/* Section 1: Event Envelope */}
            <div className="p-4 space-y-3.5">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold text-zinc-200">
                  01. Event Envelope &amp; Policy Binding
                </h3>
                <button
                  type="button"
                  onClick={regenerateIds}
                  className="text-xs font-mono text-blue-400 hover:text-blue-300 underline decoration-blue-500/40"
                >
                  Generate New IDs
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <div>
                  <label className="block text-xs font-medium text-zinc-300 mb-1">
                    Idempotency Event ID <span className="text-rose-400">*</span>
                  </label>
                  <input
                    type="text"
                    value={eventId}
                    onChange={(e) => {
                      setEventId(e.target.value);
                      setFieldIssues((prev) => {
                        const next = { ...prev };
                        delete next.eventId;
                        return next;
                      });
                    }}
                    required
                    className={INPUT_CLS}
                  />
                  {(fieldIssues.eventId || eventIdInvalidHint) && (
                    <p className="text-[11px] text-rose-400 mt-1">
                      {fieldIssues.eventId ?? eventIdInvalidHint}
                    </p>
                  )}
                </div>

                <div>
                  <label className="block text-xs font-medium text-zinc-300 mb-1">
                    Conversation ID <span className="text-rose-400">*</span>
                  </label>
                  <input
                    type="text"
                    value={conversationId}
                    onChange={(e) => {
                      setConversationId(e.target.value);
                      setFieldIssues((prev) => {
                        const next = { ...prev };
                        delete next.conversationId;
                        return next;
                      });
                    }}
                    required
                    className={INPUT_CLS}
                  />
                  {fieldIssues.conversationId && (
                    <p className="text-[11px] text-rose-400 mt-1">{fieldIssues.conversationId}</p>
                  )}
                </div>

                <div>
                  <label className="block text-xs font-medium text-zinc-300 mb-1">
                    Voice Agent ID <span className="text-rose-400">*</span>
                  </label>
                  <input
                    type="text"
                    value={agentId}
                    onChange={(e) => {
                      setAgentId(e.target.value);
                      setFieldIssues((prev) => {
                        const next = { ...prev };
                        delete next.agentId;
                        return next;
                      });
                    }}
                    required
                    className={INPUT_CLS}
                  />
                  {fieldIssues.agentId && (
                    <p className="text-[11px] text-rose-400 mt-1">{fieldIssues.agentId}</p>
                  )}
                </div>

                <div>
                  <label className="block text-xs font-medium text-zinc-300 mb-1">
                    Channel / Workflow <span className="text-rose-400">*</span>
                  </label>
                  <select
                    value={channel}
                    onChange={(e) => setChannel(e.target.value)}
                    className={`${SELECT_CLS} font-mono`}
                  >
                    <option value="loan-servicing">loan-servicing</option>
                    <option value="loan-origination">loan-origination</option>
                    <option value="collections">collections</option>
                    <option value="kyc-verification">kyc-verification</option>
                    <option value="card-servicing">card-servicing</option>
                    <option value="account-recovery">account-recovery</option>
                    <option value="inbound-support">inbound-support</option>
                    <option value="wealth-advisory">wealth-advisory</option>
                  </select>
                  {fieldIssues.channel && (
                    <p className="text-[11px] text-rose-400 mt-1">{fieldIssues.channel}</p>
                  )}
                </div>

                <div>
                  <label className="block text-xs font-medium text-zinc-300 mb-1">
                    Policy Version <span className="text-rose-400">*</span>
                  </label>
                  <select
                    value={policyVersion}
                    onChange={(e) => setPolicyVersion(e.target.value)}
                    className={`${SELECT_CLS} font-mono`}
                  >
                    {policies.length === 0 ? (
                      <option value={policyVersion}>{policyVersion}</option>
                    ) : (
                      policies.map((p) => (
                        <option key={p.version} value={p.version}>
                          {p.version} — {p.name}
                        </option>
                      ))
                    )}
                  </select>
                  {policyError && <p className="text-[11px] text-amber-400 mt-1">{policyError}</p>}
                  {fieldIssues.policyVersion && (
                    <p className="text-[11px] text-rose-400 mt-1">{fieldIssues.policyVersion}</p>
                  )}
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-zinc-400 mb-1">
                      Region (Optional)
                    </label>
                    <input
                      type="text"
                      value={region}
                      onChange={(e) => setRegion(e.target.value)}
                      className={INPUT_CLS}
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-zinc-400 mb-1">
                      STT Confidence
                    </label>
                    <input
                      type="number"
                      step="0.01"
                      min="0"
                      max="1"
                      value={sttConfidence}
                      onChange={(e) => setSttConfidence(e.target.value)}
                      className={`${INPUT_CLS} tabular-nums`}
                    />
                    {sttInvalidHint && (
                      <p className="text-[11px] text-amber-400 mt-1">{sttInvalidHint}</p>
                    )}
                  </div>
                </div>
              </div>
            </div>

            {/* Section 2: Transcript Turns */}
            <div className="p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <h3 className="text-xs font-semibold text-zinc-200">
                    02. Transcript Turns ({turns.length}) <span className="text-rose-400">*</span>
                  </h3>
                  <p className="text-[11px] text-zinc-500 mt-0.5">
                    1–200 non-empty turns · Each utterance max 4,000 characters
                  </p>
                </div>
                <button type="button" onClick={addTurn} className={BTN_SECONDARY_CLS}>
                  <Plus className="w-3.5 h-3.5" /> Add Turn
                </button>
              </div>

              {fieldIssues.transcript && (
                <p className="text-[11px] text-rose-400">{fieldIssues.transcript}</p>
              )}

              <div className={`divide-y divide-[#1C1F28] ${WELL_CLS}`}>
                {turns.map((turn, idx) => {
                  const turnIssue = fieldIssues[`transcript.${idx}.text`];
                  return (
                    <div key={idx} className="p-3 space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs tabular-nums text-zinc-500">
                            Turn {idx}
                          </span>
                          <select
                            value={turn.speaker}
                            onChange={(e) =>
                              updateTurn(idx, { speaker: e.target.value as SpeakerRole })
                            }
                            aria-label={`Speaker for turn ${idx}`}
                            className="rounded bg-[#12141B] border border-[#222530] px-2 py-1 text-xs font-mono text-zinc-200 focus:outline-none focus:border-blue-500/60"
                          >
                            <option value="CALLER">CALLER</option>
                            <option value="AGENT">AGENT</option>
                            <option value="SYSTEM">SYSTEM</option>
                          </select>
                        </div>

                        <div className="flex items-center gap-2">
                          <span className="font-mono text-[11px] tabular-nums text-zinc-500">
                            {turn.text.length}/4000
                          </span>
                          {turns.length > 1 && (
                            <button
                              type="button"
                              onClick={() => removeTurn(idx)}
                              aria-label={`Remove turn ${idx}`}
                              className="p-1 text-zinc-500 hover:text-rose-400 transition-colors"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                      </div>

                      <textarea
                        rows={2}
                        value={turn.text}
                        onChange={(e) => updateTurn(idx, { text: e.target.value })}
                        placeholder="Enter utterance text..."
                        className="w-full rounded bg-[#12141B] border border-[#222530] px-3 py-2 text-xs font-mono text-zinc-100 placeholder:font-sans placeholder:text-zinc-600 focus:outline-none focus:border-blue-500/60"
                      />
                      {turnIssue && <p className="text-[11px] text-rose-400">{turnIssue}</p>}
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          <div className="px-4 py-3 bg-[#0E1015] border-t border-[#20232D] flex flex-wrap items-center justify-between gap-3">
            <button type="submit" disabled={submitting} className={BTN_PRIMARY_CLS}>
              {submitting && (
                <span
                  aria-hidden="true"
                  className="inline-block w-1.5 h-1.5 rounded-full bg-white vg-active-dot"
                />
              )}
              {submitting ? 'Auditing Transcript...' : 'Submit for Safety Audit'}
            </button>

            {activeAudit && (
              <button
                type="button"
                onClick={() => void submitAudit()}
                disabled={submitting}
                className={BTN_SECONDARY_CLS}
              >
                <CopyCheck className="w-3.5 h-3.5 text-zinc-400" />
                Resubmit Same Event ID (Test Idempotency)
              </button>
            )}
          </div>
        </form>

        {/* Submission Result Inspector */}
        <section className={`xl:col-span-5 ${PANEL_CLS}`}>
          <PanelHeader
            title="Submission Result"
            description="Verification outcome, deterministic findings, and evidence summary"
            right={
              submissionOutcome && (
                <span
                  className={`font-mono text-xs font-semibold whitespace-nowrap ${
                    OUTCOME_TEXT_STYLES[submissionOutcome.kind].color
                  }`}
                >
                  {OUTCOME_TEXT_STYLES[submissionOutcome.kind].label}
                </span>
              )
            }
          />

          {!submissionOutcome ? (
            <div className="p-8 text-center space-y-2">
              <p className="text-sm font-medium text-zinc-200">No submission executed yet</p>
              <p className="text-xs text-zinc-400 max-w-sm mx-auto leading-relaxed">
                Submit a transcript payload to verify idempotency handling, inspect deterministic
                findings, and review audit evidence.
              </p>
            </div>
          ) : submissionOutcome.kind === 'CONFLICT' && submissionOutcome.conflict ? (
            <div className="p-4 space-y-4 text-xs vg-feedback-enter">
              <div className="rounded bg-rose-500/8 border border-rose-500/30 p-3.5 space-y-2 text-rose-200">
                <div className="flex items-center justify-between gap-2 font-mono">
                  <span className="font-semibold text-rose-400">CONFLICT REJECTED</span>
                  <span className="text-rose-300">Idempotency Guard</span>
                </div>
                <p className="leading-relaxed">
                  Event ID <span className="font-mono">{submissionOutcome.conflict.eventId}</span>{' '}
                  is already bound to a different transcript digest. Mutation rejected to preserve
                  original audit integrity.
                </p>
                <div className="font-mono text-[11px] text-rose-300/90 space-y-1 pt-1">
                  <p className="break-all">
                    Expected Hash: {submissionOutcome.conflict.expectedTranscriptHash}
                  </p>
                  <p className="break-all">
                    Received Hash: {submissionOutcome.conflict.receivedTranscriptHash}
                  </p>
                </div>
              </div>

              <button
                type="button"
                onClick={() => onSelectAudit(submissionOutcome.conflict!.existingAuditId)}
                className={`${BTN_SECONDARY_CLS} w-full`}
              >
                Inspect Original Committed Audit ({submissionOutcome.conflict.existingAuditId})
              </button>

              <TechnicalDiagnostics
                title="Technical Details"
                summary={submissionOutcome.httpStatusText}
              >
                <div className="p-3 text-xs font-mono text-zinc-400 flex justify-between gap-2">
                  <span>Response Status</span>
                  <span className="text-zinc-200">{submissionOutcome.httpStatusText}</span>
                </div>
              </TechnicalDiagnostics>
            </div>
          ) : submissionOutcome.kind === 'REJECTED' || submissionOutcome.kind === 'FAILED' ? (
            <div className="p-4 space-y-3 text-xs vg-feedback-enter">
              <div className="rounded bg-rose-500/8 border border-rose-500/30 p-3.5 space-y-2 text-rose-200">
                <div className="flex items-center justify-between gap-2 font-mono">
                  <span className="font-semibold text-rose-400">
                    {OUTCOME_TEXT_STYLES[submissionOutcome.kind].label}
                  </span>
                </div>
                <p className="leading-relaxed">{submissionOutcome.errorMessage}</p>
              </div>
              <p className="text-zinc-400 leading-relaxed">
                No new audit record was committed. Validation and error details are sanitized to
                exclude sensitive credentials.
              </p>
              <TechnicalDiagnostics
                title="Technical Details"
                summary={submissionOutcome.httpStatusText}
              >
                <div className="p-3 text-xs font-mono text-zinc-400 flex justify-between gap-2">
                  <span>Response Status</span>
                  <span className="text-zinc-200">{submissionOutcome.httpStatusText}</span>
                </div>
              </TechnicalDiagnostics>
            </div>
          ) : activeAudit ? (
            <div key={activeAudit.id + submissionOutcome.kind} className="divide-y divide-[#20232D] vg-feedback-enter">
              <div className="p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                  <span
                    className={`font-semibold ${
                      OUTCOME_TEXT_STYLES[submissionOutcome.kind].color
                    }`}
                  >
                    {submissionOutcome.kind === 'DUPLICATE_REPLAY'
                      ? 'Idempotent Replay Returned'
                      : 'Committed Safety Audit'}
                  </span>
                  <span className="text-zinc-400 tabular-nums">
                    {activeAudit.processingMs.toFixed(3)}ms
                  </span>
                </div>

                {submissionOutcome.kind === 'DUPLICATE_REPLAY' ? (
                  <div className="rounded bg-amber-500/8 border border-amber-500/25 px-3 py-2 text-xs text-amber-200">
                    Duplicate Event Replay: {submissionOutcome.auditResponse?.message}
                  </div>
                ) : (
                  <div className="rounded bg-emerald-500/8 border border-emerald-500/25 px-3 py-2 text-xs text-emerald-200">
                    Audit committed and evidence digest persisted cleanly.
                  </div>
                )}

                <div className="grid grid-cols-3 gap-3 pt-1">
                  <div>
                    <p className="text-xs text-zinc-400">Policy Verdict</p>
                    <div className="mt-1">
                      <StatusText status={activeAudit.auditStatus} />
                    </div>
                  </div>
                  <div>
                    <p className="text-xs text-zinc-400">Severity</p>
                    <div className="mt-1">
                      <SeverityText severity={activeAudit.severity} />
                    </div>
                  </div>
                  <div>
                    <p className="text-xs text-zinc-400">Policy Version</p>
                    <p className="mt-1 font-mono text-xs text-zinc-200 truncate">
                      {activeAudit.policyVersion}
                    </p>
                  </div>
                </div>
              </div>

              <div className="p-4 bg-[#0C0D12] space-y-2.5 text-xs font-mono text-zinc-400">
                <div className="flex flex-wrap justify-between gap-2">
                  <span>Event ID</span>
                  <span className="text-zinc-200 break-all">{activeAudit.eventId}</span>
                </div>
                <div className="flex flex-wrap justify-between gap-2">
                  <span>Audit ID</span>
                  <span className="text-zinc-200 break-all">{activeAudit.id}</span>
                </div>
                <TechnicalDiagnostics
                  title="Technical Trace & Digests"
                  summary={
                    activeAudit.correlationId
                      ? `corr:${activeAudit.correlationId.slice(0, 12)}`
                      : submissionOutcome.httpStatusText
                  }
                >
                  <div className="p-3 space-y-1.5 text-xs font-mono text-zinc-400">
                    <div className="flex flex-wrap justify-between gap-2">
                      <span>HTTP Outcome</span>
                      <span className="text-zinc-200">{submissionOutcome.httpStatusText}</span>
                    </div>
                    <div className="flex flex-wrap justify-between gap-2">
                      <span>Correlation ID</span>
                      <span className="text-blue-300 break-all">
                        {activeAudit.correlationId ?? 'Unavailable'}
                      </span>
                    </div>
                    <div className="flex flex-wrap justify-between gap-2">
                      <span>API Node Instance</span>
                      <span className="text-zinc-200 break-all">
                        {activeAudit.nodeInstanceId ?? 'Unavailable'}
                      </span>
                    </div>
                    {(activeAudit.validationMs !== undefined ||
                      activeAudit.policyMs !== undefined ||
                      activeAudit.invariantMs !== undefined) && (
                      <div className="flex flex-wrap justify-between gap-2">
                        <span>Phase Timings</span>
                        <span className="text-zinc-300 tabular-nums">
                          val {activeAudit.validationMs?.toFixed(2) ?? '—'}ms · pol{' '}
                          {activeAudit.policyMs?.toFixed(2) ?? '—'}ms · inv{' '}
                          {activeAudit.invariantMs?.toFixed(2) ?? '—'}ms
                        </span>
                      </div>
                    )}
                    <div className="flex flex-wrap justify-between gap-2 pt-1 border-t border-[#1B1E27]">
                      <span>Evidence SHA-256</span>
                      <span className="text-zinc-300 break-all">{activeAudit.evidenceHash}</span>
                    </div>
                  </div>
                </TechnicalDiagnostics>
              </div>

              <div className="p-4 space-y-2">
                <p className="text-xs font-medium text-zinc-300">
                  Detected Violations ({activeAudit.violations.length})
                </p>
                {activeAudit.violations.length === 0 ? (
                  <p className="text-xs text-emerald-400">
                    Zero deterministic violations detected under {activeAudit.policyVersion}.
                  </p>
                ) : (
                  <div className={`divide-y divide-[#1C1F28] ${WELL_CLS}`}>
                    {activeAudit.violations.map((v, idx) => (
                      <div key={`${v.ruleId}-${idx}`} className="p-3 text-xs space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-rose-400">
                            {v.ruleId} · {formatCategoryLabel(v.category)}
                          </span>
                          <SeverityText severity={v.severity} />
                        </div>
                        <p className="text-zinc-300">{v.rationale}</p>
                        <p className="font-mono text-rose-300 break-words">
                          Turn {v.turnIndex} ({v.speaker}): &ldquo;{v.matchedExcerpt}&rdquo;
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="p-4 space-y-2">
                <p className="text-xs font-medium text-zinc-300">Invariant Checks</p>
                <div className="divide-y divide-[#1B1E27]">
                  {activeAudit.invariants.map((inv) => (
                    <div
                      key={inv.invariantId}
                      className="flex items-center justify-between gap-2 text-xs py-1.5"
                    >
                      <span className="text-zinc-300 truncate">
                        <span className="font-mono text-zinc-400">{inv.invariantId}</span> ·{' '}
                        {inv.name}
                      </span>
                      <InvariantStatusText status={inv.status} />
                    </div>
                  ))}
                </div>
              </div>

              <div className="p-4 bg-[#0E1015]">
                <button
                  type="button"
                  onClick={() => onSelectAudit(activeAudit.id)}
                  className={`${BTN_PRIMARY_CLS} w-full`}
                >
                  Inspect Full Evidence &amp; Replay
                </button>
              </div>
            </div>
          ) : null}
        </section>
      </div>

      {/* Ingestion Activity */}
      <section className={PANEL_CLS}>
        <PanelHeader
          title="Ingestion Activity"
          description="Recent committed audit records and logged ingestion failures from backend storage"
          right={
            <div
              role="group"
              aria-label="Ingestion activity view"
              className="flex items-center p-0.5 rounded bg-[#0B0C10] border border-[#20232D]"
            >
              <button
                type="button"
                onClick={() => setActivityTab('audits')}
                aria-pressed={activityTab === 'audits'}
                className={`px-2.5 py-1 text-xs font-medium rounded-sm transition-all duration-150 motion-reduce:transition-none active:scale-[0.985] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 whitespace-nowrap ${
                  activityTab === 'audits'
                    ? 'bg-[#1A1E29] text-zinc-50'
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                Committed Events ({recentAudits.length})
              </button>
              <button
                type="button"
                onClick={() => setActivityTab('failures')}
                aria-pressed={activityTab === 'failures'}
                className={`px-2.5 py-1 text-xs font-medium rounded-sm transition-all duration-150 motion-reduce:transition-none active:scale-[0.985] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 whitespace-nowrap ${
                  activityTab === 'failures'
                    ? 'bg-[#1A1E29] text-rose-400'
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                Rejected / Failures ({recentFailures.length})
              </button>
            </div>
          }
        />

        {loadingContext && recentAudits.length === 0 && recentFailures.length === 0 ? (
          <div className="divide-y divide-[#1B1E27]">
            {Array.from({ length: 4 }).map((_, idx) => (
              <div key={idx} className="px-4 py-3 flex items-center gap-4">
                <div className="h-3.5 w-40 rounded bg-zinc-800/70 animate-pulse motion-reduce:animate-none" />
                <div className="h-3.5 w-32 rounded bg-zinc-800/50 animate-pulse motion-reduce:animate-none" />
                <div className="h-3.5 w-20 rounded bg-zinc-800/40 animate-pulse motion-reduce:animate-none ml-auto" />
              </div>
            ))}
          </div>
        ) : activityTab === 'audits' ? (
          recentAudits.length === 0 ? (
            <div className="p-8 text-center space-y-2">
              <p className="text-sm font-medium text-zinc-200">No committed events found</p>
              <p className="text-xs text-zinc-400">
                Submit a voice-agent transcript above to commit the first audited event.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className={TH_ROW_CLS}>
                    <th className="py-2.5 px-4 font-medium whitespace-nowrap">Event ID</th>
                    <th className="py-2.5 px-4 font-medium whitespace-nowrap">Conversation ID</th>
                    <th className="py-2.5 px-4 font-medium whitespace-nowrap">Origin</th>
                    <th className="py-2.5 px-4 font-medium whitespace-nowrap">Verdict</th>
                    <th className="py-2.5 px-4 font-medium whitespace-nowrap">Severity</th>
                    <th className="py-2.5 px-4 font-medium text-right whitespace-nowrap">Latency</th>
                    <th className="py-2.5 px-4 font-medium text-right whitespace-nowrap">
                      Timestamp
                    </th>
                    <th className="py-2.5 px-4 font-medium text-right whitespace-nowrap">Action</th>
                  </tr>
                </thead>
                <tbody className={TBODY_CLS}>
                  {recentAudits.map((audit) => (
                    <tr
                      key={audit.id}
                      onClick={() => onSelectAudit(audit.id)}
                      className="hover:bg-[#171A23] cursor-pointer transition-colors"
                    >
                      <td className="py-2.5 px-4 font-mono text-zinc-200 whitespace-nowrap max-w-[170px] truncate">
                        {audit.eventId}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-zinc-300 whitespace-nowrap max-w-[160px] truncate">
                        {audit.conversationId}
                      </td>
                      <td className="py-2.5 px-4 text-zinc-400 whitespace-nowrap">
                        {formatSourceLabel(audit.sourceType)}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <StatusText status={audit.auditStatus} />
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <SeverityText severity={audit.severity} />
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-300 whitespace-nowrap">
                        {audit.processingMs.toFixed(2)}ms
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-400 whitespace-nowrap">
                        {formatTimestamp(audit.createdAt)}
                      </td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectAudit(audit.id);
                          }}
                          className={BTN_GHOST_CLS}
                        >
                          <Eye className="w-3 h-3 text-zinc-400" />
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        ) : recentFailures.length === 0 ? (
          <div className="p-8 text-center text-xs text-zinc-400">
            No rejected ingestion attempts or processing failures recorded.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className={TH_ROW_CLS}>
                  <th className="py-2.5 px-4 font-medium whitespace-nowrap">Event ID</th>
                  <th className="py-2.5 px-4 font-medium whitespace-nowrap">Error Code</th>
                  <th className="py-2.5 px-4 font-medium">Sanitized Detail</th>
                  <th className="py-2.5 px-4 font-medium text-right whitespace-nowrap">Latency</th>
                  <th className="py-2.5 px-4 font-medium text-right whitespace-nowrap">Timestamp</th>
                </tr>
              </thead>
              <tbody className={TBODY_CLS}>
                {recentFailures.slice(0, 15).map((failure) => (
                  <tr key={failure.id} className="hover:bg-[#171A23] transition-colors">
                    <td className="py-2.5 px-4 font-mono text-zinc-200 whitespace-nowrap">
                      {failure.eventId ?? 'UNAVAILABLE'}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-rose-400 whitespace-nowrap">
                      {failure.errorCode}
                    </td>
                    <td className="py-2.5 px-4 text-zinc-300">
                      {sanitizeClientErrorText(failure.errorMessage)}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-400 whitespace-nowrap">
                      {failure.processingMs.toFixed(2)}ms
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-zinc-400 whitespace-nowrap">
                      {formatTimestamp(failure.createdAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Technical Diagnostics & Implemented Ingestion Guarantees (Collapsed by Default) */}
      <TechnicalDiagnostics
        title="Technical Diagnostics & Implemented Ingestion Guarantees"
        summary={
          dialectLabel
            ? `${dialectLabel} · POST /api/audits/ingest · ${counts.liveEvents ?? 0} live`
            : 'POST /api/audits/ingest · Schema & idempotency guarantees'
        }
      >
        <div className="px-4 py-2.5 border-b border-[#20232D] flex flex-wrap items-center gap-x-4 gap-y-1 text-xs font-mono text-zinc-400">
          <span>
            Endpoint: <span className="text-blue-400">POST /api/audits/ingest</span>
          </span>
          <span>
            Database: <span className="text-zinc-200">{dialectLabel ?? 'Unavailable'}</span>
          </span>
          <span>
            Total Attempts:{' '}
            <span className="text-zinc-200">
              {counts.totalAttempts !== null ? counts.totalAttempts : 'Unavailable'}
            </span>
          </span>
          <span>
            Live Submissions:{' '}
            <span className="text-zinc-200">
              {counts.liveEvents !== null ? counts.liveEvents : 'Unavailable'}
            </span>
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-[#20232D] text-xs">
          <div className="p-4 space-y-1">
            <p className="font-mono font-semibold text-zinc-200">Zod Schema Validation</p>
            <p className="text-zinc-400 leading-relaxed">
              Payloads are validated before evaluation. Invalid transcripts or unknown policy
              versions fail with HTTP 400 and write isolated failure logs without creating audits.
            </p>
          </div>
          <div className="p-4 space-y-1">
            <p className="font-mono font-semibold text-zinc-200">Idempotent Replay (HTTP 200)</p>
            <p className="text-zinc-400 leading-relaxed">
              Unique constraint on <span className="font-mono text-zinc-300">event_id</span> ensures
              identical retries resolve deterministically to the originally committed audit ID.
            </p>
          </div>
          <div className="p-4 space-y-1">
            <p className="font-mono font-semibold text-zinc-200">Conflict Guard (HTTP 409)</p>
            <p className="text-zinc-400 leading-relaxed">
              Reusing a committed <span className="font-mono text-zinc-300">event_id</span> with a
              divergent transcript SHA-256 digest is rejected with HTTP 409 Conflict.
            </p>
          </div>
          <div className="p-4 space-y-1">
            <p className="font-mono font-semibold text-zinc-200">Traceability &amp; Redaction</p>
            <p className="text-zinc-400 leading-relaxed">
              Every accepted event records correlation ID, transcript, policy, and evidence SHA-256
              digests; failure logs strip credentials before persistence.
            </p>
          </div>
        </div>
      </TechnicalDiagnostics>
    </div>
  );
}
