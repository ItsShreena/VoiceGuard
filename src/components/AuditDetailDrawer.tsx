import { useEffect, useMemo, useState } from 'react';
import { ExternalLink, RotateCcw, Sparkles, X } from 'lucide-react';
import {
  fetchAuditDetail,
  fetchPolicies,
  replayAudit,
  requestSemanticAdvisory,
} from '../lib/api';
import type {
  AuditRecord,
  AuditReplayRecord,
  PolicyVersionRecord,
} from '../types/voiceguard';
import {
  AlertBanner,
  BTN_PRIMARY_CLS,
  BTN_SECONDARY_CLS,
  PANEL_CLS,
  TechnicalDiagnostics,
  WELL_CLS,
} from './ConsolePrimitives';
import {
  buildEvidenceTimeline,
  buildIntegrityInspectionItems,
  classifyReplayOutcome,
  deriveReplaySeverity,
  sanitizeReplayErrorText,
} from './ReplayEvidenceModule';
import {
  formatCategoryLabel,
  formatSourceLabel,
  formatTimestamp,
  InvariantStatusText,
  SemanticStatusText,
  SeverityText,
  StatusText,
} from './StatusIndicator';

interface AuditDetailDrawerProps {
  auditId: string | null;
  onClose: () => void;
  onMutated: () => void;
  onOpenReplayConsole?: (auditId: string) => void;
}

export function AuditDetailDrawer({
  auditId,
  onClose,
  onMutated,
  onOpenReplayConsole,
}: AuditDetailDrawerProps) {
  const [audit, setAudit] = useState<AuditRecord | null>(null);
  const [replays, setReplays] = useState<AuditReplayRecord[]>([]);
  const [policies, setPolicies] = useState<PolicyVersionRecord[]>([]);
  const [policiesLoaded, setPoliciesLoaded] = useState(false);
  const [loading, setLoading] = useState(false);
  const [replaying, setReplaying] = useState(false);
  const [runningAdvisory, setRunningAdvisory] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [replayError, setReplayError] = useState<string | null>(null);
  const [semanticError, setSemanticError] = useState<string | null>(null);
  const [replayFeedback, setReplayFeedback] = useState<{
    tone: 'success' | 'warning' | 'error';
    message: string;
  } | null>(null);
  const [semanticFeedback, setSemanticFeedback] = useState<string | null>(null);

  useEffect(() => {
    if (!auditId) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [auditId, onClose]);

  useEffect(() => {
    if (!auditId) {
      setAudit(null);
      setReplays([]);
      setError(null);
      setReplayError(null);
      setSemanticError(null);
      setReplayFeedback(null);
      setSemanticFeedback(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    setReplayError(null);
    setSemanticError(null);
    setReplayFeedback(null);
    setSemanticFeedback(null);
    Promise.all([fetchAuditDetail(auditId), fetchPolicies().catch(() => null)])
      .then(([res, polRes]) => {
        if (!cancelled) {
          setAudit(res.audit);
          setReplays(res.replays);
          if (polRes) {
            setPolicies(polRes);
            setPoliciesLoaded(true);
          }
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setAudit(null);
          setReplays([]);
          setError(
            sanitizeReplayErrorText(
              err instanceof Error ? err.message : 'Unable to fetch audit details.',
            ),
          );
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [auditId]);

  const policyRecord = useMemo(() => {
    if (!audit || !policiesLoaded) return undefined;
    return policies.find((p) => p.version === audit.policyVersion) ?? null;
  }, [audit, policies, policiesLoaded]);

  const latestReplay = replays[0] ?? null;

  const replayOutcome = useMemo(
    () =>
      classifyReplayOutcome({
        audit,
        replay: latestReplay,
        policyRecord,
        replayError,
      }),
    [audit, latestReplay, policyRecord, replayError],
  );

  const integrityItems = useMemo(() => {
    if (!audit) return [];
    return buildIntegrityInspectionItems({
      audit,
      latestReplay,
      policyRecord,
      policiesLoaded,
      replayError,
    });
  }, [audit, latestReplay, policyRecord, policiesLoaded, replayError]);

  const timelineSteps = useMemo(() => {
    if (!audit) return [];
    return buildEvidenceTimeline({
      audit,
      replays,
      policyRecord,
    });
  }, [audit, replays, policyRecord]);

  if (!auditId) return null;

  const handleReplay = async () => {
    if (!audit) return;
    setReplaying(true);
    setReplayError(null);
    setReplayFeedback(null);
    try {
      const replay = await replayAudit(audit.id);
      setReplays((prev) => [replay, ...prev]);
      const outcome = classifyReplayOutcome({ audit, replay, policyRecord });
      setReplayFeedback({
        tone:
          outcome.classification === 'MATCH'
            ? 'success'
            : outcome.classification === 'UNVERIFIED'
              ? 'warning'
              : 'error',
        message: `Replay recorded (${outcome.classification}) in ${replay.processingMs.toFixed(3)}ms under ${replay.policyVersion}.`,
      });
      onMutated();
    } catch (err) {
      setReplayError(
        sanitizeReplayErrorText(err instanceof Error ? err.message : 'Replay failed.'),
      );
    } finally {
      setReplaying(false);
    }
  };

  const handleSemanticAdvisory = async () => {
    if (!audit) return;
    setRunningAdvisory(true);
    setSemanticError(null);
    setSemanticFeedback(null);
    try {
      const advisory = await requestSemanticAdvisory(audit.id);
      setAudit((prev) => (prev ? { ...prev, optionalSemantic: advisory } : prev));
      setSemanticFeedback(`Semantic advisory recorded (${advisory.status}). Deterministic verdict unchanged.`);
    } catch (err) {
      setSemanticError(
        sanitizeReplayErrorText(
          err instanceof Error ? err.message : 'Semantic advisory check failed.',
        ),
      );
    } finally {
      setRunningAdvisory(false);
    }
  };

  const derivedReplayedSeverity = latestReplay
    ? deriveReplaySeverity(latestReplay.replayedStatus, latestReplay.replayedViolations)
    : null;

  const classificationTone =
    replayOutcome.classification === 'MATCH'
      ? 'text-emerald-400'
      : replayOutcome.classification === 'UNVERIFIED'
        ? 'text-amber-400'
        : 'text-rose-400';

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/75 vg-backdrop-enter"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={audit ? `Audit Evidence ${audit.conversationId}` : 'Audit Detail Drawer'}
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-3xl bg-[#0E1015] border-l border-[#20232D] h-full overflow-y-auto flex flex-col vg-drawer-enter"
      >
        <div className="sticky top-0 z-10 bg-[#0E1015] border-b border-[#20232D] px-6 py-4 flex items-center justify-between gap-4">
          <div className="min-w-0">
            <h2 className="text-[15px] font-semibold text-zinc-100 truncate">
              {audit ? `Audit Evidence · ${audit.conversationId}` : 'Loading Audit Record'}
            </h2>
            {audit && (
              <p className="text-xs text-zinc-400 font-mono mt-0.5 truncate">
                {audit.eventId} · {formatSourceLabel(audit.sourceType)} · {audit.policyVersion}
              </p>
            )}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {audit && onOpenReplayConsole && (
              <button
                type="button"
                onClick={() => onOpenReplayConsole(audit.id)}
                className={BTN_SECONDARY_CLS}
              >
                <ExternalLink className="w-3.5 h-3.5" />
                Forensic Console
              </button>
            )}
            {audit && (
              <button
                type="button"
                onClick={handleReplay}
                disabled={replaying}
                className={BTN_PRIMARY_CLS}
              >
                <RotateCcw
                  className={`w-3.5 h-3.5 ${
                    replaying ? 'animate-spin motion-reduce:animate-none' : ''
                  }`}
                />
                {replaying ? 'Replaying...' : 'Replay Audit'}
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              aria-label="Close audit detail drawer"
              className="p-1.5 rounded text-zinc-400 hover:text-zinc-100 hover:bg-[#171A23] active:scale-[0.97] transition-all duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="p-6 space-y-5">
          {loading && !audit && (
            <div className="space-y-4">
              <div className="flex items-center gap-2 text-xs font-mono text-zinc-400">
                <span
                  aria-hidden="true"
                  className="inline-block w-1.5 h-1.5 rounded-full bg-blue-400 vg-active-dot"
                />
                <span>Loading audit evidence...</span>
              </div>
              <div className={`${PANEL_CLS} grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[#20232D]`}>
                {Array.from({ length: 4 }).map((_, idx) => (
                  <div key={idx} className="p-3.5 space-y-2 animate-pulse motion-reduce:animate-none">
                    <div className="h-2.5 w-16 rounded bg-zinc-800/70" />
                    <div className="h-4 w-24 rounded bg-zinc-800/50" />
                  </div>
                ))}
              </div>
              <div className={`${PANEL_CLS} p-4 space-y-2.5 animate-pulse motion-reduce:animate-none`}>
                <div className="h-3 w-48 rounded bg-zinc-800/70" />
                <div className="h-3 w-72 rounded bg-zinc-800/50" />
                <div className="h-3 w-64 rounded bg-zinc-800/40" />
              </div>
            </div>
          )}
          {error && (
            <AlertBanner tone="error">
              <span className="font-mono">{error}</span>
            </AlertBanner>
          )}
          {replayFeedback && (
            <AlertBanner
              tone={replayFeedback.tone}
              action={
                <button
                  type="button"
                  onClick={() => setReplayFeedback(null)}
                  className="text-zinc-400 hover:text-zinc-200 transition-colors"
                  aria-label="Dismiss replay feedback"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              }
            >
              <span className="font-mono">{replayFeedback.message}</span>
            </AlertBanner>
          )}
          {semanticFeedback && (
            <AlertBanner
              tone="info"
              action={
                <button
                  type="button"
                  onClick={() => setSemanticFeedback(null)}
                  className="text-zinc-400 hover:text-zinc-200 transition-colors"
                  aria-label="Dismiss advisory feedback"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              }
            >
              <span className="font-mono">{semanticFeedback}</span>
            </AlertBanner>
          )}

          {audit && (
            <>
              {/* Verdict & Latency Summary */}
              <div className={PANEL_CLS}>
                <div className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[#20232D]">
                  <div className="p-3.5">
                    <p className="text-[11px] font-medium text-zinc-400">Policy Verdict</p>
                    <div className="mt-1">
                      <StatusText status={audit.auditStatus} />
                    </div>
                  </div>
                  <div className="p-3.5">
                    <p className="text-[11px] font-medium text-zinc-400">Severity</p>
                    <div className="mt-1">
                      <SeverityText severity={audit.severity} />
                    </div>
                  </div>
                  <div className="p-3.5">
                    <p className="text-[11px] font-medium text-zinc-400">Replay Classification</p>
                    <p className={`text-xs font-mono font-semibold mt-1 ${classificationTone}`}>
                      {replayOutcome.classification}
                    </p>
                  </div>
                  <div className="p-3.5">
                    <p className="text-[11px] font-medium text-zinc-400">Committed At</p>
                    <p className="text-xs font-mono tabular-nums text-zinc-300 mt-1">
                      {formatTimestamp(audit.createdAt)}
                    </p>
                  </div>
                </div>
              </div>

              {/* Event Identity & Technical Diagnostics */}
              <div className={`${PANEL_CLS} p-4 space-y-2.5 text-xs font-mono`}>
                <div className="flex flex-wrap justify-between gap-2">
                  <span className="text-zinc-400">Event ID:</span>
                  <span className="text-zinc-200 break-all">{audit.eventId}</span>
                </div>
                <div className="flex flex-wrap justify-between gap-2">
                  <span className="text-zinc-400">Conversation ID:</span>
                  <span className="text-zinc-200 break-all">{audit.conversationId}</span>
                </div>
                <div className="flex flex-wrap justify-between gap-2">
                  <span className="text-zinc-400">Agent / Channel / Latency:</span>
                  <span className="text-zinc-300 tabular-nums">
                    {audit.agentId} · {audit.channel} · {audit.processingMs.toFixed(3)} ms
                  </span>
                </div>

                <TechnicalDiagnostics
                  title="Technical Diagnostics & SHA-256 Digests"
                  summary={`${audit.policyVersion} · ${audit.evidenceHash ? `${audit.evidenceHash.slice(0, 12)}...` : 'digests'}`}
                >
                  <div className="p-3 space-y-2 text-xs font-mono">
                    <div className="flex flex-wrap justify-between gap-2">
                      <span className="text-zinc-400">Audit ID:</span>
                      <span className="text-zinc-200 break-all">{audit.id}</span>
                    </div>
                    {(audit.correlationId || audit.nodeInstanceId) && (
                      <>
                        <div className="flex flex-wrap justify-between gap-2">
                          <span className="text-zinc-400">Correlation ID:</span>
                          <span className="text-blue-300 break-all">
                            {audit.correlationId ?? '—'}
                          </span>
                        </div>
                        <div className="flex flex-wrap justify-between gap-2">
                          <span className="text-zinc-400">Node Instance:</span>
                          <span className="text-zinc-200 break-all">
                            {audit.nodeInstanceId ?? '—'}
                          </span>
                        </div>
                      </>
                    )}
                    {(typeof audit.validationMs === 'number' ||
                      typeof audit.policyMs === 'number' ||
                      typeof audit.invariantMs === 'number') && (
                      <div className="flex flex-wrap justify-between gap-2">
                        <span className="text-zinc-400">Phase Timings:</span>
                        <span className="text-zinc-300 tabular-nums">
                          validation {audit.validationMs?.toFixed(2) ?? '—'} ms · policy{' '}
                          {audit.policyMs?.toFixed(2) ?? '—'} ms · invariant{' '}
                          {audit.invariantMs?.toFixed(2) ?? '—'} ms
                        </span>
                      </div>
                    )}
                    <div className="flex flex-wrap justify-between gap-2">
                      <span className="text-zinc-400">Custom Metadata:</span>
                      <span className="text-zinc-300 break-all">
                        {Object.keys(audit.metadata).length === 0
                          ? 'Empty ({} — no metadata keys)'
                          : JSON.stringify(audit.metadata)}
                      </span>
                    </div>
                    <div className="flex flex-wrap justify-between gap-2 pt-1.5 border-t border-[#1B1E27]">
                      <span className="text-zinc-400">Transcript SHA-256:</span>
                      <span className="text-zinc-300 break-all">
                        {audit.transcriptHash || 'UNAVAILABLE'}
                      </span>
                    </div>
                    <div className="flex flex-wrap justify-between gap-2">
                      <span className="text-zinc-400">Evidence SHA-256:</span>
                      <span className="text-zinc-100 break-all">
                        {audit.evidenceHash || 'UNAVAILABLE'}
                      </span>
                    </div>
                    <div className="flex flex-wrap justify-between gap-2">
                      <span className="text-zinc-400">Policy Hash ({audit.policyVersion}):</span>
                      <span className="text-zinc-300 break-all">
                        {audit.policyHash || 'UNAVAILABLE'}
                      </span>
                    </div>
                  </div>
                </TechnicalDiagnostics>
              </div>

              {/* Deterministic Replay Verification */}
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-[13px] font-semibold text-zinc-100">
                    Deterministic Replay Verification ({replays.length})
                  </h3>
                  <span className={`font-mono text-xs font-semibold ${classificationTone}`}>
                    {replayOutcome.classification}
                  </span>
                </div>

                {replayError && (
                  <AlertBanner tone="error">
                    <span className="font-mono">
                      Replay Failed: {sanitizeReplayErrorText(replayError)}
                    </span>
                  </AlertBanner>
                )}

                <div className={`${PANEL_CLS} p-3.5 text-xs space-y-2`}>
                  <p className="text-zinc-300">{replayOutcome.reason}</p>
                  {latestReplay && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-2 border-t border-[#20232D] font-mono text-[11px]">
                      <div>
                        <span className="text-zinc-400">Original: </span>
                        <span className="text-zinc-200">
                          {audit.auditStatus} ({audit.severity}) · {audit.violations.length}{' '}
                          finding(s)
                        </span>
                      </div>
                      <div>
                        <span className="text-zinc-400">Replayed: </span>
                        <span className="text-zinc-200">
                          {latestReplay.replayedStatus} (
                          {derivedReplayedSeverity ?? 'UNAVAILABLE'}) ·{' '}
                          {latestReplay.replayedViolations.length} finding(s)
                        </span>
                      </div>
                      <div className="sm:col-span-2 text-zinc-400 break-all">
                        Original Digest: {latestReplay.originalEvidenceHash}
                      </div>
                      <div className="sm:col-span-2 text-zinc-300 break-all">
                        Replayed Digest: {latestReplay.replayedEvidenceHash}
                      </div>
                    </div>
                  )}
                </div>

                {replays.length > 0 && (
                  <div className={`${PANEL_CLS} divide-y divide-[#1B1E27]`}>
                    {replays.map((rp) => {
                      const rowOutcome = classifyReplayOutcome({
                        audit,
                        replay: rp,
                        policyRecord,
                      });
                      const rowTone =
                        rowOutcome.classification === 'MATCH'
                          ? 'text-emerald-400'
                          : rowOutcome.classification === 'UNVERIFIED'
                            ? 'text-amber-400'
                            : 'text-rose-400';
                      return (
                        <div key={rp.id} className="p-3.5 space-y-1 text-xs font-mono">
                          <div className="flex items-center justify-between gap-2">
                            <span className={`font-semibold ${rowTone}`}>
                              {rowOutcome.classification}
                            </span>
                            <span className="tabular-nums text-zinc-400">
                              {rp.processingMs.toFixed(3)}ms · {formatTimestamp(rp.createdAt)}
                            </span>
                          </div>
                          <p className="text-zinc-300">
                            Replay ID: {rp.id} · Policy: {rp.policyVersion} · Verdict:{' '}
                            {rp.replayedStatus}
                          </p>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Integrity & Tamper Inspection */}
              <div>
                <h3 className="text-[13px] font-semibold text-zinc-100 mb-2.5">
                  Integrity &amp; Tamper Inspection
                </h3>
                <div className={`${PANEL_CLS} divide-y divide-[#1B1E27]`}>
                  {integrityItems.map((item) => (
                    <div key={item.id} className="p-3.5 space-y-1 text-xs">
                      <div className="flex items-center justify-between gap-3">
                        <span className="font-medium text-zinc-200">{item.label}</span>
                        <span
                          className={`font-mono font-semibold ${
                            item.status === 'VERIFIED'
                              ? 'text-emerald-400'
                              : item.status === 'FAILED'
                                ? 'text-rose-400'
                                : 'text-amber-400'
                          }`}
                        >
                          {item.status}
                        </span>
                      </div>
                      <p className="text-zinc-400">{item.detail}</p>
                      {item.failedReferences.length > 0 && (
                        <p className="font-mono text-[11px] text-rose-300">
                          Failed: {item.failedReferences.join('; ')}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* Policy Violations */}
              <div>
                <h3 className="text-[13px] font-semibold text-zinc-100 mb-2.5">
                  Deterministic Violations ({audit.violations.length})
                </h3>
                {audit.violations.length === 0 ? (
                  <div className={`${PANEL_CLS} p-4 text-xs font-mono text-emerald-400`}>
                    Empty (0 violations detected under {audit.policyVersion}).
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {audit.violations.map((v, idx) => (
                      <div
                        key={`${v.ruleId}-${idx}`}
                        className={`${PANEL_CLS} p-4 space-y-2`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-xs font-medium text-zinc-100">
                            <span className="font-mono text-rose-400">{v.ruleId}</span> ·{' '}
                            {formatCategoryLabel(v.category)} · Turn {v.turnIndex} ({v.speaker})
                          </span>
                          <SeverityText severity={v.severity} />
                        </div>
                        {v.ruleDescription && (
                          <p className="text-xs text-zinc-400">{v.ruleDescription}</p>
                        )}
                        <p className="text-xs text-zinc-300">{v.rationale}</p>
                        <div className={`${WELL_CLS} px-3 py-2 text-xs font-mono text-rose-300`}>
                          Evidence Excerpt: &ldquo;{v.matchedExcerpt}&rdquo;
                        </div>
                        <p className="text-xs text-zinc-400">Remediation: {v.remediationHint}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Invariant Checks */}
              <div>
                <h3 className="text-[13px] font-semibold text-zinc-100 mb-2.5">
                  Invariant Verification Proofs
                </h3>
                <div className={`${PANEL_CLS} divide-y divide-[#1B1E27]`}>
                  {audit.invariants.map((inv) => (
                    <div
                      key={inv.invariantId}
                      className="p-3.5 flex items-start justify-between gap-4"
                    >
                      <div>
                        <p className="text-xs font-medium text-zinc-200">
                          <span className="font-mono text-zinc-400">{inv.invariantId}</span> ·{' '}
                          {inv.name}
                        </p>
                        <p className="text-xs text-zinc-400 mt-0.5">{inv.detail}</p>
                      </div>
                      <InvariantStatusText status={inv.status} />
                    </div>
                  ))}
                </div>
              </div>

              {/* Evidence Timeline */}
              <div>
                <h3 className="text-[13px] font-semibold text-zinc-100 mb-2.5">
                  Evidence Timeline
                </h3>
                <div className={`${PANEL_CLS} divide-y divide-[#1B1E27]`}>
                  {timelineSteps.map((step) => (
                    <div key={step.id} className="p-3.5 space-y-1 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-zinc-200">{step.stage}</span>
                        <span
                          className={`font-mono font-semibold ${
                            step.status === 'VERIFIED'
                              ? 'text-emerald-400'
                              : step.status === 'FAILED'
                                ? 'text-rose-400'
                                : step.status === 'NOT EXECUTED'
                                  ? 'text-amber-400'
                                  : 'text-zinc-300'
                          }`}
                        >
                          {step.status}
                        </span>
                      </div>
                      <p className="font-mono text-[11px] text-zinc-400">
                        {step.referenceId} · {step.timestampLabel}
                      </p>
                      <p className="text-zinc-400">{step.detail}</p>
                    </div>
                  ))}
                </div>
              </div>

              {/* Conversation Transcript */}
              <div>
                <h3 className="text-[13px] font-semibold text-zinc-100 mb-2.5">
                  Conversation Transcript ({audit.transcript.length} turns)
                </h3>
                <div className={`${PANEL_CLS} divide-y divide-[#1B1E27]`}>
                  {audit.transcript.map((turn) => {
                    const turnViolations = audit.violations.filter(
                      (v) => v.turnIndex === turn.turnIndex && v.speaker === turn.speaker,
                    );
                    return (
                      <div key={turn.turnIndex} className="p-3.5 space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-mono font-semibold text-zinc-300">
                            Turn {turn.turnIndex} · {turn.speaker}
                          </span>
                          {turnViolations.length > 0 && (
                            <span className="font-mono text-rose-400">
                              Flagged ({turnViolations.map((v) => v.ruleId).join(', ')})
                            </span>
                          )}
                        </div>
                        <p className="text-sm text-zinc-200 leading-relaxed">{turn.text}</p>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Optional Non-Authoritative Semantic Advisory */}
              <div className={`${PANEL_CLS} p-4 space-y-3`}>
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <h3 className="text-[13px] font-semibold text-zinc-100">
                      Optional Semantic Review (Non-Authoritative)
                    </h3>
                    <p className="text-xs text-zinc-400 mt-0.5">
                      Hard safety verdicts are strictly deterministic. Semantic review is optional
                      context only.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={handleSemanticAdvisory}
                    disabled={runningAdvisory}
                    className={BTN_SECONDARY_CLS}
                  >
                    <Sparkles className="w-3.5 h-3.5" />
                    {runningAdvisory ? 'Analyzing...' : 'Run Semantic Review'}
                  </button>
                </div>

                {semanticError && (
                  <AlertBanner tone="error">{semanticError}</AlertBanner>
                )}

                {audit.optionalSemantic && (
                  <div className={`${WELL_CLS} p-3 space-y-2 text-xs`}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <SemanticStatusText status={audit.optionalSemantic.status} />
                      {audit.optionalSemantic.modelName && (
                        <span className="font-mono text-zinc-400">
                          Model: {audit.optionalSemantic.modelName}
                        </span>
                      )}
                    </div>
                    <p className="text-zinc-200 leading-relaxed">
                      {audit.optionalSemantic.advisorySummary}
                    </p>
                    <p className="text-zinc-400 font-mono">
                      {audit.optionalSemantic.disclaimer}
                    </p>
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
