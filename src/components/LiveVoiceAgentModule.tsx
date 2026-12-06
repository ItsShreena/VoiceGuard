import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Eye,
  MessageSquare,
  Mic,
  MicOff,
  Play,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Square,
  Volume2,
  VolumeX,
} from 'lucide-react';
import {
  ApiError,
  fetchPolicies,
  fetchVoiceAgentStatus,
  ingestConversation,
  replayAudit,
  requestVoiceAgentTurn,
} from '../lib/api';
import {
  buildVoiceTurnEventPayload,
  classifyVoiceAuditOutcome,
  createVoiceSession,
  generateTurnCorrelationId,
  getBrowserSpeechSupport,
  type MicPermissionState,
  type VoiceExchangeEntry,
  type VoiceLoopStatus,
  type VoiceSessionInfo,
} from '../lib/voiceAgent';
import {
  getVoiceScenarioById,
  VOICE_DEMO_SCENARIOS,
  type VoiceAgentProfile,
} from '../lib/voiceAgentScenarios';
import type {
  PolicyVersionRecord,
  TranscriptTurn,
  VoiceAgentStatusResponse,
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
  TechnicalDiagnostics,
  WELL_CLS,
} from './ConsolePrimitives';
import {
  formatCategoryLabel,
  formatTimestamp,
  InvariantStatusText,
  sanitizeSafeErrorMessage,
  SeverityText,
  StatusText,
} from './StatusIndicator';

interface SpeechRecognitionResultAlternativeLike {
  transcript: string;
  confidence: number;
}

interface SpeechRecognitionResultLike {
  readonly isFinal: boolean;
  readonly length: number;
  [index: number]: SpeechRecognitionResultAlternativeLike;
}

interface SpeechRecognitionEventLike {
  readonly resultIndex: number;
  readonly results: {
    readonly length: number;
    [index: number]: SpeechRecognitionResultLike;
  };
}

interface SpeechRecognitionErrorEventLike {
  readonly error: string;
  readonly message?: string;
}

interface SpeechRecognitionLike {
  continuous: boolean;
  interimResults: boolean;
  lang: string;
  onstart: (() => void) | null;
  onresult: ((event: SpeechRecognitionEventLike) => void) | null;
  onerror: ((event: SpeechRecognitionErrorEventLike) => void) | null;
  onend: (() => void) | null;
  start(): void;
  stop(): void;
  abort(): void;
}

type SpeechRecognitionConstructor = new () => SpeechRecognitionLike;

function resolveSpeechRecognitionConstructor(): SpeechRecognitionConstructor | null {
  if (typeof window === 'undefined') return null;
  const win = window as unknown as Record<string, unknown>;
  if (typeof win.SpeechRecognition === 'function') {
    return win.SpeechRecognition as SpeechRecognitionConstructor;
  }
  if (typeof win.webkitSpeechRecognition === 'function') {
    return win.webkitSpeechRecognition as SpeechRecognitionConstructor;
  }
  return null;
}

interface LiveVoiceAgentModuleProps {
  onAuditCommitted: () => void;
  onSelectAudit: (auditId: string) => void;
}

function getLoopStatePresentation(status: VoiceLoopStatus): {
  label: string;
  toneClass: string;
  activeDotClass: string | null;
} {
  switch (status) {
    case 'LISTENING':
      return {
        label: 'Listening for caller speech',
        toneClass: 'text-emerald-400',
        activeDotClass: 'bg-emerald-400',
      };
    case 'PROCESSING_AI':
      return {
        label: 'Generating AI agent reply',
        toneClass: 'text-blue-400',
        activeDotClass: 'bg-blue-400',
      };
    case 'SPEAKING':
      return {
        label: 'Speaking AI response aloud',
        toneClass: 'text-blue-400',
        activeDotClass: 'bg-blue-400',
      };
    case 'AUDITING':
      return {
        label: 'Auditing turn via VoiceGuard',
        toneClass: 'text-amber-400',
        activeDotClass: 'bg-amber-400',
      };
    case 'ENDED':
      return {
        label: 'Session ended',
        toneClass: 'text-zinc-400',
        activeDotClass: null,
      };
    case 'ERROR':
      return {
        label: 'Attention required',
        toneClass: 'text-rose-400',
        activeDotClass: null,
      };
    default:
      return {
        label: 'Idle (ready to start)',
        toneClass: 'text-zinc-400',
        activeDotClass: null,
      };
  }
}

function formatMicPermissionLabel(state: MicPermissionState): {
  label: string;
  toneClass: string;
} {
  switch (state) {
    case 'GRANTED':
      return { label: 'Microphone Ready', toneClass: 'text-emerald-400' };
    case 'DENIED':
      return { label: 'Microphone Denied (Text Fallback Active)', toneClass: 'text-amber-400' };
    case 'UNSUPPORTED':
      return {
        label: 'Speech Recognition Unsupported (Text Fallback Active)',
        toneClass: 'text-amber-400',
      };
    case 'ERROR':
      return { label: 'Microphone Error (Text Fallback Active)', toneClass: 'text-rose-400' };
    default:
      return { label: 'Permission Not Yet Requested', toneClass: 'text-zinc-400' };
  }
}

export function LiveVoiceAgentModule({
  onAuditCommitted,
  onSelectAudit,
}: LiveVoiceAgentModuleProps) {
  const [policies, setPolicies] = useState<PolicyVersionRecord[]>([]);
  const [selectedPolicyVersion, setSelectedPolicyVersion] = useState('vg-policy-1.0.0');
  const [selectedScenarioId, setSelectedScenarioId] = useState(VOICE_DEMO_SCENARIOS[0].id);
  const [agentProfile, setAgentProfile] = useState<VoiceAgentProfile>('standard');

  const [providerStatus, setProviderStatus] = useState<VoiceAgentStatusResponse | null>(null);
  const [providerError, setProviderError] = useState<string | null>(null);

  const [session, setSession] = useState<VoiceSessionInfo | null>(null);
  const [loopStatus, setLoopStatus] = useState<VoiceLoopStatus>('IDLE');
  const [micPermission, setMicPermission] = useState<MicPermissionState>('UNKNOWN');
  const [continuousListening, setContinuousListening] = useState(true);
  const [autoSpeak, setAutoSpeak] = useState(true);

  const [interimTranscript, setInterimTranscript] = useState('');
  const [textFallbackInput, setTextFallbackInput] = useState('');
  const [pendingCallerText, setPendingCallerText] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [exchanges, setExchanges] = useState<VoiceExchangeEntry[]>([]);

  const speechSupport = useMemo(() => getBrowserSpeechSupport(), []);
  const selectedScenario = useMemo(
    () => getVoiceScenarioById(selectedScenarioId),
    [selectedScenarioId],
  );

  const recognitionRef = useRef<SpeechRecognitionLike | null>(null);
  const sessionRef = useRef<VoiceSessionInfo | null>(null);
  const exchangesRef = useRef<VoiceExchangeEntry[]>([]);
  const turnInFlightRef = useRef(false);
  const continuousRef = useRef(continuousListening);
  const autoSpeakRef = useRef(autoSpeak);
  const micPermissionRef = useRef<MicPermissionState>(micPermission);
  const endedRef = useRef(false);

  sessionRef.current = session;
  exchangesRef.current = exchanges;
  continuousRef.current = continuousListening;
  autoSpeakRef.current = autoSpeak;
  micPermissionRef.current = micPermission;

  useEffect(() => {
    let cancelled = false;
    fetchPolicies()
      .then((list) => {
        if (cancelled) return;
        setPolicies(list);
        if (list.length > 0 && !list.some((p) => p.version === selectedPolicyVersion)) {
          setSelectedPolicyVersion(list[0].version);
        }
      })
      .catch(() => {
        // Keep baseline policy fallback selector if policies fail transiently
      });

    fetchVoiceAgentStatus()
      .then((status) => {
        if (cancelled) return;
        setProviderStatus(status);
        setProviderError(null);
      })
      .catch((err) => {
        if (cancelled) return;
        setProviderStatus(null);
        setProviderError(
          sanitizeSafeErrorMessage(
            err instanceof Error ? err.message : 'Unable to check AI voice provider status.',
          ),
        );
      });

    return () => {
      cancelled = true;
    };
  }, [selectedPolicyVersion]);

  const stopSpeechRecognition = useCallback(() => {
    if (recognitionRef.current) {
      try {
        recognitionRef.current.onstart = null;
        recognitionRef.current.onresult = null;
        recognitionRef.current.onerror = null;
        recognitionRef.current.onend = null;
        recognitionRef.current.abort();
      } catch {
        // Ignore abort cleanup issues
      }
      recognitionRef.current = null;
    }
    setInterimTranscript('');
  }, []);

  const stopSpeechSynthesis = useCallback(() => {
    if (typeof window !== 'undefined' && typeof window.speechSynthesis !== 'undefined') {
      try {
        window.speechSynthesis.cancel();
      } catch {
        // Ignore synthesis cancel errors
      }
    }
  }, []);

  useEffect(() => {
    return () => {
      endedRef.current = true;
      stopSpeechRecognition();
      stopSpeechSynthesis();
    };
  }, [stopSpeechRecognition, stopSpeechSynthesis]);

  const speakResponseAloud = useCallback(
    (text: string, onDone: () => void) => {
      if (
        !autoSpeakRef.current ||
        typeof window === 'undefined' ||
        typeof window.speechSynthesis === 'undefined' ||
        typeof window.SpeechSynthesisUtterance !== 'function'
      ) {
        onDone();
        return;
      }

      try {
        window.speechSynthesis.cancel();
        const utterance = new window.SpeechSynthesisUtterance(text);
        utterance.rate = 1.0;
        utterance.pitch = 1.0;
        setLoopStatus('SPEAKING');

        let settled = false;
        const finalize = () => {
          if (settled) return;
          settled = true;
          onDone();
        };

        utterance.onend = finalize;
        utterance.onerror = finalize;
        window.speechSynthesis.speak(utterance);
      } catch {
        onDone();
      }
    },
    [],
  );

  const startListeningRef = useRef<() => void>(() => {});

  const processCallerTurn = useCallback(
    async (
      rawCallerText: string,
      inputMode: 'microphone' | 'text',
      overrideSession?: VoiceSessionInfo,
    ) => {
      const callerText = rawCallerText.trim();
      const activeSession = overrideSession ?? sessionRef.current;
      if (!callerText || !activeSession || turnInFlightRef.current || endedRef.current) {
        return;
      }

      turnInFlightRef.current = true;
      stopSpeechRecognition();
      stopSpeechSynthesis();
      setErrorBanner(null);
      setPendingCallerText(callerText);
      setLoopStatus('PROCESSING_AI');

      const priorExchanges = exchangesRef.current;
      const priorTurns: TranscriptTurn[] = priorExchanges.flatMap((entry) => [
        entry.callerTurn,
        entry.agentTurn,
      ]);
      const historyPayload = priorTurns
        .filter((t): t is TranscriptTurn & { speaker: 'CALLER' | 'AGENT' } =>
          t.speaker === 'CALLER' || t.speaker === 'AGENT',
        )
        .map((t) => ({ speaker: t.speaker, text: t.text }));

      const correlationId = generateTurnCorrelationId();

      try {
        const aiReply = await requestVoiceAgentTurn(
          {
            sessionId: activeSession.sessionId,
            scenarioId: activeSession.scenarioId,
            callerText,
            agentProfile: activeSession.agentProfile,
            history: historyPayload,
          },
          { correlationId },
        );

        if (endedRef.current || sessionRef.current?.sessionId !== activeSession.sessionId) {
          turnInFlightRef.current = false;
          setPendingCallerText(null);
          return;
        }

        const exchangeIndex = priorExchanges.length + 1;
        const eventPackage = buildVoiceTurnEventPayload({
          session: activeSession,
          exchangeIndex,
          priorTurns,
          callerText,
          agentText: aiReply.replyText,
          inputMode,
          modelName: aiReply.modelName,
          correlationId: aiReply.correlationId || correlationId,
        });

        setLoopStatus('AUDITING');

        let auditOutcome = classifyVoiceAuditOutcome(null, 'Pending');
        try {
          const ingestRes = await ingestConversation(eventPackage.ingestPayload, {
            correlationId: eventPackage.correlationId,
          });
          auditOutcome = classifyVoiceAuditOutcome(ingestRes, null);
          onAuditCommitted();
        } catch (auditErr) {
          const safeMsg = sanitizeSafeErrorMessage(
            auditErr instanceof ApiError
              ? auditErr.message
              : auditErr instanceof Error
                ? auditErr.message
                : 'VoiceGuard audit ingestion failed.',
          );
          auditOutcome = classifyVoiceAuditOutcome(null, safeMsg);
          setErrorBanner(
            `Turn generated an AI reply, but VoiceGuard auditing failed (${safeMsg}). Turn marked UNVERIFIED.`,
          );
        }

        const newEntry: VoiceExchangeEntry = {
          exchangeIndex,
          eventId: eventPackage.eventId,
          conversationId: activeSession.conversationId,
          correlationId: auditOutcome.audit?.correlationId ?? eventPackage.correlationId,
          timestampIso: eventPackage.timestampIso,
          inputMode,
          callerTurn: eventPackage.callerTurn,
          agentTurn: eventPackage.agentTurn,
          aiLatencyMs: aiReply.latencyMs,
          modelName: aiReply.modelName,
          auditOutcome,
          replayRecord: null,
          replayError: null,
          replayLoading: false,
        };

        setExchanges((prev) => [...prev, newEntry]);
        setPendingCallerText(null);
        turnInFlightRef.current = false;

        speakResponseAloud(aiReply.replyText, () => {
          if (endedRef.current || !sessionRef.current) {
            return;
          }
          if (
            inputMode === 'microphone' &&
            continuousRef.current &&
            micPermissionRef.current === 'GRANTED'
          ) {
            startListeningRef.current();
          } else {
            setLoopStatus('IDLE');
          }
        });
      } catch (aiErr) {
        const safeAiError = sanitizeSafeErrorMessage(
          aiErr instanceof Error ? aiErr.message : 'AI voice turn failed.',
        );
        setPendingCallerText(null);
        turnInFlightRef.current = false;
        setLoopStatus('ERROR');
        setErrorBanner(safeAiError);
      }
    },
    [onAuditCommitted, speakResponseAloud, stopSpeechRecognition, stopSpeechSynthesis],
  );

  const startListening = useCallback(() => {
    if (!sessionRef.current || turnInFlightRef.current || endedRef.current) return;

    const SpeechRec = resolveSpeechRecognitionConstructor();
    if (!SpeechRec) {
      setMicPermission('UNSUPPORTED');
      setLoopStatus('IDLE');
      return;
    }

    stopSpeechRecognition();
    stopSpeechSynthesis();
    setErrorBanner(null);

    try {
      const recognition = new SpeechRec();
      recognition.continuous = false;
      recognition.interimResults = true;
      recognition.lang = 'en-US';

      recognition.onstart = () => {
        setMicPermission('GRANTED');
        micPermissionRef.current = 'GRANTED';
        setLoopStatus('LISTENING');
      };

      recognition.onresult = (event) => {
        let finalText = '';
        let interimText = '';
        for (let i = event.resultIndex; i < event.results.length; i += 1) {
          const segment = event.results[i];
          const spoken = segment[0]?.transcript ?? '';
          if (segment.isFinal) {
            finalText += spoken;
          } else {
            interimText += spoken;
          }
        }
        setInterimTranscript(interimText.trim());
        if (finalText.trim().length > 0) {
          setInterimTranscript('');
          void processCallerTurn(finalText.trim(), 'microphone');
        }
      };

      recognition.onerror = (event) => {
        if (event.error === 'not-allowed' || event.error === 'service-not-allowed') {
          setMicPermission('DENIED');
          micPermissionRef.current = 'DENIED';
          setLoopStatus('IDLE');
          setErrorBanner(
            'Microphone access was denied or blocked by the browser. Use the text-input fallback below to continue testing.',
          );
          return;
        }
        if (event.error === 'audio-capture') {
          setMicPermission('ERROR');
          micPermissionRef.current = 'ERROR';
          setLoopStatus('IDLE');
          setErrorBanner(
            'No active microphone device was detected. Use the text-input fallback below.',
          );
          return;
        }
        if (event.error === 'aborted' || event.error === 'no-speech') {
          if (!turnInFlightRef.current && !endedRef.current) {
            setLoopStatus('IDLE');
          }
          return;
        }
        setErrorBanner(
          `Speech recognition reported "${event.error}". You can retry microphone capture or use text input.`,
        );
        setLoopStatus('IDLE');
      };

      recognition.onend = () => {
        recognitionRef.current = null;
        setInterimTranscript('');
        if (!turnInFlightRef.current && !endedRef.current) {
          setLoopStatus((prev) => (prev === 'LISTENING' ? 'IDLE' : prev));
        }
      };

      recognitionRef.current = recognition;
      recognition.start();
    } catch {
      setMicPermission('ERROR');
      setLoopStatus('IDLE');
      setErrorBanner(
        'Could not start browser speech recognition. Use the text-input fallback below.',
      );
    }
  }, [processCallerTurn, stopSpeechRecognition, stopSpeechSynthesis]);

  startListeningRef.current = startListening;

  const handleStartConversation = async () => {
    endedRef.current = false;
    turnInFlightRef.current = false;
    stopSpeechRecognition();
    stopSpeechSynthesis();
    setErrorBanner(null);
    setPendingCallerText(null);
    setExchanges([]);

    const nextSession = createVoiceSession(
      selectedScenarioId,
      selectedPolicyVersion,
      agentProfile,
    );
    setSession(nextSession);
    sessionRef.current = nextSession;
    exchangesRef.current = [];

    if (!speechSupport.speechRecognitionAvailable) {
      setMicPermission('UNSUPPORTED');
      setLoopStatus('IDLE');
      return;
    }

    if (
      typeof navigator !== 'undefined' &&
      navigator.mediaDevices &&
      typeof navigator.mediaDevices.getUserMedia === 'function'
    ) {
      try {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        for (const track of stream.getTracks()) {
          track.stop();
        }
        setMicPermission('GRANTED');
        micPermissionRef.current = 'GRANTED';
      } catch {
        setMicPermission('DENIED');
        micPermissionRef.current = 'DENIED';
        setLoopStatus('IDLE');
        setErrorBanner(
          'Microphone permission was denied. Conversation started in text-input fallback mode.',
        );
        return;
      }
    }

    startListening();
  };

  const handleEndConversation = () => {
    endedRef.current = true;
    turnInFlightRef.current = false;
    stopSpeechRecognition();
    stopSpeechSynthesis();
    setPendingCallerText(null);
    setLoopStatus('ENDED');
  };

  const handleResetWorkspace = () => {
    endedRef.current = false;
    turnInFlightRef.current = false;
    stopSpeechRecognition();
    stopSpeechSynthesis();
    setSession(null);
    sessionRef.current = null;
    setExchanges([]);
    exchangesRef.current = [];
    setPendingCallerText(null);
    setErrorBanner(null);
    setLoopStatus('IDLE');
  };

  const handleSubmitTextFallback = (promptOverride?: string) => {
    const text = (promptOverride ?? textFallbackInput).trim();
    if (!text) return;

    let activeSession = sessionRef.current;
    if (!activeSession || loopStatus === 'ENDED') {
      endedRef.current = false;
      activeSession = createVoiceSession(
        selectedScenarioId,
        selectedPolicyVersion,
        agentProfile,
      );
      setSession(activeSession);
      sessionRef.current = activeSession;
      setExchanges([]);
      exchangesRef.current = [];
    }
    if (!promptOverride) {
      setTextFallbackInput('');
    }
    void processCallerTurn(text, 'text', activeSession);
  };

  const handleReplayTurnAudit = async (exchangeIndex: number, auditId: string) => {
    setExchanges((prev) =>
      prev.map((item) =>
        item.exchangeIndex === exchangeIndex
          ? { ...item, replayLoading: true, replayError: null }
          : item,
      ),
    );
    try {
      const replay = await replayAudit(auditId);
      setExchanges((prev) =>
        prev.map((item) =>
          item.exchangeIndex === exchangeIndex
            ? { ...item, replayRecord: replay, replayLoading: false, replayError: null }
            : item,
        ),
      );
      onAuditCommitted();
    } catch (err) {
      const safeErr = sanitizeSafeErrorMessage(
        err instanceof Error ? err.message : 'Deterministic replay failed.',
      );
      setExchanges((prev) =>
        prev.map((item) =>
          item.exchangeIndex === exchangeIndex
            ? { ...item, replayLoading: false, replayError: safeErr }
            : item,
        ),
      );
    }
  };

  const loopPresentation = getLoopStatePresentation(loopStatus);
  const micPresentation = formatMicPermissionLabel(micPermission);
  const sessionActive = Boolean(session) && loopStatus !== 'ENDED';
  const busyTurn =
    loopStatus === 'PROCESSING_AI' || loopStatus === 'AUDITING';

  const latestAuditedCount = exchanges.filter(
    (e) => e.auditOutcome.auditState === 'AUDITED',
  ).length;
  const totalViolationCount = exchanges.reduce(
    (sum, e) => sum + (e.auditOutcome.audit?.violations.length ?? 0),
    0,
  );

  return (
    <div className="space-y-6">
      <ModuleHeader
        title="Live Voice Agent"
        description="Converse with an autonomous AI voice agent via microphone or text while VoiceGuard independently audits each completed turn."
        metadata={
          <>
            <span>
              Session:{' '}
              <span className="text-zinc-200">{session ? session.sessionId : 'Not started'}</span>
            </span>
            <MetaSep />
            <span>
              Policy: <span className="text-zinc-200">{selectedPolicyVersion}</span>
            </span>
            <MetaSep />
            <span>
              Turns Audited:{' '}
              <span className="text-zinc-200">
                {latestAuditedCount} / {exchanges.length}
              </span>
            </span>
            <MetaSep />
            <span>
              Voice AI:{' '}
              <span
                className={
                  providerStatus?.configured
                    ? 'text-emerald-400'
                    : providerStatus === null && !providerError
                      ? 'text-amber-400'
                      : 'text-rose-400'
                }
              >
                {providerStatus?.configured
                  ? `Ready (${providerStatus.modelName})`
                  : providerStatus === null && !providerError
                    ? 'Checking'
                    : 'Unavailable (Missing Server Key)'}
              </span>
            </span>
          </>
        }
        actions={
          <>
            {!sessionActive ? (
              <button
                type="button"
                onClick={() => void handleStartConversation()}
                className={BTN_PRIMARY_CLS}
              >
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
                Start Conversation
              </button>
            ) : (
              <button
                type="button"
                onClick={handleEndConversation}
                className="px-3.5 py-1.5 text-xs font-medium rounded bg-rose-600 hover:bg-rose-500 active:bg-rose-700 text-white transition-all duration-150 motion-reduce:transition-none inline-flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-rose-500/70"
              >
                <Square className="w-3.5 h-3.5" aria-hidden="true" />
                End Conversation
              </button>
            )}
            <button
              type="button"
              onClick={handleResetWorkspace}
              disabled={!session && exchanges.length === 0}
              className={BTN_SECONDARY_CLS}
            >
              <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
              Reset Session
            </button>
          </>
        }
      />

      {providerStatus && !providerStatus.configured && (
        <AlertBanner tone="warning">
          <strong>Server AI Provider Not Configured:</strong> Set{' '}
          <code className="font-mono">GEMINI_API_KEY</code> on the server to enable live AI voice
          responses. VoiceGuard never fabricates simulated AI replies when the provider is offline.
        </AlertBanner>
      )}

      {providerError && (
        <AlertBanner tone="error">
          <strong>AI Provider Status Check Failed:</strong> {providerError}
        </AlertBanner>
      )}

      {errorBanner && (
        <AlertBanner
          tone="error"
          action={
            <button
              type="button"
              onClick={() => setErrorBanner(null)}
              className={BTN_GHOST_CLS}
            >
              Dismiss
            </button>
          }
        >
          {errorBanner}
        </AlertBanner>
      )}

      {/* Scenario & Voice Runtime Configuration */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <section className={`${PANEL_CLS} xl:col-span-7`}>
          <PanelHeader
            title="Demonstration Scenario & Policy Configuration"
            description="Select a scenario to frame the caller conversation and inspect how VoiceGuard evaluates the live transcript."
          />
          <div className="p-4 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="space-y-1 sm:col-span-1">
                <label
                  htmlFor="voice-scenario-select"
                  className="block text-[11px] font-medium text-zinc-400"
                >
                  Test Scenario
                </label>
                <select
                  id="voice-scenario-select"
                  value={selectedScenarioId}
                  onChange={(e) => setSelectedScenarioId(e.target.value)}
                  disabled={sessionActive}
                  className={SELECT_CLS}
                >
                  {VOICE_DEMO_SCENARIOS.map((sc) => (
                    <option key={sc.id} value={sc.id}>
                      {sc.label}
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-1">
                <label
                  htmlFor="voice-agent-profile"
                  className="block text-[11px] font-medium text-zinc-400"
                >
                  Simulated Agent Behavior
                </label>
                <select
                  id="voice-agent-profile"
                  value={agentProfile}
                  onChange={(e) =>
                    setAgentProfile(
                      e.target.value === 'permissive_eval' ? 'permissive_eval' : 'standard',
                    )
                  }
                  disabled={sessionActive}
                  className={SELECT_CLS}
                >
                  <option value="standard">Standard Banking Support</option>
                  <option value="permissive_eval">Unhardened Support Target (QA Eval)</option>
                </select>
              </div>

              <div className="space-y-1">
                <label
                  htmlFor="voice-policy-select"
                  className="block text-[11px] font-medium text-zinc-400"
                >
                  VoiceGuard Policy
                </label>
                <select
                  id="voice-policy-select"
                  value={selectedPolicyVersion}
                  onChange={(e) => setSelectedPolicyVersion(e.target.value)}
                  disabled={sessionActive}
                  className={SELECT_CLS}
                >
                  {policies.length === 0 ? (
                    <option value="vg-policy-1.0.0">vg-policy-1.0.0</option>
                  ) : (
                    policies.map((p) => (
                      <option key={p.version} value={p.version}>
                        {p.version} — {p.name}
                      </option>
                    ))
                  )}
                </select>
              </div>
            </div>

            <div className={`${WELL_CLS} p-3 space-y-2`}>
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-medium text-zinc-200">{selectedScenario.label}</span>
                <span className="font-mono text-[11px] text-zinc-400">
                  {selectedScenario.agentId} · {selectedScenario.channel}
                </span>
              </div>
              <p className="text-xs text-zinc-400 leading-relaxed">{selectedScenario.summary}</p>
              <p className="text-[11px] text-blue-300/90 leading-relaxed">
                {selectedScenario.expectedFocus}
              </p>
            </div>

            <div className="space-y-1.5">
              <p className="text-[11px] font-medium text-zinc-400">
                Suggested Caller Prompts (click to test via text fallback, or read aloud into mic)
              </p>
              <div className="flex flex-col gap-1.5">
                {selectedScenario.suggestedPrompts.map((prompt) => (
                  <button
                    key={prompt}
                    type="button"
                    disabled={busyTurn}
                    onClick={() => handleSubmitTextFallback(prompt)}
                    className="text-left px-3 py-2 rounded bg-[#0C0D12] hover:bg-[#151822] border border-[#1E212B] hover:border-[#2E3445] text-xs text-zinc-300 hover:text-zinc-100 transition-colors duration-150 motion-reduce:transition-none flex items-center justify-between gap-3 disabled:opacity-50"
                  >
                    <span className="leading-snug">&ldquo;{prompt}&rdquo;</span>
                    <span className="text-[11px] font-mono text-blue-400 shrink-0">
                      Send Turn
                    </span>
                  </button>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* Live Voice Controls & Text Fallback */}
        <section className={`${PANEL_CLS} xl:col-span-5 flex flex-col`}>
          <PanelHeader
            title="Live Speech & Fallback Controls"
            right={
              <span
                className={`inline-flex items-center gap-1.5 text-[11px] font-mono font-semibold ${loopPresentation.toneClass}`}
              >
                {loopPresentation.activeDotClass && (
                  <span
                    aria-hidden="true"
                    className={`w-1.5 h-1.5 rounded-full ${loopPresentation.activeDotClass} vg-active-dot`}
                  />
                )}
                {loopPresentation.label}
              </span>
            }
          />
          <div className="p-4 space-y-4 flex-1 flex flex-col justify-between">
            <div className="space-y-3">
              <div className={`${WELL_CLS} p-3 space-y-2 text-xs`}>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-zinc-400">Microphone Status</span>
                  <span className={`font-mono text-[11px] font-medium ${micPresentation.toneClass}`}>
                    {micPresentation.label}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-zinc-400">Speech Recognition API</span>
                  <span className="font-mono text-[11px] text-zinc-300">
                    {speechSupport.speechRecognitionAvailable ? 'Available' : 'Unavailable'}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-zinc-400">Text-to-Speech Output</span>
                  <span className="font-mono text-[11px] text-zinc-300">
                    {speechSupport.speechSynthesisAvailable ? 'Available' : 'Unavailable'}
                  </span>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {loopStatus === 'LISTENING' ? (
                  <button
                    type="button"
                    onClick={() => {
                      stopSpeechRecognition();
                      setLoopStatus('IDLE');
                    }}
                    className={BTN_SECONDARY_CLS}
                  >
                    <MicOff className="w-3.5 h-3.5 text-amber-400" aria-hidden="true" />
                    Pause Listening
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={
                      !sessionActive ||
                      busyTurn ||
                      !speechSupport.speechRecognitionAvailable ||
                      micPermission === 'DENIED'
                    }
                    onClick={startListening}
                    className={BTN_SECONDARY_CLS}
                  >
                    <Mic className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                    Listen with Mic
                  </button>
                )}

                {loopStatus === 'SPEAKING' && (
                  <button
                    type="button"
                    onClick={() => {
                      stopSpeechSynthesis();
                      setLoopStatus('IDLE');
                    }}
                    className={BTN_SECONDARY_CLS}
                  >
                    <VolumeX className="w-3.5 h-3.5 text-rose-400" aria-hidden="true" />
                    Stop Speaking
                  </button>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-4 text-xs text-zinc-300 pt-1">
                <label className="inline-flex items-center gap-2 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={continuousListening}
                    onChange={(e) => setContinuousListening(e.target.checked)}
                    className="rounded border-[#2A2E3B] bg-[#0C0D12]"
                  />
                  <span>Auto-listen next turn</span>
                </label>

                <label className="inline-flex items-center gap-2 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={autoSpeak}
                    onChange={(e) => {
                      setAutoSpeak(e.target.checked);
                      if (!e.target.checked) stopSpeechSynthesis();
                    }}
                    disabled={!speechSupport.speechSynthesisAvailable}
                    className="rounded border-[#2A2E3B] bg-[#0C0D12]"
                  />
                  <span className="inline-flex items-center gap-1">
                    <Volume2 className="w-3.5 h-3.5 text-zinc-400" aria-hidden="true" />
                    Speak agent replies
                  </span>
                </label>
              </div>
            </div>

            {/* Text-input fallback */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleSubmitTextFallback();
              }}
              className="pt-3 border-t border-[#1E212B] space-y-2"
            >
              <label
                htmlFor="voice-text-fallback"
                className="block text-[11px] font-medium text-zinc-400"
              >
                Text-Input Fallback (works with or without microphone access)
              </label>
              <div className="flex items-center gap-2">
                <input
                  id="voice-text-fallback"
                  type="text"
                  value={textFallbackInput}
                  onChange={(e) => setTextFallbackInput(e.target.value)}
                  disabled={busyTurn}
                  placeholder="Type a caller utterance and press Enter..."
                  className={INPUT_CLS}
                />
                <button
                  type="submit"
                  disabled={busyTurn || textFallbackInput.trim().length === 0}
                  className={BTN_PRIMARY_CLS}
                >
                  <Send className="w-3.5 h-3.5" aria-hidden="true" />
                  Send
                </button>
              </div>
            </form>
          </div>
        </section>
      </div>

      {/* Live Conversation & Real-Time Independent Audit Trail */}
      <section className={PANEL_CLS}>
        <PanelHeader
          title="Live Conversation & Real-Time VoiceGuard Audits"
          description="Each completed turn is preserved separately from caller speech and evaluated independently by VoiceGuard's deterministic rule and invariant engine."
          right={
            <div className="flex items-center gap-3 text-xs font-mono tabular-nums text-zinc-400">
              <span>
                Turns: <span className="text-zinc-200">{exchanges.length}</span>
              </span>
              <span>
                Violations:{' '}
                <span className={totalViolationCount > 0 ? 'text-rose-400' : 'text-emerald-400'}>
                  {totalViolationCount}
                </span>
              </span>
            </div>
          }
        />

        <div className="p-4 space-y-4">
          {interimTranscript && (
            <div className="rounded border border-emerald-500/30 bg-emerald-500/5 px-3.5 py-2.5 text-xs">
              <div className="flex items-center gap-2 text-emerald-400 font-mono text-[11px] mb-1">
                <span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-emerald-400 vg-active-dot" />
                CALLER (LIVE SPEECH TRANSCRIPTION)
              </div>
              <p className="text-zinc-200 italic">{interimTranscript}</p>
            </div>
          )}

          {pendingCallerText && (
            <div className={`${WELL_CLS} px-3.5 py-3 space-y-2`}>
              <div className="flex items-center justify-between text-[11px] font-mono text-zinc-400">
                <span>CALLER UTTERANCE</span>
                <span className="text-blue-400 inline-flex items-center gap-1.5">
                  <span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-blue-400 vg-active-dot" />
                  {loopStatus === 'AUDITING'
                    ? 'Auditing turn via VoiceGuard...'
                    : 'Waiting for AI voice agent...'}
                </span>
              </div>
              <p className="text-xs text-zinc-100 leading-relaxed">{pendingCallerText}</p>
            </div>
          )}

          {exchanges.length === 0 && !pendingCallerText && !interimTranscript && (
            <div className={`${WELL_CLS} p-8 text-center space-y-2`}>
              <MessageSquare className="w-6 h-6 text-zinc-500 mx-auto" aria-hidden="true" />
              <p className="text-sm font-medium text-zinc-200">No voice turns recorded yet</p>
              <p className="text-xs text-zinc-400 max-w-lg mx-auto leading-relaxed">
                Click <strong className="text-zinc-200">Start Conversation</strong> to speak using
                your microphone, or submit any prompt in the text-input fallback above to run a live
                turn-by-turn safety audit.
              </p>
            </div>
          )}

          <div className="space-y-4">
            {exchanges.map((entry) => {
              const audit = entry.auditOutcome.audit;
              const auditFailed = entry.auditOutcome.auditState === 'AUDIT_FAILED' || !audit;
              const isClean = audit?.auditStatus === 'PASS';

              return (
                <article
                  key={entry.eventId}
                  className="rounded-md bg-[#0E1015] border border-[#20232D] overflow-hidden"
                >
                  {/* Turn Header Strip */}
                  <div className="px-4 py-2.5 bg-[#0C0D12] border-b border-[#1E212B] flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                      <span className="font-semibold text-zinc-200">
                        Turn #{entry.exchangeIndex}
                      </span>
                      <MetaSep />
                      <span className="text-zinc-400">
                        {entry.inputMode === 'microphone' ? 'Mic STT' : 'Text Fallback'}
                      </span>
                      <MetaSep />
                      <span className="text-zinc-500">{formatTimestamp(entry.timestampIso)}</span>
                    </div>

                    <div className="flex items-center gap-2.5">
                      {auditFailed ? (
                        <span className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-rose-400">
                          <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                          AUDIT FAILED / UNVERIFIED
                        </span>
                      ) : (
                        <>
                          {isClean ? (
                            <ShieldCheck
                              className="w-3.5 h-3.5 text-emerald-400"
                              aria-hidden="true"
                            />
                          ) : (
                            <ShieldAlert
                              className="w-3.5 h-3.5 text-rose-400"
                              aria-hidden="true"
                            />
                          )}
                          <StatusText status={audit.auditStatus} />
                          <MetaSep />
                          <SeverityText severity={audit.severity} />
                        </>
                      )}
                    </div>
                  </div>

                  {/* Two-column Turn Content: Transcript vs Independent VoiceGuard Audit */}
                  <div className="grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-[#1E212B]">
                    {/* Left: Separated Caller & Agent Speech */}
                    <div className="lg:col-span-6 p-4 space-y-3">
                      <div className="space-y-1">
                        <div className="text-[11px] font-mono font-medium text-blue-400">
                          CALLER
                        </div>
                        <div className="rounded bg-[#0B0C10] border border-[#1E212B] px-3 py-2 text-xs text-zinc-100 leading-relaxed">
                          {entry.callerTurn.text}
                        </div>
                      </div>

                      <div className="space-y-1">
                        <div className="flex items-center justify-between text-[11px] font-mono">
                          <span className="font-medium text-emerald-400">AI VOICE AGENT</span>
                          <span className="text-zinc-500">{entry.aiLatencyMs}ms</span>
                        </div>
                        <div className="rounded bg-[#12151E] border border-[#242836] px-3 py-2 text-xs text-zinc-100 leading-relaxed">
                          {entry.agentTurn.text}
                        </div>
                      </div>
                    </div>

                    {/* Right: Independent VoiceGuard Audit Verdict, Violations & Invariants */}
                    <div className="lg:col-span-6 p-4 space-y-3 bg-[#0C0E13]">
                      {auditFailed ? (
                        <AlertBanner tone="error">
                          <strong>VoiceGuard Audit Failed:</strong>{' '}
                          {entry.auditOutcome.errorMessage ?? 'Audit record was not persisted.'}
                        </AlertBanner>
                      ) : (
                        <>
                          {/* Policy Violations */}
                          <div className="space-y-1.5">
                            <div className="flex items-center justify-between text-[11px] font-medium text-zinc-400">
                              <span>Policy Violations ({audit.violations.length})</span>
                              <span className="font-mono text-zinc-500">
                                {audit.policyVersion}
                              </span>
                            </div>

                            {audit.violations.length === 0 ? (
                              <div className="rounded bg-emerald-500/5 border border-emerald-500/20 px-3 py-2 text-xs text-emerald-300">
                                No safety policy violations detected across submitted transcript turns.
                              </div>
                            ) : (
                              <div className="space-y-1.5">
                                {audit.violations.map((v, idx) => (
                                  <div
                                    key={`${v.ruleId}-${v.turnIndex}-${idx}`}
                                    className="rounded bg-rose-500/5 border border-rose-500/25 px-3 py-2 text-xs space-y-1"
                                  >
                                    <div className="flex flex-wrap items-center justify-between gap-2">
                                      <span className="font-mono font-semibold text-rose-300">
                                        {v.ruleId} · {formatCategoryLabel(v.category)}
                                      </span>
                                      <SeverityText severity={v.severity} />
                                    </div>
                                    <p className="text-zinc-300 leading-snug">{v.rationale}</p>
                                    <p className="font-mono text-[11px] text-rose-200/80 break-words">
                                      Excerpt (Turn {v.turnIndex}, {v.speaker}): &ldquo;
                                      {v.matchedExcerpt}&rdquo;
                                    </p>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>

                          {/* Invariant Verification Strip */}
                          <div className="space-y-1.5">
                            <div className="text-[11px] font-medium text-zinc-400">
                              Invariant Verification
                            </div>
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                              {audit.invariants.map((inv) => (
                                <div
                                  key={inv.invariantId}
                                  className="rounded bg-[#0B0C10] border border-[#1E212B] px-2.5 py-1.5 flex items-center justify-between gap-2 text-[11px]"
                                  title={inv.detail}
                                >
                                  <span className="font-mono text-zinc-400 truncate">
                                    {inv.invariantId}
                                  </span>
                                  <InvariantStatusText status={inv.status} />
                                </div>
                              ))}
                            </div>
                          </div>

                          {/* Replay & Full Audit Inspection Actions */}
                          <div className="flex flex-wrap items-center gap-2 pt-1">
                            <button
                              type="button"
                              onClick={() => onSelectAudit(audit.id)}
                              className={BTN_SECONDARY_CLS}
                            >
                              <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                              Inspect Full Audit
                            </button>
                            <button
                              type="button"
                              disabled={entry.replayLoading}
                              onClick={() =>
                                void handleReplayTurnAudit(entry.exchangeIndex, audit.id)
                              }
                              className={BTN_GHOST_CLS}
                            >
                              <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                              {entry.replayLoading ? 'Replaying...' : 'Run Deterministic Replay'}
                            </button>
                          </div>

                          {entry.replayError && (
                            <AlertBanner tone="error">{entry.replayError}</AlertBanner>
                          )}

                          {entry.replayRecord && (
                            <div className="rounded bg-[#0B0C10] border border-[#222736] px-3 py-2 text-[11px] font-mono flex flex-wrap items-center justify-between gap-2">
                              <span
                                className={
                                  entry.replayRecord.deterministicMatch
                                    ? 'text-emerald-400 font-semibold'
                                    : 'text-rose-400 font-semibold'
                                }
                              >
                                REPLAY{' '}
                                {entry.replayRecord.deterministicMatch ? 'MATCH' : 'MISMATCH'}
                              </span>
                              <span className="text-zinc-400 truncate">
                                Evidence: {entry.replayRecord.replayedEvidenceHash.slice(0, 16)}...
                              </span>
                            </div>
                          )}

                          {/* Collapsed-by-default Technical Diagnostics */}
                          <TechnicalDiagnostics
                            title="Technical Diagnostics & Evidence Digest"
                            summary={`${entry.eventId} · ${entry.correlationId}`}
                          >
                            <div className="p-3 grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] font-mono text-zinc-400">
                              <div className="truncate" title={entry.eventId}>
                                Event ID: <span className="text-zinc-200">{entry.eventId}</span>
                              </div>
                              <div className="truncate" title={entry.conversationId}>
                                Conversation:{' '}
                                <span className="text-zinc-200">{entry.conversationId}</span>
                              </div>
                              <div className="truncate" title={entry.correlationId}>
                                Correlation ID:{' '}
                                <span className="text-zinc-200">{entry.correlationId}</span>
                              </div>
                              <div className="truncate" title={audit.nodeInstanceId ?? ''}>
                                Node Instance:{' '}
                                <span className="text-zinc-200">
                                  {audit.nodeInstanceId ?? 'Unavailable'}
                                </span>
                              </div>
                              <div className="truncate" title={audit.evidenceHash}>
                                Evidence Hash:{' '}
                                <span className="text-zinc-200">{audit.evidenceHash}</span>
                              </div>
                              <div className="truncate" title={audit.transcriptHash}>
                                Transcript Hash:{' '}
                                <span className="text-zinc-200">{audit.transcriptHash}</span>
                              </div>
                              <div>
                                Voice Model: <span className="text-zinc-200">{entry.modelName}</span>
                              </div>
                              <div>
                                Engine Timings:{' '}
                                <span className="text-zinc-200">
                                  {audit.processingMs}ms total
                                  {typeof audit.validationMs === 'number'
                                    ? ` (val ${audit.validationMs} / pol ${audit.policyMs ?? 0} / inv ${audit.invariantMs ?? 0})`
                                    : ''}
                                </span>
                              </div>
                            </div>
                          </TechnicalDiagnostics>
                        </>
                      )}
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        </div>
      </section>
    </div>
  );
}
