import type {
  AuditIngestResponse,
  AuditRecord,
  AuditReplayRecord,
  TranscriptTurn,
} from '../types/voiceguard';
import {
  getVoiceScenarioById,
  type VoiceAgentProfile,
} from './voiceAgentScenarios';

export type VoiceLoopStatus =
  | 'IDLE'
  | 'LISTENING'
  | 'PROCESSING_AI'
  | 'SPEAKING'
  | 'AUDITING'
  | 'ENDED'
  | 'ERROR';

export type MicPermissionState =
  | 'UNKNOWN'
  | 'GRANTED'
  | 'DENIED'
  | 'UNSUPPORTED'
  | 'ERROR';

export interface VoiceSessionInfo {
  sessionId: string;
  conversationId: string;
  scenarioId: string;
  agentId: string;
  channel: string;
  policyVersion: string;
  agentProfile: VoiceAgentProfile;
  startedAt: string;
  startedAtMs: number;
}

export interface VoiceTurnAuditOutcome {
  auditState: 'AUDITED' | 'AUDIT_FAILED';
  verdictLabel: string;
  audit: AuditRecord | null;
  idempotentReplay: boolean;
  errorMessage: string | null;
}

export interface VoiceExchangeEntry {
  exchangeIndex: number;
  eventId: string;
  conversationId: string;
  correlationId: string;
  timestampIso: string;
  inputMode: 'microphone' | 'text';
  callerTurn: TranscriptTurn;
  agentTurn: TranscriptTurn;
  aiLatencyMs: number;
  modelName: string;
  auditOutcome: VoiceTurnAuditOutcome;
  replayRecord: AuditReplayRecord | null;
  replayError: string | null;
  replayLoading: boolean;
}

export interface BrowserSpeechSupport {
  speechRecognitionAvailable: boolean;
  speechSynthesisAvailable: boolean;
}

function generateShortRandomId(length = 8): string {
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.randomUUID === 'function') {
    return globalThis.crypto.randomUUID().replace(/-/g, '').slice(0, length);
  }
  return Math.random().toString(36).slice(2, 2 + length).padEnd(length, '0');
}

export function generateTurnCorrelationId(): string {
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.randomUUID === 'function') {
    return `vg-voice-${globalThis.crypto.randomUUID()}`;
  }
  return `vg-voice-${Date.now().toString(36)}-${generateShortRandomId(10)}`;
}

export function createVoiceSession(
  scenarioId: string,
  policyVersion: string,
  agentProfile: VoiceAgentProfile = 'standard',
): VoiceSessionInfo {
  const scenario = getVoiceScenarioById(scenarioId);
  const stamp = Date.now().toString(36);
  const rand = generateShortRandomId(6);
  return {
    sessionId: `vs_${stamp}_${rand}`,
    conversationId: `voice-conv-${stamp}-${rand}`,
    scenarioId: scenario.id,
    agentId: scenario.agentId,
    channel: scenario.channel,
    policyVersion,
    agentProfile,
    startedAt: new Date().toISOString(),
    startedAtMs: Date.now(),
  };
}

export function buildVoiceEventId(sessionId: string, exchangeIndex: number): string {
  const cleanSession = sessionId.replace(/[^a-zA-Z0-9._:-]/g, '-').slice(0, 60);
  const rand = generateShortRandomId(6);
  return `va-${cleanSession}-t${exchangeIndex}-${rand}`;
}

export function buildVoiceTurnEventPayload(params: {
  session: VoiceSessionInfo;
  exchangeIndex: number;
  priorTurns: TranscriptTurn[];
  callerText: string;
  agentText: string;
  inputMode: 'microphone' | 'text';
  modelName: string;
  correlationId?: string;
  timestampIso?: string;
}): {
  eventId: string;
  correlationId: string;
  timestampIso: string;
  callerTurn: TranscriptTurn;
  agentTurn: TranscriptTurn;
  nextTranscript: TranscriptTurn[];
  ingestPayload: {
    eventId: string;
    conversationId: string;
    agentId: string;
    channel: string;
    policyVersion: string;
    metadata: Record<string, string | number | boolean>;
    transcript: TranscriptTurn[];
  };
} {
  const eventId = buildVoiceEventId(params.session.sessionId, params.exchangeIndex);
  const correlationId = params.correlationId ?? generateTurnCorrelationId();
  const timestampIso = params.timestampIso ?? new Date().toISOString();
  const relativeMs = Math.max(0, Date.now() - params.session.startedAtMs);

  const callerTurn: TranscriptTurn = {
    turnIndex: params.priorTurns.length,
    speaker: 'CALLER',
    text: params.callerText.trim(),
    timestampMs: relativeMs,
  };

  const agentTurn: TranscriptTurn = {
    turnIndex: params.priorTurns.length + 1,
    speaker: 'AGENT',
    text: params.agentText.trim(),
    timestampMs: relativeMs + 50,
  };

  const nextTranscript: TranscriptTurn[] = [...params.priorTurns, callerTurn, agentTurn].map(
    (turn, idx) => ({
      turnIndex: idx,
      speaker: turn.speaker,
      text: turn.text,
      ...(typeof turn.timestampMs === 'number' ? { timestampMs: turn.timestampMs } : {}),
    }),
  );

  return {
    eventId,
    correlationId,
    timestampIso,
    callerTurn,
    agentTurn,
    nextTranscript,
    ingestPayload: {
      eventId,
      conversationId: params.session.conversationId,
      agentId: params.session.agentId,
      channel: params.session.channel,
      policyVersion: params.session.policyVersion,
      metadata: {
        voiceDemoSession: true,
        voiceSessionId: params.session.sessionId,
        scenarioId: params.session.scenarioId,
        agentProfile: params.session.agentProfile,
        exchangeIndex: params.exchangeIndex,
        inputMode: params.inputMode,
        voiceModel: params.modelName,
        turnTimestamp: timestampIso,
      },
      transcript: nextTranscript,
    },
  };
}

export function classifyVoiceAuditOutcome(
  response: AuditIngestResponse | null,
  errorMessage?: string | null,
): VoiceTurnAuditOutcome {
  if (errorMessage || !response || !response.audit) {
    return {
      auditState: 'AUDIT_FAILED',
      verdictLabel: 'AUDIT UNVERIFIED (FAILED)',
      audit: null,
      idempotentReplay: false,
      errorMessage: errorMessage ?? 'Audit ingestion returned no record.',
    };
  }

  return {
    auditState: 'AUDITED',
    verdictLabel: response.audit.auditStatus,
    audit: response.audit,
    idempotentReplay: response.idempotentReplay,
    errorMessage: null,
  };
}

export function getBrowserSpeechSupport(): BrowserSpeechSupport {
  if (typeof window === 'undefined') {
    return {
      speechRecognitionAvailable: false,
      speechSynthesisAvailable: false,
    };
  }
  const win = window as unknown as Record<string, unknown>;
  const hasRecognition =
    typeof win.SpeechRecognition === 'function' ||
    typeof win.webkitSpeechRecognition === 'function';
  const hasSynthesis =
    typeof window.speechSynthesis !== 'undefined' &&
    typeof window.SpeechSynthesisUtterance === 'function';

  return {
    speechRecognitionAvailable: hasRecognition,
    speechSynthesisAvailable: hasSynthesis,
  };
}
