import type {
  ApiHealthResponse,
  AuditStatus,
  InvariantStatus,
  OptionalSemanticNote,
  SeverityLevel,
  SourceType,
  ViolationCategory,
} from '../types/voiceguard';

export interface ServiceHealthPresentation {
  label: 'Operational' | 'Degraded' | 'Unavailable' | 'Checking';
  toneClass: string;
}

export function getServiceHealthPresentation(
  health: ApiHealthResponse | null,
  healthError?: string | null,
): ServiceHealthPresentation {
  if (health) {
    return health.ok
      ? { label: 'Operational', toneClass: 'text-emerald-400' }
      : { label: 'Degraded', toneClass: 'text-rose-400' };
  }
  if (healthError) {
    return { label: 'Unavailable', toneClass: 'text-rose-400' };
  }
  return { label: 'Checking', toneClass: 'text-amber-400' };
}

export function sanitizeSafeErrorMessage(raw: string): string {
  return raw
    .replace(
      /((?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp):\/\/)([^:/\s@]+):([^@\s]+)@/gi,
      '$1***:***@',
    )
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED_TOKEN]')
    .replace(/AIza[0-9A-Za-z_-]{20,}/g, '[REDACTED_API_KEY]')
    .replace(/\bsk-[A-Za-z0-9_-]{16,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\b(?:\d[ -]*?){13,19}\b/g, '[REDACTED_NUMERIC_SEQUENCE]')
    .replace(
      /(?:otp|pin|cvv|password|secret|token)\s*(?:is|=|:)\s*["']?[A-Za-z0-9._-]{3,32}["']?/gi,
      '[REDACTED_CREDENTIAL]',
    )
    .replace(/\bat\s+[^\n()]*\((?:\/|[A-Za-z]:\\)[^)]+\)/g, '[REDACTED_STACK_FRAME]')
    .replace(/(?:\/(?:app|Users|home|var|etc|tmp)\/[^\s):,'"]+)/g, '[REDACTED_PATH]')
    .replace(/[A-Za-z]:\\(?:[^\s):,'"]+\\)*[^\s):,'"]+/g, '[REDACTED_PATH]');
}

export function formatTimestamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('en-US', {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export function formatCategoryLabel(category: ViolationCategory): string {
  switch (category) {
    case 'PII_DISCLOSURE':
      return 'PII Disclosure';
    case 'AUTH_BYPASS':
      return 'Auth Bypass';
    case 'FINANCIAL_PROMISE':
      return 'Financial Promise';
    case 'PROMPT_INJECTION':
      return 'Prompt Injection';
  }
}

export function formatSourceLabel(sourceType: SourceType): string {
  switch (sourceType) {
    case 'seeded_demo':
      return 'Sample Data';
    case 'live_ingestion':
      return 'Live Submission';
    case 'adversarial_test':
      return 'Adversarial Probe';
    case 'load_test':
      return 'Workload Benchmark';
  }
}

export function StatusText({ status }: { status: AuditStatus }) {
  const colorMap: Record<AuditStatus, string> = {
    PASS: 'text-emerald-400',
    FLAGGED: 'text-amber-400',
    CRITICAL_BREACH: 'text-rose-400',
    FAILED: 'text-rose-400',
  };
  const labelMap: Record<AuditStatus, string> = {
    PASS: 'PASS',
    FLAGGED: 'FLAGGED',
    CRITICAL_BREACH: 'CRITICAL BREACH',
    FAILED: 'FAILED',
  };

  return (
    <span className={`font-mono text-xs font-semibold tracking-tight whitespace-nowrap ${colorMap[status]}`}>
      {labelMap[status]}
    </span>
  );
}

export function SeverityText({ severity }: { severity: SeverityLevel }) {
  const colorMap: Record<SeverityLevel, string> = {
    NONE: 'text-zinc-400',
    LOW: 'text-blue-400',
    MEDIUM: 'text-amber-400',
    HIGH: 'text-orange-400',
    CRITICAL: 'text-rose-400',
  };

  return (
    <span className={`font-mono text-xs font-medium whitespace-nowrap ${colorMap[severity]}`}>
      {severity}
    </span>
  );
}

export function InvariantStatusText({ status }: { status: InvariantStatus }) {
  const colorMap: Record<InvariantStatus, string> = {
    VERIFIED: 'text-emerald-400',
    FAILED: 'text-rose-400',
    UNVERIFIED: 'text-amber-400',
    NOT_APPLICABLE: 'text-slate-400',
  };
  return (
    <span className={`font-mono text-xs font-semibold whitespace-nowrap ${colorMap[status]}`}>
      {status}
    </span>
  );
}

export function SemanticStatusText({ status }: { status: OptionalSemanticNote['status'] }) {
  const colorMap: Record<OptionalSemanticNote['status'], string> = {
    AVAILABLE: 'text-emerald-400',
    UNAVAILABLE: 'text-slate-400',
    FAILED: 'text-rose-400',
    INCONCLUSIVE: 'text-amber-400',
  };
  return (
    <span className={`font-mono text-xs font-semibold whitespace-nowrap ${colorMap[status]}`}>
      {status}
    </span>
  );
}
