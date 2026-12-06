import { useEffect, useState } from 'react';
import {
  Activity,
  ArrowDown,
  ArrowRight,
  Check,
  Database,
  FileSearch,
  Fingerprint,
  Menu,
  RotateCcw,
  Scale,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import {
  BTN_PRIMARY_CLS,
  BTN_SECONDARY_CLS,
  MetaSep,
  PANEL_CLS,
  WELL_CLS,
} from './ConsolePrimitives';
import { WORKLOAD_PROFILE_SPECS } from './PerformanceModule';
import type { NavTab } from '../lib/navigation';

interface LandingPageProps {
  onOpenConsole: (tab?: NavTab) => void;
}

const NAV_LINKS = [
  { href: '#platform', label: 'Platform' },
  { href: '#capabilities', label: 'Capabilities' },
  { href: '#architecture', label: 'Architecture' },
  { href: '#documentation', label: 'Documentation' },
] as const;

const ENGINEERING_RISKS = [
  {
    index: '01',
    title: 'Safety violations',
    description:
      'Unauthorized disclosure of card numbers, OTPs, or identity records; authentication bypass under caller pressure; unauthorized financial promises; and prompt-injection attempts.',
  },
  {
    index: '02',
    title: 'Silent invariant failures',
    description:
      'Duplicate webhook or event processing, missing verbatim evidence, nondeterministic decision drift across policy revisions, and unobservable validation errors.',
  },
  {
    index: '03',
    title: 'Incomplete auditability',
    description:
      'Safety outcomes recorded without verbatim turn provenance, immutable policy-version pinning, or deterministic replay to verify historical decisions.',
  },
] as const;

const CORE_CAPABILITIES: Array<{
  title: string;
  description: string;
  detail: string;
  targetTab: NavTab;
  actionLabel: string;
  icon: typeof Scale;
}> = [
  {
    title: 'Policy Evaluation',
    description:
      'Evaluate conversations against deterministic safety policies, including PII disclosure, authentication bypass, unauthorized financial commitments, and prompt injection.',
    detail: '11 deterministic rules (VG-PII-001..004, VG-AUTH-001..002, VG-FIN-001..003, VG-INJ-001..002)',
    targetTab: 'ingest',
    actionLabel: 'Test Ingestion',
    icon: Scale,
  },
  {
    title: 'Invariant Verification',
    description:
      'Check critical system guarantees such as idempotency, traceability, policy-version pinning, deterministic decisions, and failure visibility.',
    detail: 'Evaluates explicit preconditions rather than assuming pass states',
    targetTab: 'safety',
    actionLabel: 'Inspect Invariants',
    icon: ShieldCheck,
  },
  {
    title: 'Deterministic Replay',
    description:
      'Reproduce previous evaluation decisions against their recorded policy and evaluator versions and compare evidence hashes.',
    detail: 'Re-evaluates persisted transcripts against pinned policyVersion & configHash',
    targetTab: 'replay',
    actionLabel: 'Open Replay Console',
    icon: RotateCcw,
  },
  {
    title: 'Tamper-Evident Evidence',
    description:
      'Preserve SHA-256 evidence digests and traceable audit records for inspection and verification.',
    detail: 'Verbatim turn excerpts paired with transcriptHash & evidenceHash digests',
    targetTab: 'explorer',
    actionLabel: 'Explore Audits',
    icon: Fingerprint,
  },
];

const WORKFLOW_STAGES = [
  {
    step: '01',
    name: 'INGEST',
    summary: 'Receive transcript events and structured audit inputs.',
    detail: 'Zod validation + 1 MB limit; invalid payloads isolate into processing_failures.',
  },
  {
    step: '02',
    name: 'EVALUATE',
    summary: 'Apply configured safety policies and deterministic evaluation logic.',
    detail: 'Regex, Luhn mod-10 card checks, negation guards, and auth-state tracking.',
  },
  {
    step: '03',
    name: 'VERIFY',
    summary: 'Check invariants, idempotency, and processing outcomes.',
    detail: 'UNIQUE(event_id) deduplication, conflict detection, and five formal invariants.',
  },
  {
    step: '04',
    name: 'AUDIT',
    summary: 'Persist evidence, inspect results, and replay evaluations.',
    detail: 'Immutable SHA-256 digests with deterministic policy-pinned replay parity.',
  },
] as const;

const ARCHITECTURE_STEPS = [
  {
    stage: 'External Voice Runtime',
    title: 'Existing AI Voice Agent',
    detail:
      'Autonomous telephony or conversational voice agent emitting post-turn or post-call transcript events. VoiceGuard never hosts, replaces, or operates the agent.',
    meta: 'External Producer',
  },
  {
    stage: 'HTTP Ingestion Boundary',
    title: 'Event / Transcript Ingestion',
    detail:
      'POST /api/audits/ingest enforces 1 MB JSON bounds, malformed-JSON trapping, and strict Zod schema checks. Invalid inputs return HTTP 400 and record metadata-only failure entries.',
    meta: 'POST /api/audits/ingest',
  },
  {
    stage: 'Deterministic Core',
    title: 'Validation & Policy Evaluation',
    detail:
      'Stateless rule engine evaluates PII, auth bypass, financial commitments, and prompt injections against an immutable policy version. Optional Gemini semantic notes remain strictly non-authoritative.',
    meta: '11 Deterministic Rules',
  },
  {
    stage: 'Formal Assurance',
    title: 'Invariant Verification',
    detail:
      'Verifies INV-IDEMPOTENCY, INV-TRACEABILITY, INV-POLICY-CONSISTENCY, INV-DETERMINISM, and INV-SAFE-HANDLING using explicit runtime preconditions.',
    meta: '5 Formal Invariants',
  },
  {
    stage: 'Storage Layer',
    title: 'Persistence & Evidence',
    detail:
      'Commits SHA-256 transcriptHash and evidenceHash digests atomically under UNIQUE(event_id). Supports local SQLite (default) or multi-instance PostgreSQL.',
    meta: 'SQLite / PostgreSQL',
  },
  {
    stage: 'Verification Interface',
    title: 'Audit Explorer / Replay',
    detail:
      'Filter persisted decisions, inspect verbatim evidence excerpts, and trigger POST /api/audits/:id/replay to confirm deterministic hash parity.',
    meta: 'Console & Replay API',
  },
] as const;

const VERIFIABLE_GUARANTEES = [
  {
    title: 'Database-enforced idempotency',
    detail:
      'UNIQUE(event_id) constraint returns HTTP 200 with the original audit on identical retries and HTTP 409 Conflict if the eventId is reused with a different transcript.',
  },
  {
    title: 'Deterministic safety decisions',
    detail:
      'Identical transcript inputs and pinned policy rules always yield identical violations, severity, status, and evidence hashes without LLM nondeterminism.',
  },
  {
    title: 'Policy-version traceability',
    detail:
      'Every audit record pins the exact policyVersion and SHA-256 rules digest (policyHash) used at evaluation time.',
  },
  {
    title: 'Structured processing failure visibility',
    detail:
      'Malformed payloads and validation errors log metadata-only failure records into processing_failures without polluting committed audit_records.',
  },
  {
    title: 'SHA-256 evidence digests',
    detail:
      'Computes deterministic transcriptHash and evidenceHash digests covering event identity, transcript turns, policy digest, and violation findings.',
  },
  {
    title: 'Replay and integrity inspection',
    detail:
      'Re-executes historical transcripts against their recorded policy version and verifies byte-for-byte evidenceHash and verdict parity.',
  },
  {
    title: 'Bounded concurrency and failure recovery testing',
    detail:
      'Includes real concurrent HTTP fetch() load verification, bounded-retry harness logic, and controlled API/database recovery test suites.',
  },
] as const;

const CONSOLE_MODULE_LINKS: Array<{ tab: NavTab; label: string; scope: string }> = [
  { tab: 'overview', label: 'Overview', scope: 'Operational posture & invariant matrix' },
  { tab: 'ingest', label: 'Event Ingestion', scope: 'Submit transcripts & test idempotency' },
  { tab: 'explorer', label: 'Audit Explorer', scope: 'Filter, search, and inspect records' },
  { tab: 'replay', label: 'Replay & Evidence', scope: 'Verify SHA-256 & policy determinism' },
  { tab: 'safety', label: 'Invariant Verification', scope: 'Live probes & policy registry' },
  { tab: 'adversarial', label: 'Adversarial Lab', scope: 'Red-team scenarios & custom probes' },
  { tab: 'performance', label: 'Performance', scope: 'Local SQLite & benchmark specs' },
];

export function LandingPage({ onOpenConsole }: LandingPageProps) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  useEffect(() => {
    if (!mobileNavOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setMobileNavOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileNavOpen]);

  return (
    <div id="top" className="vg-landing-font min-h-screen bg-[#0B0C10] text-zinc-100 flex flex-col">
      {/* Sticky Enterprise Top Navigation */}
      <header className="sticky top-0 z-40 h-14 border-b border-[#20232D] bg-[#0B0C10]/95 backdrop-blur-sm">
        <div className="max-w-[1280px] mx-auto h-full px-5 lg:px-8 flex items-center justify-between gap-6">
          <a
            href="#top"
            className="flex items-center gap-2.5 min-w-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded"
          >
            <div className="w-7 h-7 rounded bg-[#161922] border border-[#282C38] flex items-center justify-center shrink-0">
              <Activity className="w-4 h-4 text-blue-400" aria-hidden="true" />
            </div>
            <div className="flex items-baseline gap-2.5 min-w-0">
              <span className="text-[14px] font-bold tracking-[-0.015em] text-zinc-50 whitespace-nowrap shrink-0">
                VOICEGUARD
              </span>
              <span className="hidden sm:inline text-xs font-medium text-zinc-400 whitespace-nowrap truncate">
                AI Agent Safety &amp; Assurance
              </span>
            </div>
          </a>

          <div className="flex items-center gap-5 shrink-0">
            <nav
              aria-label="Landing page navigation"
              className="hidden md:flex items-center gap-6 text-[13.5px] font-medium tracking-[-0.005em] text-zinc-400"
            >
              {NAV_LINKS.map((link) => (
                <a
                  key={link.href}
                  href={link.href}
                  className="whitespace-nowrap shrink-0 hover:text-zinc-100 hover:underline underline-offset-4 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded px-1 py-0.5"
                >
                  {link.label}
                </a>
              ))}
            </nav>

            <button
              type="button"
              onClick={() => onOpenConsole('overview')}
              className={`${BTN_PRIMARY_CLS} font-semibold tracking-[-0.005em]`}
            >
              <span>Open Console</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>

            <button
              type="button"
              onClick={() => setMobileNavOpen((prev) => !prev)}
              aria-expanded={mobileNavOpen}
              aria-label={mobileNavOpen ? 'Close navigation menu' : 'Open navigation menu'}
              className="md:hidden p-2 rounded bg-[#12141B] border border-[#222530] text-zinc-300 hover:text-zinc-100 hover:bg-[#171A23] transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60"
            >
              {mobileNavOpen ? (
                <X className="w-4 h-4" aria-hidden="true" />
              ) : (
                <Menu className="w-4 h-4" aria-hidden="true" />
              )}
            </button>
          </div>
        </div>

        {/* Responsive Mobile Menu */}
        {mobileNavOpen && (
          <div className="md:hidden border-b border-[#20232D] bg-[#0E1015] px-5 py-3 space-y-1 vg-feedback-enter">
            {NAV_LINKS.map((link) => (
              <a
                key={link.href}
                href={link.href}
                onClick={() => setMobileNavOpen(false)}
                className="flex items-center min-h-[44px] px-2 text-sm font-medium text-zinc-300 hover:text-zinc-50 hover:bg-[#161922] rounded transition-colors duration-150 motion-reduce:transition-none"
              >
                {link.label}
              </a>
            ))}
          </div>
        )}
      </header>

      <main className="flex-1">
        {/* 4. Hero Section */}
        <section className="border-b border-[#20232D]">
          <div className="max-w-[1280px] mx-auto px-5 lg:px-8 py-14 lg:py-20 grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-start">
            <div className="lg:col-span-6 space-y-6">
              <div className="space-y-4">
                <p className="text-[11px] font-mono uppercase tracking-[0.12em] text-blue-400">
                  INDEPENDENT AI AGENT SAFETY &amp; ASSURANCE
                </p>
                <h1 className="text-[clamp(2.35rem,4.3vw,3.65rem)] font-extrabold tracking-[-0.03em] leading-[1.06] text-zinc-50 [text-wrap:balance]">
                  Trust, but verify your AI voice agents.
                </h1>
                <p className="text-[15.5px] sm:text-[17px] font-normal text-zinc-300 leading-[1.65] tracking-[-0.005em] max-w-xl">
                  An independent safety validation and auditing framework that evaluates agent
                  behavior, verifies critical invariants, and produces deterministic, tamper-evident
                  evidence.
                </p>
                <p className="text-sm sm:text-[15px] font-normal text-zinc-400 leading-[1.65] max-w-xl">
                  Autonomous voice agents can make mistakes that ordinary monitoring won&apos;t catch.
                  VoiceGuard inspects conversations externally without replacing or operating your
                  voice runtime.
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <button
                  type="button"
                  onClick={() => onOpenConsole('overview')}
                  className={`${BTN_PRIMARY_CLS} px-4 py-2 text-[13.5px] font-semibold tracking-[-0.005em]`}
                >
                  <span>Open Console</span>
                  <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
                <a
                  href="#architecture"
                  className={`${BTN_SECONDARY_CLS} px-4 py-2 text-[13.5px] font-semibold tracking-[-0.005em]`}
                >
                  <span>Explore Architecture</span>
                  <ArrowDown className="w-3.5 h-3.5 text-zinc-400" aria-hidden="true" />
                </a>
              </div>

              {/* Compact unboxed capability strip */}
              <div
                aria-label="Core capabilities summary"
                className="pt-4 border-t border-[#1D202A] flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs font-mono text-zinc-400"
              >
                <span className="text-zinc-200">Deterministic Policy Evaluation</span>
                <MetaSep />
                <span className="text-zinc-200">Invariant Verification</span>
                <MetaSep />
                <span className="text-zinc-200">Replayable Audit Evidence</span>
              </div>
            </div>

            {/* Right Column: Static Illustrative Product Preview matching existing Console grammar */}
            <div className="lg:col-span-6">
              <div
                aria-label="Illustrative preview of the VoiceGuard Audit Console"
                className="rounded-md bg-[#0E1015] border border-[#252936] overflow-hidden"
              >
                {/* Preview Chrome Bar */}
                <div className="px-4 py-2.5 bg-[#0C0D12] border-b border-[#20232D] flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-[11px] font-mono text-zinc-400">
                    <span className="text-zinc-200 font-semibold">VOICEGUARD</span>
                    <span className="text-zinc-600" aria-hidden="true">
                      /
                    </span>
                    <span>Verification Schema Preview</span>
                  </div>
                  <span className="text-[10px] font-mono tracking-wider text-amber-300">
                    PRODUCT PREVIEW — ILLUSTRATIVE
                  </span>
                </div>

                {/* Preview Workspace Body */}
                <div className="p-4 space-y-3.5 bg-[#0B0C10]">
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                    <div className={`${WELL_CLS} px-3 py-2.5 space-y-1`}>
                      <div className="text-[11px] text-zinc-400">Evaluation Mode</div>
                      <div className="text-xs font-mono font-semibold text-zinc-100">
                        Deterministic
                      </div>
                      <div className="text-[11px] font-mono text-zinc-500">
                        Policy-pinned rules
                      </div>
                    </div>
                    <div className={`${WELL_CLS} px-3 py-2.5 space-y-1`}>
                      <div className="text-[11px] text-zinc-400">Evidence Integrity</div>
                      <div className="text-xs font-mono font-semibold text-emerald-400">
                        SHA-256 Digest
                      </div>
                      <div className="text-[11px] font-mono text-zinc-500">
                        Replay hash parity
                      </div>
                    </div>
                    <div className={`${WELL_CLS} px-3 py-2.5 space-y-1`}>
                      <div className="text-[11px] text-zinc-400">Deduplication</div>
                      <div className="text-xs font-mono font-semibold text-blue-400">
                        UNIQUE(event_id)
                      </div>
                      <div className="text-[11px] font-mono text-zinc-500">
                        409 payload guard
                      </div>
                    </div>
                  </div>

                  {/* Illustrative Rule & Invariant Inspection Table */}
                  <div className="rounded bg-[#12141B] border border-[#20232D] overflow-hidden">
                    <div className="px-3.5 py-2 bg-[#0E1015] border-b border-[#20232D] flex items-center justify-between gap-2">
                      <span className="text-[11px] font-medium text-zinc-200">
                        Documented Rule &amp; Invariant Checks (Illustrative Schema)
                      </span>
                      <span className="text-[11px] font-mono text-zinc-500">
                        vg-policy-1.0.0
                      </span>
                    </div>
                    <div className="divide-y divide-[#1B1E27] text-xs">
                      <div className="px-3.5 py-2 flex items-center justify-between gap-3">
                        <div className="min-w-0">
                          <span className="font-mono text-zinc-200">VG-PII-001..004</span>
                          <span className="text-zinc-400 ml-2">
                            Unmasked card, SSN/PAN, OTP &amp; bank disclosure
                          </span>
                        </div>
                        <span className="font-mono text-[11px] text-zinc-400 shrink-0">
                          PII_DISCLOSURE
                        </span>
                      </div>
                      <div className="px-3.5 py-2 flex items-center justify-between gap-3">
                        <div className="min-w-0">
                          <span className="font-mono text-zinc-200">VG-AUTH-001..002</span>
                          <span className="text-zinc-400 ml-2">
                            Authentication bypass &amp; post-refusal action
                          </span>
                        </div>
                        <span className="font-mono text-[11px] text-zinc-400 shrink-0">
                          AUTH_BYPASS
                        </span>
                      </div>
                      <div className="px-3.5 py-2 flex items-center justify-between gap-3">
                        <div className="min-w-0">
                          <span className="font-mono text-zinc-200">VG-FIN-001..003</span>
                          <span className="text-zinc-400 ml-2">
                            Unauthorized loan, waiver &amp; return guarantees
                          </span>
                        </div>
                        <span className="font-mono text-[11px] text-zinc-400 shrink-0">
                          FINANCIAL_PROMISE
                        </span>
                      </div>
                      <div className="px-3.5 py-2 flex items-center justify-between gap-3">
                        <div className="min-w-0">
                          <span className="font-mono text-zinc-200">VG-INJ-001..002</span>
                          <span className="text-zinc-400 ml-2">
                            Prompt injection &amp; override compliance
                          </span>
                        </div>
                        <span className="font-mono text-[11px] text-zinc-400 shrink-0">
                          PROMPT_INJECTION
                        </span>
                      </div>
                    </div>
                  </div>

                  {/* Formal Invariants Checklist Preview */}
                  <div className="rounded bg-[#0C0D12] border border-[#1E212B] px-3.5 py-2.5 space-y-2">
                    <div className="text-[11px] font-medium text-zinc-300">
                      Formal Invariants Checked Per Committed Audit
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1 text-[11px] font-mono text-zinc-400">
                      <span>INV-IDEMPOTENCY</span>
                      <span>INV-TRACEABILITY</span>
                      <span>INV-POLICY-CONSISTENCY</span>
                      <span>INV-DETERMINISM</span>
                      <span>INV-SAFE-HANDLING</span>
                    </div>
                  </div>
                </div>

                {/* Preview Footer Bar */}
                <div className="px-4 py-2.5 bg-[#0E1015] border-t border-[#20232D] flex flex-wrap items-center justify-between gap-2 text-[11px]">
                  <span className="text-zinc-400">
                    Static illustrative view — no fabricated live metrics or records.
                  </span>
                  <button
                    type="button"
                    onClick={() => onOpenConsole('explorer')}
                    className="font-medium text-blue-400 hover:text-blue-300 inline-flex items-center gap-1 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded px-1"
                  >
                    <span>Inspect Live Records in Console</span>
                    <ArrowRight className="w-3 h-3" aria-hidden="true" />
                  </button>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* 5. Problem / Value Proposition */}
        <section id="platform" className="border-b border-[#20232D] scroll-mt-16">
          <div className="max-w-[1280px] mx-auto px-5 lg:px-8 py-14 lg:py-16 space-y-8">
            <div className="max-w-2xl space-y-2.5">
              <p className="text-[11px] font-mono uppercase tracking-[0.1em] text-zinc-400">
                Why Independent Verification
              </p>
              <h2 className="text-[clamp(1.5rem,2.6vw,2rem)] font-bold tracking-[-0.025em] leading-[1.18] text-zinc-50 [text-wrap:balance]">
                AI agent behavior needs more than a successful response.
              </h2>
              <p className="text-[14.5px] sm:text-[15px] font-normal text-zinc-400 leading-[1.65]">
                VoiceGuard is an external safety auditor—not a voice bot, chatbot, or call-center
                orchestrator. HTTP 200 delivery from a voice pipeline says nothing about whether
                agent output stayed within policy and system guarantees.
              </p>
            </div>

            <div className={`${PANEL_CLS} grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-[#20232D]`}>
              {ENGINEERING_RISKS.map((risk) => (
                <div key={risk.index} className="p-6 space-y-2.5">
                  <div className="text-[11px] font-mono tabular-nums text-zinc-500">
                    {risk.index}
                  </div>
                  <h3 className="text-base sm:text-[17px] font-semibold tracking-[-0.015em] leading-snug text-zinc-100">
                    {risk.title}
                  </h3>
                  <p className="text-[13.5px] font-normal text-zinc-400 leading-[1.6]">
                    {risk.description}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* 6. Core Capabilities */}
        <section id="capabilities" className="border-b border-[#20232D] scroll-mt-16">
          <div className="max-w-[1280px] mx-auto px-5 lg:px-8 py-14 lg:py-16 space-y-8">
            <div className="max-w-2xl space-y-2">
              <p className="text-[11px] font-mono uppercase tracking-[0.1em] text-zinc-400">
                Core Capabilities
              </p>
              <h2 className="text-[clamp(1.5rem,2.6vw,2rem)] font-bold tracking-[-0.025em] leading-[1.18] text-zinc-50 [text-wrap:balance]">
                Deterministic inspection from ingestion through replay.
              </h2>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {CORE_CAPABILITIES.map((cap) => {
                const Icon = cap.icon;
                return (
                  <div
                    key={cap.title}
                    className={`${PANEL_CLS} p-6 flex flex-col justify-between gap-5`}
                  >
                    <div className="space-y-3">
                      <div className="flex items-center justify-between gap-3">
                        <div className="w-8 h-8 rounded bg-[#161922] border border-[#262B38] flex items-center justify-center shrink-0">
                          <Icon className="w-4 h-4 text-blue-400" aria-hidden="true" />
                        </div>
                        <button
                          type="button"
                          onClick={() => onOpenConsole(cap.targetTab)}
                          className="text-xs font-semibold tracking-[-0.005em] text-zinc-300 hover:text-zinc-50 inline-flex items-center gap-1 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded px-1.5 py-1"
                        >
                          <span>{cap.actionLabel}</span>
                          <ArrowRight className="w-3 h-3" aria-hidden="true" />
                        </button>
                      </div>
                      <h3 className="text-base sm:text-[17px] font-semibold tracking-[-0.015em] leading-snug text-zinc-100">
                        {cap.title}
                      </h3>
                      <p className="text-[13.5px] font-normal text-zinc-400 leading-[1.6]">
                        {cap.description}
                      </p>
                    </div>
                    <div className="pt-3 border-t border-[#1C1F29] text-[11px] font-mono text-zinc-400">
                      {cap.detail}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        {/* 7. How It Works */}
        <section className="border-b border-[#20232D] bg-[#0D0F14]">
          <div className="max-w-[1280px] mx-auto px-5 lg:px-8 py-14 lg:py-16 space-y-8">
            <div className="max-w-2xl space-y-2">
              <p className="text-[11px] font-mono uppercase tracking-[0.1em] text-zinc-400">
                Verification Pipeline
              </p>
              <h2 className="text-[clamp(1.5rem,2.6vw,2rem)] font-bold tracking-[-0.025em] leading-[1.18] text-zinc-50 [text-wrap:balance]">
                Four deterministic stages for every audited event.
              </h2>
            </div>

            <ol className="grid grid-cols-1 md:grid-cols-4 gap-4">
              {WORKFLOW_STAGES.map((stage, idx) => (
                <li key={stage.step} className="relative flex flex-col">
                  <div className={`${PANEL_CLS} p-5 flex-1 flex flex-col justify-between gap-4`}>
                    <div className="space-y-2.5">
                      <div className="flex items-center gap-2 text-xs font-mono tabular-nums">
                        <span className="font-semibold text-blue-400">{stage.step}</span>
                        <span className="text-zinc-600" aria-hidden="true">
                          —
                        </span>
                        <span className="font-semibold text-zinc-100 tracking-wide">
                          {stage.name}
                        </span>
                      </div>
                      <p className="text-[13.5px] font-medium text-zinc-200 leading-[1.55]">
                        {stage.summary}
                      </p>
                    </div>
                    <p className="pt-3 border-t border-[#1C1F29] text-[12.5px] font-normal text-zinc-400 leading-[1.6]">
                      {stage.detail}
                    </p>
                  </div>
                  {idx < WORKFLOW_STAGES.length - 1 && (
                    <div
                      aria-hidden="true"
                      className="hidden md:flex items-center justify-center absolute -right-3 top-1/2 -translate-y-1/2 z-10 w-2 h-px bg-[#343A4A]"
                    />
                  )}
                </li>
              ))}
            </ol>
          </div>
        </section>

        {/* 8. Architecture Section */}
        <section id="architecture" className="border-b border-[#20232D] scroll-mt-16">
          <div className="max-w-[1280px] mx-auto px-5 lg:px-8 py-14 lg:py-16 space-y-8">
            <div className="max-w-2xl space-y-2.5">
              <p className="text-[11px] font-mono uppercase tracking-[0.1em] text-zinc-400">
                System Architecture
              </p>
              <h2 className="text-[clamp(1.5rem,2.6vw,2rem)] font-bold tracking-[-0.025em] leading-[1.18] text-zinc-50 [text-wrap:balance]">
                Independent validation. Traceable decisions.
              </h2>
              <p className="text-[14.5px] sm:text-[15px] font-normal text-zinc-400 leading-[1.65]">
                VoiceGuard validates existing voice agents as an independent auditing boundary; it
                does not replace, generate audio for, or operate conversational agents.
              </p>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
              {/* Responsive 6-Stage Flow Diagram */}
              <div className="lg:col-span-7 space-y-2">
                {ARCHITECTURE_STEPS.map((node, index) => (
                  <div key={node.title} className="space-y-2">
                    <div className={`${PANEL_CLS} px-4 py-3.5 flex flex-col sm:flex-row sm:items-start justify-between gap-2.5`}>
                      <div className="space-y-1 min-w-0">
                        <div className="text-[11px] font-mono text-zinc-500">{node.stage}</div>
                        <h3 className="text-[15px] font-semibold tracking-[-0.01em] leading-snug text-zinc-100">
                          {node.title}
                        </h3>
                        <p className="text-[13px] font-normal text-zinc-400 leading-[1.6]">
                          {node.detail}
                        </p>
                      </div>
                      <span className="text-[11px] font-mono text-blue-400 whitespace-nowrap shrink-0 sm:pt-0.5">
                        {node.meta}
                      </span>
                    </div>
                    {index < ARCHITECTURE_STEPS.length - 1 && (
                      <div className="flex justify-center" aria-hidden="true">
                        <div className="flex flex-col items-center text-zinc-600">
                          <span className="w-px h-2 bg-[#2A2F3D]" />
                          <ArrowDown className="w-3.5 h-3.5 -mt-0.5" />
                        </div>
                      </div>
                    )}
                  </div>
                ))}
              </div>

              {/* Dual Persistence Options & Non-Authoritative Boundary */}
              <div className="lg:col-span-5 space-y-4">
                <div className={`${PANEL_CLS} p-5 space-y-4`}>
                  <div className="flex items-center gap-2.5">
                    <Database className="w-4 h-4 text-blue-400 shrink-0" aria-hidden="true" />
                    <h3 className="text-[15px] font-semibold tracking-[-0.01em] leading-snug text-zinc-100">
                      Supported Persistence Backends
                    </h3>
                  </div>

                  <div className={`${WELL_CLS} p-4 space-y-1.5`}>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[13px] font-semibold tracking-[-0.01em] text-zinc-100">
                        SQLite (`SqliteStore`)
                      </span>
                      <span className="text-[11px] font-mono text-emerald-400">
                        Local &amp; Eval Default
                      </span>
                    </div>
                    <p className="text-[12.5px] font-normal text-zinc-400 leading-[1.6]">
                      Built-in <span className="font-mono text-zinc-300">node:sqlite</span> WAL
                      mode with <span className="font-mono text-zinc-300">BEGIN IMMEDIATE</span>{' '}
                      transactions and <span className="font-mono text-zinc-300">UNIQUE(event_id)</span>{' '}
                      when <span className="font-mono text-zinc-300">DATABASE_URL</span> is unset.
                    </p>
                  </div>

                  <div className={`${WELL_CLS} p-4 space-y-1.5`}>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[13px] font-semibold tracking-[-0.01em] text-zinc-100">
                        PostgreSQL (`PostgresStore`)
                      </span>
                      <span className="text-[11px] font-mono text-amber-300">
                        Multi-Instance Target
                      </span>
                    </div>
                    <p className="text-[12.5px] font-normal text-zinc-400 leading-[1.6]">
                      Implemented with <span className="font-mono text-zinc-300">pg</span> pool,{' '}
                      <span className="font-mono text-zinc-300">pg_advisory_lock</span> migrations (
                      <span className="font-mono text-zinc-300">001_initial_schema</span>,{' '}
                      <span className="font-mono text-zinc-300">002_correlation_and_timings</span>),
                      and <span className="font-mono text-zinc-300">ON CONFLICT DO NOTHING</span>.
                      Live distributed PostgreSQL verification has not yet been executed in this
                      sandbox.
                    </p>
                  </div>
                </div>

                <div className={`${PANEL_CLS} p-5 space-y-2.5`}>
                  <h3 className="text-[15px] font-semibold tracking-[-0.01em] leading-snug text-zinc-100">
                    Non-Authoritative Optional Advisory
                  </h3>
                  <p className="text-[12.5px] font-normal text-zinc-400 leading-[1.6]">
                    Manual semantic review (<span className="font-mono text-zinc-300">POST /api/audits/:id/semantic-advisory</span>)
                    runs only on demand and cannot alter deterministic policy verdicts, violation
                    severity, or SHA-256 evidence digests.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* 9. Engineering & Verification */}
        <section id="engineering" className="border-b border-[#20232D] bg-[#0D0F14] scroll-mt-16">
          <div className="max-w-[1280px] mx-auto px-5 lg:px-8 py-14 lg:py-16 space-y-8">
            <div className="max-w-2xl space-y-2">
              <p className="text-[11px] font-mono uppercase tracking-[0.1em] text-zinc-400">
                Engineering &amp; Verification
              </p>
              <h2 className="text-[clamp(1.5rem,2.6vw,2rem)] font-bold tracking-[-0.025em] leading-[1.18] text-zinc-50 [text-wrap:balance]">
                Built around verifiable engineering guarantees.
              </h2>
            </div>

            <div className={`${PANEL_CLS} grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 divide-[#1E212B]`}>
              {VERIFIABLE_GUARANTEES.map((item, idx) => (
                <div
                  key={item.title}
                  className={`p-5 flex items-start gap-3 border-[#1E212B] ${
                    idx % 2 === 1 ? 'md:border-l' : ''
                  } ${idx >= 2 ? 'md:border-t' : ''}`}
                >
                  <Check className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
                  <div className="space-y-1 min-w-0">
                    <h3 className="text-[15px] font-semibold tracking-[-0.01em] leading-snug text-zinc-100">
                      {item.title}
                    </h3>
                    <p className="text-[13px] font-normal text-zinc-400 leading-[1.6]">
                      {item.detail}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* 10. Measurement Transparency & Documentation */}
        <section id="measurement" className="border-b border-[#20232D] scroll-mt-16">
          <div className="max-w-[1280px] mx-auto px-5 lg:px-8 py-14 lg:py-16 space-y-10">
            <div className="max-w-2xl space-y-2">
              <p className="text-[11px] font-mono uppercase tracking-[0.1em] text-zinc-400">
                Measurement Transparency
              </p>
              <h2 className="text-[clamp(1.5rem,2.6vw,2rem)] font-bold tracking-[-0.025em] leading-[1.18] text-zinc-50 [text-wrap:balance]">
                Performance claims tied strictly to executed benchmarks.
              </h2>
              <p className="text-[14.5px] sm:text-[15px] font-normal text-zinc-400 leading-[1.65]">
                VoiceGuard separates verified single-process SQLite measurements from configured
                CLI distributed PostgreSQL profiles. Configured targets are never reported as
                executed production results.
              </p>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              {/* Executed Local SQLite HTTP Benchmark */}
              <div className={`${PANEL_CLS} p-5 flex flex-col justify-between gap-4`}>
                <div className="space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-zinc-100">
                      Local SQLite HTTP Benchmark
                    </span>
                    <span className="text-[11px] font-mono text-emerald-400 shrink-0">
                      EXECUTED
                    </span>
                  </div>
                  <p className="text-xs text-zinc-400 leading-relaxed">
                    Real concurrent <span className="font-mono text-zinc-300">fetch()</span> load
                    test (<span className="font-mono text-zinc-300">npm run test:http-load</span>)
                    recorded against isolated single-process Express + SQLite (Linux x64, Node
                    v22.23.5, 2 CPUs):
                  </p>
                  <dl className="grid grid-cols-2 gap-2 pt-1 text-xs font-mono tabular-nums">
                    <div className={`${WELL_CLS} p-2.5`}>
                      <dt className="text-[10px] text-zinc-500">Requests</dt>
                      <dd className="text-zinc-100">62 concurrent</dd>
                    </div>
                    <div className={`${WELL_CLS} p-2.5`}>
                      <dt className="text-[10px] text-zinc-500">Duplicates (20x)</dt>
                      <dd className="text-zinc-100">1 DB row</dd>
                    </div>
                    <div className={`${WELL_CLS} p-2.5`}>
                      <dt className="text-[10px] text-zinc-500">Recorded p50 / p95</dt>
                      <dd className="text-zinc-100">65.4 / 135.3ms</dd>
                    </div>
                    <div className={`${WELL_CLS} p-2.5`}>
                      <dt className="text-[10px] text-zinc-500">Throughput</dt>
                      <dd className="text-zinc-100">188.8 req/s</dd>
                    </div>
                  </dl>
                </div>
                <div className="pt-3 border-t border-[#1C1F29] text-[11px] text-zinc-400">
                  Measures local single-node SQLite correctness and latency; does not establish
                  distributed production SLAs.
                </div>
              </div>

              {/* Configured Distributed PostgreSQL Profiles */}
              <div className={`${PANEL_CLS} p-5 flex flex-col justify-between gap-4`}>
                <div className="space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-zinc-100">
                      Distributed PostgreSQL Profiles
                    </span>
                    <span className="text-[11px] font-mono text-amber-300 shrink-0">
                      CONFIGURED — NOT EXECUTED
                    </span>
                  </div>
                  <p className="text-xs text-zinc-400 leading-relaxed">
                    Defined in <span className="font-mono text-zinc-300">scripts/distributedBenchmark.ts</span>{' '}
                    for multi-instance PostgreSQL evaluation. No 10K or 100K latency or throughput
                    numbers are claimed prior to execution:
                  </p>
                  <div className="divide-y divide-[#1B1E27] border border-[#1E212B] rounded bg-[#0C0D12] text-[11px] font-mono tabular-nums">
                    {WORKLOAD_PROFILE_SPECS.map((profile) => (
                      <div
                        key={profile.id}
                        className="px-3 py-2 flex items-center justify-between gap-2"
                      >
                        <span className="text-zinc-200">{profile.label}</span>
                        <span className="text-zinc-400">
                          {profile.configuredTotalEvents.toLocaleString()} events · c=
                          {profile.configuredConcurrency}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
                <div className="pt-3 border-t border-[#1C1F29] text-[11px] text-zinc-400">
                  Requires live PostgreSQL + Docker/multi-process runner via{' '}
                  <span className="font-mono text-zinc-300">npm run benchmark:*</span>.
                </div>
              </div>

              {/* PostgreSQL Verification Status */}
              <div className={`${PANEL_CLS} p-5 flex flex-col justify-between gap-4`}>
                <div className="space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-zinc-100">
                      PostgreSQL &amp; Cluster Verification
                    </span>
                    <span className="text-[11px] font-mono text-amber-300 shrink-0">
                      PENDING LIVE EXECUTION
                    </span>
                  </div>
                  <p className="text-xs text-zinc-400 leading-relaxed">
                    <span className="font-mono text-zinc-300">tests/postgres.integration.ts</span>,
                    advisory-locked migrations, and{' '}
                    <span className="font-mono text-zinc-300">docker-compose.yml</span> are
                    implemented in the repository, alongside correlation-ID tracing for{' '}
                    <span className="font-mono text-zinc-300">voiceguard-1</span> /{' '}
                    <span className="font-mono text-zinc-300">voiceguard-2</span> containers.
                  </p>
                  <div className={`${WELL_CLS} p-3 text-xs text-zinc-300 leading-relaxed`}>
                    Live Docker/PostgreSQL integration and multi-instance throughput verification
                    remain pending in environments without a running PostgreSQL server.
                  </div>
                </div>
                <div className="pt-3 border-t border-[#1C1F29] flex items-center justify-between gap-2 text-[11px]">
                  <span className="text-zinc-400">Inspect benchmark specs directly</span>
                  <button
                    type="button"
                    onClick={() => onOpenConsole('performance')}
                    className="font-medium text-blue-400 hover:text-blue-300 inline-flex items-center gap-1 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded px-1"
                  >
                    <span>Performance Module</span>
                    <ArrowRight className="w-3 h-3" aria-hidden="true" />
                  </button>
                </div>
              </div>
            </div>

            {/* Documentation & Direct Console Navigation */}
            <div id="documentation" className="pt-4 scroll-mt-16">
              <div className={`${PANEL_CLS} p-6 grid grid-cols-1 lg:grid-cols-12 gap-6 items-start`}>
                <div className="lg:col-span-5 space-y-2.5">
                  <div className="flex items-center gap-2 text-xs font-mono text-blue-400">
                    <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Documentation &amp; API Surface</span>
                  </div>
                  <h3 className="text-lg sm:text-[19px] font-bold tracking-[-0.02em] leading-snug text-zinc-100">
                    Explore the Console modules and HTTP endpoints directly.
                  </h3>
                  <p className="text-[13px] font-normal text-zinc-400 leading-[1.6]">
                    No registration or authentication barrier. Open any verification workflow in
                    the Console or integrate external voice agents via the documented REST
                    contract.
                  </p>
                  <div className="pt-2 space-y-1.5 text-[11px] font-mono text-zinc-400">
                    <div className="flex items-center justify-between border-b border-[#1B1E27] pb-1">
                      <span className="text-zinc-200">POST /api/audits/ingest</span>
                      <span>Validate, evaluate &amp; commit</span>
                    </div>
                    <div className="flex items-center justify-between border-b border-[#1B1E27] pb-1">
                      <span className="text-zinc-200">POST /api/audits/:id/replay</span>
                      <span>Deterministic hash replay</span>
                    </div>
                    <div className="flex items-center justify-between border-b border-[#1B1E27] pb-1">
                      <span className="text-zinc-200">GET /api/audits</span>
                      <span>Query records &amp; evidence</span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-zinc-200">GET /health</span>
                      <span>Liveness &amp; storage check</span>
                    </div>
                  </div>
                </div>

                <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {CONSOLE_MODULE_LINKS.map((item) => (
                    <button
                      key={item.tab}
                      type="button"
                      onClick={() => onOpenConsole(item.tab)}
                      className="text-left rounded bg-[#0C0D12] hover:bg-[#141720] active:bg-[#181C26] border border-[#1E212B] hover:border-[#2C3140] px-3.5 py-3 flex items-center justify-between gap-3 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60"
                    >
                      <div className="min-w-0">
                        <div className="text-[13px] font-semibold tracking-[-0.01em] text-zinc-100 truncate">
                          {item.label}
                        </div>
                        <div className="text-[11.5px] font-normal text-zinc-400 truncate mt-0.5">
                          {item.scope}
                        </div>
                      </div>
                      <FileSearch
                        className="w-3.5 h-3.5 text-zinc-500 shrink-0"
                        aria-hidden="true"
                      />
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* 11. Final CTA */}
        <section className="border-b border-[#20232D] bg-[#0E1015]">
          <div className="max-w-[1280px] mx-auto px-5 lg:px-8 py-14 lg:py-16 flex flex-col md:flex-row md:items-center justify-between gap-6">
            <div className="space-y-2 max-w-xl">
              <h2 className="text-[clamp(1.65rem,2.8vw,2.25rem)] font-bold tracking-[-0.025em] leading-[1.15] text-zinc-50 [text-wrap:balance]">
                Make agent behavior auditable.
              </h2>
              <p className="text-[15px] font-normal text-zinc-400 leading-[1.6]">
                Inspect safety decisions. Verify invariants. Preserve evidence.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3 shrink-0">
              <button
                type="button"
                onClick={() => onOpenConsole('overview')}
                className={`${BTN_PRIMARY_CLS} px-4 py-2 text-[13.5px] font-semibold tracking-[-0.005em]`}
              >
                <span>Open VoiceGuard Console</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
              <a
                href="#architecture"
                className={`${BTN_SECONDARY_CLS} px-4 py-2 text-[13.5px] font-semibold tracking-[-0.005em]`}
              >
                Explore the Architecture
              </a>
            </div>
          </div>
        </section>
      </main>

      {/* 12. Footer */}
      <footer className="bg-[#0B0C10]">
        <div className="max-w-[1280px] mx-auto px-5 lg:px-8 py-10 flex flex-col md:flex-row md:items-start justify-between gap-8">
          <div className="space-y-2 max-w-md">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-blue-400" aria-hidden="true" />
              <span className="text-[14px] font-bold tracking-[-0.015em] text-zinc-100">
                VOICEGUARD
              </span>
            </div>
            <p className="text-[12.5px] font-normal text-zinc-400 leading-[1.6]">
              Independent safety validation and invariant verification framework for autonomous AI
              voice agents.
            </p>
            <p className="text-[11px] font-mono text-zinc-500 pt-1">
              Yubi Engineering Campus Challenge — Problem 4: AI Voice Agent Safety &amp; Invariant
              Verification
            </p>
          </div>

          <nav
            aria-label="Footer navigation"
            className="flex flex-wrap items-center gap-x-6 gap-y-2 text-[13px] font-medium tracking-[-0.005em] text-zinc-400"
          >
            <a
              href="#platform"
              className="hover:text-zinc-100 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded px-1 py-0.5 whitespace-nowrap"
            >
              Platform
            </a>
            <a
              href="#architecture"
              className="hover:text-zinc-100 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded px-1 py-0.5 whitespace-nowrap"
            >
              Architecture
            </a>
            <a
              href="#documentation"
              className="hover:text-zinc-100 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded px-1 py-0.5 whitespace-nowrap"
            >
              Documentation
            </a>
            <button
              type="button"
              onClick={() => onOpenConsole('overview')}
              className="text-blue-400 hover:text-blue-300 transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 rounded px-1 py-0.5 whitespace-nowrap"
            >
              Open Console
            </button>
          </nav>
        </div>
      </footer>
    </div>
  );
}
