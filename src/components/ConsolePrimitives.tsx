import type { ReactNode } from 'react';
import { ChevronRight } from 'lucide-react';

// Shared enterprise control class tokens (Linear x Datadog)
export const INPUT_CLS =
  'w-full rounded bg-[#0C0D12] border border-[#222530] hover:border-[#2C3140] px-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:font-sans placeholder:text-zinc-500 transition-colors duration-150 motion-reduce:transition-none focus:outline-none focus:border-blue-500/60 focus-visible:ring-2 focus-visible:ring-blue-500/40';

export const SELECT_CLS =
  'w-full rounded bg-[#0C0D12] border border-[#222530] hover:border-[#2C3140] px-2.5 py-1.5 text-xs text-zinc-200 transition-colors duration-150 motion-reduce:transition-none focus:outline-none focus:border-blue-500/60 focus-visible:ring-2 focus-visible:ring-blue-500/40';

export const BTN_PRIMARY_CLS =
  'px-3.5 py-1.5 text-xs font-medium rounded bg-blue-600 hover:bg-blue-500 active:bg-blue-700 active:scale-[0.985] disabled:active:scale-100 disabled:opacity-50 text-white transition-all duration-150 motion-reduce:transition-none inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/70 focus-visible:ring-offset-1 focus-visible:ring-offset-[#0B0C10]';

export const BTN_SECONDARY_CLS =
  'px-3 py-1.5 text-xs font-medium rounded bg-[#161922] hover:bg-[#1D212D] active:bg-[#222736] active:scale-[0.985] disabled:active:scale-100 disabled:opacity-45 border border-[#282C38] hover:border-[#343949] text-zinc-200 hover:text-zinc-50 transition-all duration-150 motion-reduce:transition-none inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 focus-visible:ring-offset-1 focus-visible:ring-offset-[#0B0C10]';

export const BTN_GHOST_CLS =
  'px-2.5 py-1.5 text-xs font-medium rounded bg-transparent hover:bg-[#171A23] active:bg-[#1C202B] active:scale-[0.985] disabled:active:scale-100 disabled:opacity-45 border border-[#222530] hover:border-[#2E3342] text-zinc-300 hover:text-zinc-100 transition-all duration-150 motion-reduce:transition-none inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60 focus-visible:ring-offset-1 focus-visible:ring-offset-[#0B0C10]';

export const PANEL_CLS =
  'rounded-md bg-[#12141B] border border-[#20232D] hover:border-[#282C3A] transition-colors duration-150 motion-reduce:transition-none overflow-hidden';

export const WELL_CLS = 'rounded bg-[#0C0D12] border border-[#1E212B]';

export const TH_ROW_CLS =
  'border-b border-[#20232D] bg-[#0E1015] text-[11px] font-medium text-zinc-400';

export const TBODY_CLS = 'divide-y divide-[#1B1E27] text-xs';

export function ModuleHeader({
  title,
  description,
  metadata,
  actions,
}: {
  title: string;
  description: string;
  metadata?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-col xl:flex-row xl:items-end justify-between gap-4 pb-4 border-b border-[#20232D]">
      <div className="space-y-1 min-w-0">
        <h1 className="text-xl font-semibold tracking-tight text-zinc-50">{title}</h1>
        <p className="text-[13px] text-zinc-400 leading-snug">{description}</p>
        {metadata && (
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs font-mono tabular-nums text-zinc-400 pt-1">
            {metadata}
          </div>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>}
    </div>
  );
}

export function PanelHeader({
  title,
  description,
  right,
  className = '',
}: {
  title: ReactNode;
  description?: ReactNode;
  right?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={`px-4 py-3 bg-[#0E1015] border-b border-[#20232D] flex flex-wrap items-center justify-between gap-3 ${className}`}
    >
      <div className="min-w-0">
        <h2 className="text-[13px] font-semibold text-zinc-100 leading-snug">{title}</h2>
        {description && <p className="text-xs text-zinc-400 mt-0.5 leading-snug">{description}</p>}
      </div>
      {right && <div className="flex flex-wrap items-center gap-2 shrink-0">{right}</div>}
    </div>
  );
}

export function AlertBanner({
  tone,
  children,
  action,
}: {
  tone: 'error' | 'warning' | 'info' | 'success';
  children: ReactNode;
  action?: ReactNode;
}) {
  const toneStyles: Record<'error' | 'warning' | 'info' | 'success', string> = {
    error: 'bg-rose-500/8 border-rose-500/30 text-rose-200',
    warning: 'bg-amber-500/8 border-amber-500/25 text-amber-200',
    info: 'bg-blue-500/8 border-blue-500/25 text-blue-200',
    success: 'bg-emerald-500/8 border-emerald-500/25 text-emerald-200',
  };
  return (
    <div
      role={tone === 'error' ? 'alert' : 'status'}
      className={`vg-feedback-enter rounded-md border px-4 py-3 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${toneStyles[tone]}`}
    >
      <div className="min-w-0 leading-relaxed">{children}</div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}

export function MetricCell({
  label,
  value,
  valueClassName = 'text-zinc-100',
  status,
  subtext,
  meter,
}: {
  label: string;
  value: ReactNode;
  valueClassName?: string;
  status?: ReactNode;
  subtext: ReactNode;
  meter?: {
    percent: number;
    barClassName?: string;
    title?: string;
  };
}) {
  const clampedPct = meter ? Math.min(100, Math.max(0, meter.percent)) : 0;
  return (
    <div className="px-4 py-3 flex flex-col justify-between gap-1.5 min-w-0">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-medium text-zinc-400 truncate">{label}</span>
        {status && <span className="shrink-0">{status}</span>}
      </div>
      <div
        className={`text-lg font-semibold font-mono tabular-nums tracking-tight leading-tight ${valueClassName}`}
      >
        {value}
      </div>
      {meter && (
        <div
          className="h-1 w-full rounded-sm bg-[#0B0C10] border border-[#1E212B] overflow-hidden"
          title={meter.title ?? `${clampedPct.toFixed(1)}%`}
        >
          <div
            className={`h-full vg-bar-enter transition-[width] duration-200 ease-out motion-reduce:transition-none ${
              meter.barClassName ?? 'bg-blue-500/75'
            }`}
            style={{ width: `${clampedPct}%` }}
          />
        </div>
      )}
      <div className="text-[11px] font-mono tabular-nums text-zinc-400 leading-snug">{subtext}</div>
    </div>
  );
}

export function BoundedPercentBar({
  percent,
  barClassName = 'bg-blue-500/80',
  title,
}: {
  percent: number;
  barClassName?: string;
  title?: string;
}) {
  const clamped = Math.min(100, Math.max(0, percent));
  return (
    <div
      className="relative h-1.5 w-full rounded-sm bg-[#0B0C10] border border-[#1E212B] overflow-hidden"
      title={title ?? `${clamped.toFixed(1)}%`}
    >
      <div
        aria-hidden="true"
        className="absolute inset-y-0 left-1/2 w-px bg-[#232733]"
      />
      <div
        className={`relative h-full vg-bar-enter transition-[width] duration-200 ease-out motion-reduce:transition-none ${barClassName}`}
        style={{ width: `${clamped}%` }}
      />
    </div>
  );
}

export function TechnicalDiagnostics({
  title = 'Technical Diagnostics',
  summary,
  children,
}: {
  title?: string;
  summary?: ReactNode;
  children: ReactNode;
}) {
  return (
    <details className="group rounded-md bg-[#0E1015] border border-[#20232D] transition-colors duration-150 hover:border-[#2A2E3B] motion-reduce:transition-none overflow-hidden">
      <summary className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 cursor-pointer select-none list-none text-xs text-zinc-300 hover:text-zinc-100 hover:bg-[#13161F] transition-colors duration-150 motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-blue-500/60 [&::-webkit-details-marker]:hidden">
        <span className="inline-flex items-center gap-2 font-medium">
          <ChevronRight className="w-3.5 h-3.5 text-zinc-500 transition-transform duration-200 ease-out motion-reduce:transition-none group-open:rotate-90 group-open:text-zinc-300" />
          <span>{title}</span>
        </span>
        {summary && (
          <span className="text-[11px] font-mono text-zinc-500 truncate">{summary}</span>
        )}
      </summary>
      <div className="vg-details-body border-t border-[#20232D] bg-[#0C0D12]">{children}</div>
    </details>
  );
}

export function MetaSep() {
  return (
    <span aria-hidden="true" className="text-zinc-600 select-none">
      ·
    </span>
  );
}
