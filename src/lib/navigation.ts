export type AppView = 'landing' | 'console';

export type NavTab =
  | 'overview'
  | 'voice-agent'
  | 'ingest'
  | 'explorer'
  | 'replay'
  | 'safety'
  | 'adversarial'
  | 'performance';

export interface AppRouteState {
  view: AppView;
  tab: NavTab;
}

const VALID_CONSOLE_TABS: readonly NavTab[] = [
  'overview',
  'voice-agent',
  'ingest',
  'explorer',
  'replay',
  'safety',
  'adversarial',
  'performance',
];

export function isValidNavTab(value: string | null | undefined): value is NavTab {
  return typeof value === 'string' && (VALID_CONSOLE_TABS as readonly string[]).includes(value);
}

export function resolveRouteFromPath(pathname: string): AppRouteState {
  const normalized = pathname.trim().replace(/\/+$/, '') || '/';
  if (normalized === '/console') {
    return { view: 'console', tab: 'overview' };
  }
  if (normalized.startsWith('/console/')) {
    const segment = normalized.slice('/console/'.length).split('/')[0];
    if (isValidNavTab(segment)) {
      return { view: 'console', tab: segment };
    }
    return { view: 'console', tab: 'overview' };
  }
  return { view: 'landing', tab: 'overview' };
}

export function buildPathForRoute(view: AppView, tab: NavTab = 'overview'): string {
  if (view === 'landing') {
    return '/';
  }
  return tab === 'overview' ? '/console' : `/console/${tab}`;
}
