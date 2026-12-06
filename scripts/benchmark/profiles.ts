import type {
  BenchmarkConfig,
  BenchmarkProfileName,
  ProfilePreset,
  WorkloadScenarioName,
} from './types.js';

export const BENCHMARK_PROFILES: Record<Exclude<BenchmarkProfileName, 'custom'>, ProfilePreset> = {
  smoke: {
    name: 'smoke',
    description: '100-event multi-instance smoke verification with duplicates and malformed controls.',
    totalEvents: 100,
    concurrency: 10,
    duplicateRatio: 0.2,
    malformedRatio: 0.05,
    batchSize: 50,
    timeoutMs: 10_000,
    maxRetries: 2,
  },
  medium: {
    name: 'medium',
    description: '10,000-event sustained multi-instance throughput and idempotency benchmark.',
    totalEvents: 10_000,
    concurrency: 40,
    duplicateRatio: 0.15,
    malformedRatio: 0.02,
    batchSize: 500,
    timeoutMs: 15_000,
    maxRetries: 2,
  },
  large: {
    name: 'large',
    description: '100,000-event full-scale daily volume stress profile (explicit opt-in only).',
    totalEvents: 100_000,
    concurrency: 80,
    duplicateRatio: 0.15,
    malformedRatio: 0.01,
    batchSize: 1000,
    timeoutMs: 20_000,
    maxRetries: 2,
  },
  'duplicate-stress': {
    name: 'duplicate-stress',
    description: '1,200 concurrent duplicate requests hammering shared eventIds across all API instances.',
    totalEvents: 1200,
    concurrency: 200,
    duplicateRatio: 0.99,
    malformedRatio: 0,
    batchSize: 1200,
    timeoutMs: 20_000,
    maxRetries: 2,
  },
};

const VALID_SCENARIOS: ReadonlySet<WorkloadScenarioName> = new Set([
  'all',
  'health',
  'unique',
  'duplicate',
  'mixed',
  'burst',
  'retry',
]);

function readArgValue(argv: string[], flag: string): string | undefined {
  const prefix = `--${flag}=`;
  const exact = argv.find((arg) => arg.startsWith(prefix));
  if (exact) return exact.slice(prefix.length);

  const idx = argv.indexOf(`--${flag}`);
  if (idx !== -1 && idx + 1 < argv.length && !argv[idx + 1].startsWith('--')) {
    return argv[idx + 1];
  }
  return undefined;
}

function hasFlag(argv: string[], flag: string): boolean {
  return argv.includes(`--${flag}`);
}

function parsePositiveInt(raw: string | undefined, fallback: number, flag: string, min = 1, max = 1_000_000): number {
  if (raw === undefined) return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new Error(`Invalid --${flag}="${raw}": expected integer between ${min} and ${max}.`);
  }
  return n;
}

function parseRatio(raw: string | undefined, fallback: number, flag: string): number {
  if (raw === undefined) return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0 || n > 1) {
    throw new Error(`Invalid --${flag}="${raw}": expected number between 0 and 1.`);
  }
  return n;
}

export function normalizeApiUrls(rawUrls: string | undefined, instanceCount?: number): string[] {
  const defaultUrls = ['http://127.0.0.1:3001', 'http://127.0.0.1:3002'];
  const parsed = rawUrls
    ? rawUrls
        .split(',')
        .map((s) => s.trim().replace(/\/+$/, ''))
        .filter(Boolean)
    : defaultUrls;

  if (parsed.length === 0) {
    throw new Error('At least one API base URL is required.');
  }

  for (const url of parsed) {
    let u: URL;
    try {
      u = new URL(url);
    } catch {
      throw new Error(`Invalid API URL "${url}".`);
    }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      throw new Error(`Unsupported protocol in API URL "${url}".`);
    }
  }

  if (instanceCount !== undefined) {
    if (instanceCount < 1) {
      throw new Error('--instances must be >= 1.');
    }
    if (parsed.length >= instanceCount) {
      return parsed.slice(0, instanceCount);
    }
    // Synthesize sequential localhost ports if --instances > provided URLs
    const base = new URL(parsed[parsed.length - 1]);
    const basePort = Number(base.port || (base.protocol === 'https:' ? 443 : 80));
    const expanded = [...parsed];
    while (expanded.length < instanceCount) {
      const next = new URL(base.toString());
      next.port = String(basePort + (expanded.length - parsed.length + 1));
      expanded.push(next.toString().replace(/\/+$/, ''));
    }
    return expanded;
  }

  return parsed;
}

export function parseBenchmarkCliArgs(
  argv: string[],
  env: Record<string, string | undefined> = process.env,
): BenchmarkConfig {
  const rawProfile = (readArgValue(argv, 'profile') ?? 'smoke') as BenchmarkProfileName;
  if (rawProfile !== 'custom' && !(rawProfile in BENCHMARK_PROFILES)) {
    throw new Error(
      `Unknown profile "${rawProfile}". Allowed: smoke, medium, large, duplicate-stress, custom.`,
    );
  }

  const preset =
    rawProfile === 'custom' ? BENCHMARK_PROFILES.smoke : BENCHMARK_PROFILES[rawProfile];

  const rawScenario = (readArgValue(argv, 'scenario') ?? 'all') as WorkloadScenarioName;
  if (!VALID_SCENARIOS.has(rawScenario)) {
    throw new Error(
      `Unknown scenario "${rawScenario}". Allowed: ${Array.from(VALID_SCENARIOS).join(', ')}.`,
    );
  }

  const rawInstances = readArgValue(argv, 'instances');
  const requestedInstances =
    rawInstances !== undefined ? parsePositiveInt(rawInstances, 2, 'instances', 1, 16) : undefined;

  const rawUrls = readArgValue(argv, 'urls') ?? env.VOICEGUARD_API_URLS;
  const apiUrls = normalizeApiUrls(rawUrls, requestedInstances);

  const duplicateDefault =
    rawScenario === 'unique'
      ? 0
      : rawScenario === 'duplicate'
        ? 0.95
        : preset.duplicateRatio;
  const malformedDefault = rawScenario === 'mixed' || rawScenario === 'all' ? preset.malformedRatio : 0;

  const databaseUrl = (
    readArgValue(argv, 'database-url') ??
    env.TEST_DATABASE_URL ??
    env.DATABASE_URL ??
    ''
  ).trim();

  return {
    profile: rawProfile,
    scenario: rawScenario,
    apiUrls,
    instanceCount: apiUrls.length,
    totalEvents: parsePositiveInt(readArgValue(argv, 'total'), preset.totalEvents, 'total', 1, 500_000),
    concurrency: parsePositiveInt(
      readArgValue(argv, 'concurrency'),
      preset.concurrency,
      'concurrency',
      1,
      2000,
    ),
    duplicateRatio: parseRatio(readArgValue(argv, 'duplicate-ratio'), duplicateDefault, 'duplicate-ratio'),
    malformedRatio: parseRatio(readArgValue(argv, 'malformed-ratio'), malformedDefault, 'malformed-ratio'),
    batchSize: parsePositiveInt(readArgValue(argv, 'batch-size'), preset.batchSize, 'batch-size', 1, 50_000),
    timeoutMs: parsePositiveInt(readArgValue(argv, 'timeout-ms'), preset.timeoutMs, 'timeout-ms', 100, 120_000),
    maxRetries: parsePositiveInt(readArgValue(argv, 'max-retries'), preset.maxRetries, 'max-retries', 0, 5),
    databaseUrl,
    outDir: readArgValue(argv, 'out-dir') ?? 'benchmark-results',
    runFailureScenarios: hasFlag(argv, 'run-failure-scenarios'),
    spawnLocal: hasFlag(argv, 'spawn-local'),
    pgPauseCmd: readArgValue(argv, 'pg-pause-cmd') ?? env.BENCHMARK_PG_PAUSE_CMD,
    pgResumeCmd: readArgValue(argv, 'pg-resume-cmd') ?? env.BENCHMARK_PG_RESUME_CMD,
    apiStopCmd: readArgValue(argv, 'api-stop-cmd') ?? env.BENCHMARK_API_STOP_CMD,
    apiStartCmd: readArgValue(argv, 'api-start-cmd') ?? env.BENCHMARK_API_START_CMD,
    apiManagedUrl: readArgValue(argv, 'api-managed-url'),
    allowSqlite: hasFlag(argv, 'allow-sqlite'),
  };
}
