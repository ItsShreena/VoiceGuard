import { exec, spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import type { Pool } from 'pg';
import { executeWithBoundedRetry, makeIngestPayload } from './workload.js';
import type { BenchmarkConfig, FailureRecoveryScenarioResult, WorkloadTask } from './types.js';

const execAsync = promisify(exec);

export interface SpawnedInstance {
  url: string;
  port: number;
  process: ChildProcess;
  stop: () => Promise<void>;
  restart: () => Promise<void>;
}

async function waitForInstanceHealth(
  url: string,
  expectedDatabase: string | undefined,
  timeoutMs = 20_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastError = 'No response';
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${url}/health`, { signal: AbortSignal.timeout(2000) });
      if (res.ok) {
        const body = (await res.json()) as { ok?: boolean; database?: string };
        if (body.ok && (!expectedDatabase || body.database === expectedDatabase)) {
          return;
        }
        lastError = `Unexpected /health body: ${JSON.stringify(body)}`;
      } else {
        lastError = `HTTP ${res.status}`;
      }
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}/health: ${lastError}`);
}

async function stopProcess(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL');
      }
      resolve();
    }, 8000);
    child.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
    child.kill('SIGTERM');
  });
}

export async function spawnLocalCluster(params: {
  urls: string[];
  databaseUrl: string;
}): Promise<{
  instances: SpawnedInstance[];
  stopAll: () => Promise<void>;
}> {
  const distServer = path.resolve(process.cwd(), 'dist/server.mjs');
  const useDist = fs.existsSync(distServer);
  const instances: SpawnedInstance[] = [];

  const launchOne = async (url: string): Promise<ChildProcess> => {
    const parsed = new URL(url);
    const port = Number(parsed.port || 3000);
    const args = useDist ? [distServer] : ['--import', 'tsx', 'server.ts'];
    const child = spawn(process.execPath, args, {
      cwd: process.cwd(),
      env: {
        ...process.env,
        NODE_ENV: useDist ? 'production' : 'development',
        VOICEGUARD_DISABLE_VITE: '1',
        VOICEGUARD_NO_AUTOSTART: '0',
        DATABASE_URL: params.databaseUrl,
        PORT: String(port),
      },
      stdio: 'pipe',
    });

    await waitForInstanceHealth(url, params.databaseUrl ? 'postgresql' : 'sqlite');
    return child;
  };

  for (const url of params.urls) {
    const parsed = new URL(url);
    const port = Number(parsed.port || 3000);
    let currentChild = await launchOne(url);
    const entry: SpawnedInstance = {
      url,
      port,
      get process() {
        return currentChild;
      },
      stop: async () => {
        await stopProcess(currentChild);
      },
      restart: async () => {
        await stopProcess(currentChild);
        currentChild = await launchOne(url);
      },
    };
    instances.push(entry);
  }

  return {
    instances,
    stopAll: async () => {
      await Promise.all(instances.map((i) => i.stop()));
    },
  };
}

export async function runApiShutdownAndRestartScenario(params: {
  urls: string[];
  pool: Pool;
  runId: string;
  timeoutMs: number;
  maxRetries: number;
  stopTarget: () => Promise<void>;
  restartTarget: () => Promise<void>;
  targetUrl: string;
}): Promise<FailureRecoveryScenarioResult> {
  const startedAt = Date.now();
  const scenarioId = 'R1-API-SHUTDOWN-RESTART';
  const expectedFailureModel =
    'Requests hitting the stopped instance encounter connection errors and recover via bounded retries to a surviving instance without duplicate commits; restarting the instance restores full multi-instance availability.';

  if (params.urls.length < 2) {
    return {
      scenarioId,
      name: 'API Instance Shutdown, Failover & Restart Recovery',
      status: 'NOT_EXECUTED',
      expectedFailureModel,
      observedOutcome: 'Skipped: requires >= 2 API instances so surviving instance can accept failover.',
      duplicateRowsFound: null,
      recoveredRequests: 0,
      durationMs: Date.now() - startedAt,
    };
  }

  const batchTag = `${params.runId}-r1-${crypto.randomBytes(3).toString('hex')}`;
  const tasks: WorkloadTask[] = Array.from({ length: 16 }, (_, i) => {
    const eventId = `${batchTag}-${i}`;
    return {
      sequence: i,
      kind: 'unique',
      eventId,
      targetUrl: params.targetUrl,
      payload: makeIngestPayload(eventId, i).payload,
    };
  });

  // Wave 1: baseline requests against targetUrl while alive
  const wave1 = tasks.slice(0, 6);
  const wave2 = tasks.slice(6);

  const wave1Outcomes = await Promise.all(
    wave1.map((task) =>
      executeWithBoundedRetry(task, {
        allUrls: params.urls,
        timeoutMs: Math.min(params.timeoutMs, 5000),
        maxRetries: Math.max(params.maxRetries, 2),
        failoverOnRetry: true,
        backoffBaseMs: 50,
      }),
    ),
  );

  // Deterministically stop targetUrl before Wave 2 so Wave 2 genuinely exercises failure -> failover retry
  await params.stopTarget();

  const wave2Outcomes = await Promise.all(
    wave2.map((task) =>
      executeWithBoundedRetry(task, {
        allUrls: params.urls,
        timeoutMs: Math.min(params.timeoutMs, 5000),
        maxRetries: Math.max(params.maxRetries, 2),
        failoverOnRetry: true,
        backoffBaseMs: 50,
      }),
    ),
  );

  const outcomes = [...wave1Outcomes, ...wave2Outcomes];
  const recoveredRequests = wave2Outcomes.filter((o) => o.recoveredAfterRetry).length;
  const allSucceeded = outcomes.every((o) => o.status === 200 || o.status === 201);

  await params.restartTarget();
  await waitForInstanceHealth(params.targetUrl, 'postgresql');

  // Verify restarted instance and surviving instance share consistent state for a new shared eventId
  const postRestartEventId = `${batchTag}-post-restart`;
  const { payload: postPayload } = makeIngestPayload(postRestartEventId, 1);
  const postResponses = await Promise.all(
    params.urls.map((url) =>
      executeWithBoundedRetry(
        {
          sequence: 0,
          kind: 'duplicate',
          eventId: postRestartEventId,
          targetUrl: url,
          payload: postPayload,
        },
        {
          allUrls: params.urls,
          timeoutMs: params.timeoutMs,
          maxRetries: 1,
          failoverOnRetry: false,
        },
      ),
    ),
  );

  const dupRes = await poolQueryCount(params.pool, batchTag);
  const postAuditIds = new Set(postResponses.map((r) => r.auditId).filter(Boolean));
  const passed =
    allSucceeded &&
    recoveredRequests === wave2.length &&
    dupRes.duplicateGroups === 0 &&
    dupRes.totalRows === tasks.length + 1 &&
    postAuditIds.size === 1;

  return {
    scenarioId,
    name: 'API Instance Shutdown, Failover & Restart Recovery',
    status: passed ? 'PASSED' : 'FAILED',
    expectedFailureModel,
    observedOutcome: passed
      ? `Stopped ${params.targetUrl} mid-workload; ${recoveredRequests}/${wave2.length} Wave-2 request(s) recovered cleanly via bounded failover retry; restarted instance rejoined and shared state with 0 duplicates.`
      : `Failure detected: allSucceeded=${allSucceeded}, recovered=${recoveredRequests}/${wave2.length}, totalRows=${dupRes.totalRows}/${tasks.length + 1}, duplicateGroups=${dupRes.duplicateGroups}, postAuditIds=${postAuditIds.size}.`,
    duplicateRowsFound: dupRes.duplicateGroups,
    recoveredRequests,
    durationMs: Date.now() - startedAt,
  };
}

export async function runPostgresOutageAndRecoveryScenario(params: {
  urls: string[];
  pool: Pool;
  runId: string;
  timeoutMs: number;
  maxRetries: number;
  pgPauseCmd: string;
  pgResumeCmd: string;
}): Promise<FailureRecoveryScenarioResult> {
  const startedAt = Date.now();
  const scenarioId = 'R2-POSTGRES-OUTAGE-RECOVERY';
  const expectedFailureModel =
    'During PostgreSQL unavailability, /health returns HTTP 503 and ingestions fail loudly with HTTP 500/503 without partial commits; after recovery, bounded retry commits failed eventIds once with zero duplicates.';

  const batchTag = `${params.runId}-r2-${crypto.randomBytes(3).toString('hex')}`;
  const eventIds = Array.from({ length: 4 }, (_, i) => `${batchTag}-${i}`);

  let outageHealthStatus = 0;
  let outageIngestStatus = 0;
  let resumed = false;

  try {
    await execAsync(params.pgPauseCmd);

    try {
      const hRes = await fetch(`${params.urls[0]}/health`, {
        signal: AbortSignal.timeout(Math.min(params.timeoutMs, 5000)),
      });
      outageHealthStatus = hRes.status;
    } catch {
      outageHealthStatus = 0;
    }

    const failedOutcomes = await Promise.all(
      eventIds.map((eventId, i) =>
        executeWithBoundedRetry(
          {
            sequence: i,
            kind: 'unique',
            eventId,
            targetUrl: params.urls[i % params.urls.length],
            payload: makeIngestPayload(eventId, i).payload,
          },
          {
            allUrls: params.urls,
            timeoutMs: Math.min(params.timeoutMs, 3000),
            maxRetries: 1,
            failoverOnRetry: false,
            backoffBaseMs: 50,
          },
        ),
      ),
    );
    outageIngestStatus = failedOutcomes[0]?.status ?? 0;

    await execAsync(params.pgResumeCmd);
    resumed = true;
    await Promise.all(params.urls.map((u) => waitForInstanceHealth(u, 'postgresql')));

    const recoveryOutcomes = await Promise.all(
      eventIds.map((eventId, i) =>
        executeWithBoundedRetry(
          {
            sequence: i,
            kind: 'unique',
            eventId,
            targetUrl: params.urls[i % params.urls.length],
            payload: makeIngestPayload(eventId, i).payload,
          },
          {
            allUrls: params.urls,
            timeoutMs: params.timeoutMs,
            maxRetries: params.maxRetries,
            failoverOnRetry: true,
          },
        ),
      ),
    );

    const dbCheck = await poolQueryCount(params.pool, batchTag);
    const outageRejectedCleanly =
      (outageHealthStatus === 503 || outageHealthStatus === 0) &&
      failedOutcomes.every((o) => o.status === 0 || o.status >= 500);
    const recoveredCleanly =
      recoveryOutcomes.every((o) => o.status === 200 || o.status === 201) &&
      dbCheck.totalRows === eventIds.length &&
      dbCheck.duplicateGroups === 0;

    const passed = outageRejectedCleanly && recoveredCleanly;

    return {
      scenarioId,
      name: 'PostgreSQL Temporary Outage & Recovery',
      status: passed ? 'PASSED' : 'FAILED',
      expectedFailureModel,
      observedOutcome: passed
        ? `During outage /health returned ${outageHealthStatus} and ingest returned ${outageIngestStatus}; after resume, all ${eventIds.length} eventIds committed once (0 duplicates).`
        : `Outage check failed: outageHealth=${outageHealthStatus}, outageIngest=${outageIngestStatus}, recoveredRows=${dbCheck.totalRows}/${eventIds.length}, duplicates=${dbCheck.duplicateGroups}.`,
      duplicateRowsFound: dbCheck.duplicateGroups,
      recoveredRequests: recoveryOutcomes.filter((o) => o.status === 200 || o.status === 201).length,
      durationMs: Date.now() - startedAt,
    };
  } catch (err) {
    if (!resumed) {
      try {
        await execAsync(params.pgResumeCmd);
      } catch {
        // Best-effort resume
      }
    }
    return {
      scenarioId,
      name: 'PostgreSQL Temporary Outage & Recovery',
      status: 'FAILED',
      expectedFailureModel,
      observedOutcome: `Error running Postgres outage scenario: ${err instanceof Error ? err.message : String(err)}`,
      duplicateRowsFound: null,
      recoveredRequests: 0,
      durationMs: Date.now() - startedAt,
    };
  }
}

async function poolQueryCount(pool: Pool, prefix: string) {
  const pattern = `${prefix.replace(/[\\%_]/g, '\\$&')}-%`;
  const [totalRes, dupRes] = await Promise.all([
    pool.query<{ count: string }>(
      "SELECT COUNT(*) AS count FROM audit_records WHERE event_id LIKE $1 ESCAPE '\\'",
      [pattern],
    ),
    pool.query<{ event_id: string }>(
      "SELECT event_id FROM audit_records WHERE event_id LIKE $1 ESCAPE '\\' GROUP BY event_id HAVING COUNT(*) != 1",
      [pattern],
    ),
  ]);
  return {
    totalRows: Number(totalRes.rows[0]?.count ?? 0),
    duplicateGroups: dupRes.rows.length,
  };
}

export async function runFailureRecoverySuite(params: {
  config: BenchmarkConfig;
  pool: Pool;
  runId: string;
  spawnedInstances?: SpawnedInstance[];
}): Promise<FailureRecoveryScenarioResult[]> {
  const { config, pool, runId, spawnedInstances } = params;
  const results: FailureRecoveryScenarioResult[] = [];

  if (!config.runFailureScenarios) {
    results.push({
      scenarioId: 'R1-API-SHUTDOWN-RESTART',
      name: 'API Instance Shutdown, Failover & Restart Recovery',
      status: 'NOT_EXECUTED',
      expectedFailureModel:
        'Controlled instance stop mid-batch triggers bounded retry failover without duplicate commits.',
      observedOutcome: 'Not executed (pass --run-failure-scenarios with --spawn-local or --api-stop-cmd/--api-start-cmd).',
      duplicateRowsFound: null,
      recoveredRequests: 0,
      durationMs: 0,
    });
    results.push({
      scenarioId: 'R2-POSTGRES-OUTAGE-RECOVERY',
      name: 'PostgreSQL Temporary Outage & Recovery',
      status: 'NOT_EXECUTED',
      expectedFailureModel:
        'Temporary PostgreSQL outage causes 503/500 rejections with zero partial writes and clean post-recovery commit.',
      observedOutcome: 'Not executed (pass --run-failure-scenarios with --pg-pause-cmd and --pg-resume-cmd).',
      duplicateRowsFound: null,
      recoveredRequests: 0,
      durationMs: 0,
    });
    return results;
  }

  if (spawnedInstances && spawnedInstances.length >= 2) {
    const victim = spawnedInstances[spawnedInstances.length - 1];
    results.push(
      await runApiShutdownAndRestartScenario({
        urls: config.apiUrls,
        pool,
        runId,
        timeoutMs: config.timeoutMs,
        maxRetries: config.maxRetries,
        stopTarget: victim.stop,
        restartTarget: victim.restart,
        targetUrl: victim.url,
      }),
    );
  } else if (config.apiStopCmd && config.apiStartCmd && config.apiUrls.length >= 2) {
    const targetUrl = config.apiManagedUrl ?? config.apiUrls[config.apiUrls.length - 1];
    results.push(
      await runApiShutdownAndRestartScenario({
        urls: config.apiUrls,
        pool,
        runId,
        timeoutMs: config.timeoutMs,
        maxRetries: config.maxRetries,
        stopTarget: async () => {
          await execAsync(config.apiStopCmd!);
        },
        restartTarget: async () => {
          await execAsync(config.apiStartCmd!);
        },
        targetUrl,
      }),
    );
  } else {
    results.push({
      scenarioId: 'R1-API-SHUTDOWN-RESTART',
      name: 'API Instance Shutdown, Failover & Restart Recovery',
      status: 'NOT_EXECUTED',
      expectedFailureModel:
        'Controlled instance stop mid-batch triggers bounded retry failover without duplicate commits.',
      observedOutcome:
        'Not executed: requires >= 2 instances with either --spawn-local or --api-stop-cmd & --api-start-cmd.',
      duplicateRowsFound: null,
      recoveredRequests: 0,
      durationMs: 0,
    });
  }

  if (config.pgPauseCmd && config.pgResumeCmd) {
    results.push(
      await runPostgresOutageAndRecoveryScenario({
        urls: config.apiUrls,
        pool,
        runId,
        timeoutMs: config.timeoutMs,
        maxRetries: config.maxRetries,
        pgPauseCmd: config.pgPauseCmd,
        pgResumeCmd: config.pgResumeCmd,
      }),
    );
  } else {
    results.push({
      scenarioId: 'R2-POSTGRES-OUTAGE-RECOVERY',
      name: 'PostgreSQL Temporary Outage & Recovery',
      status: 'NOT_EXECUTED',
      expectedFailureModel:
        'Temporary PostgreSQL outage causes 503/500 rejections with zero partial writes and clean post-recovery commit.',
      observedOutcome:
        'Not executed: requires --pg-pause-cmd and --pg-resume-cmd (for example Docker pause/unpause commands).',
      duplicateRowsFound: null,
      recoveredRequests: 0,
      durationMs: 0,
    });
  }

  return results;
}
