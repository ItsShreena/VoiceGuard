import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import { Pool } from 'pg';
import { aggregateBenchmarkMetrics } from './benchmark/metrics.js';
import { parseBenchmarkCliArgs } from './benchmark/profiles.js';
import { writeBenchmarkReports } from './benchmark/report.js';
import {
  runFailureRecoverySuite,
  spawnLocalCluster,
  type SpawnedInstance,
} from './benchmark/failureRecovery.js';
import {
  checkApiInstancesHealth,
  collectPostgresPoolStats,
  verifyDatabaseCorrectness,
  verifyIndependentInstances,
} from './benchmark/verifier.js';
import { executePlannedWorkloadBatches } from './benchmark/workload.js';
import type { BenchmarkReport } from './benchmark/types.js';

function readProcessRssBytes(pid: number): number | null {
  try {
    const statm = fs.readFileSync(`/proc/${pid}/statm`, 'utf8').trim().split(/\s+/);
    const rssPages = Number(statm[1]);
    return Number.isFinite(rssPages) ? rssPages * 4096 : null;
  } catch {
    return null;
  }
}

async function main() {
  const config = parseBenchmarkCliArgs(process.argv.slice(2));
  const runId = `vgbench_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;

  if (!config.databaseUrl) {
    throw new Error(
      'PostgreSQL connection string required: set TEST_DATABASE_URL or DATABASE_URL (or pass --database-url=...). Refusing to fabricate distributed benchmark results.',
    );
  }

  let pool: Pool | null = null;
  let spawnedCluster: { instances: SpawnedInstance[]; stopAll: () => Promise<void> } | null = null;

  try {
    pool = new Pool({
      connectionString: config.databaseUrl,
      max: 10,
      connectionTimeoutMillis: 10_000,
    });
    await pool.query('SELECT 1');

    if (config.spawnLocal) {
      console.log(
        `[${runId}] Spawning ${config.apiUrls.length} independent local VoiceGuard processes against shared PostgreSQL...`,
      );
      spawnedCluster = await spawnLocalCluster({
        urls: config.apiUrls,
        databaseUrl: config.databaseUrl,
      });
    }

    const healthChecks = await checkApiInstancesHealth(config.apiUrls, config.timeoutMs);
    const unhealthy = healthChecks.filter((h) => !h.ok);
    if (unhealthy.length > 0) {
      throw new Error(
        `One or more VoiceGuard API instances are unreachable or unhealthy: ${JSON.stringify(unhealthy)}`,
      );
    }

    const nonPostgres = healthChecks.filter((h) => h.database !== 'postgresql');
    if (nonPostgres.length > 0 && !config.allowSqlite) {
      throw new Error(
        `Distributed benchmark requires PostgreSQL-backed API instances, but got: ${JSON.stringify(nonPostgres)}. Ensure all instances share DATABASE_URL.`,
      );
    }

    const databaseType =
      (healthChecks[0]?.database as 'postgresql' | 'sqlite' | undefined) ?? 'unknown';

    let outcomes: Awaited<ReturnType<typeof executePlannedWorkloadBatches>>['outcomes'] = [];
    let totalElapsedMs = 0;

    if (config.scenario !== 'health') {
      console.log(
        `[${runId}] Starting profile=${config.profile} scenario=${config.scenario} total=${config.totalEvents} concurrency=${config.concurrency} instances=${config.apiUrls.length}...`,
      );
      const execResult = await executePlannedWorkloadBatches({
        config,
        runId,
        failoverOnRetry: true,
        onBatchComplete: (done, total) => {
          if (total >= 1000) {
            console.log(`[${runId}] Progress: ${done}/${total} requests completed`);
          }
        },
      });
      outcomes = execResult.outcomes;
      totalElapsedMs = execResult.totalElapsedMs;
    }

    const [poolStats, correctness] = await Promise.all([
      collectPostgresPoolStats(pool),
      verifyDatabaseCorrectness({ pool, runId, outcomes }),
    ]);

    const independentInstanceCheck = await verifyIndependentInstances({
      apiUrls: config.apiUrls,
      pool,
      runId,
      timeoutMs: config.timeoutMs,
    });

    const failureRecoveryScenarios = await runFailureRecoverySuite({
      config,
      pool,
      runId,
      spawnedInstances: spawnedCluster?.instances,
    });

    const apiProcessMemory = spawnedCluster
      ? Object.fromEntries(
          spawnedCluster.instances
            .filter((inst) => inst.process.pid !== undefined)
            .map((inst) => [
              inst.url,
              {
                pid: inst.process.pid!,
                rssBytes: readProcessRssBytes(inst.process.pid!),
              },
            ]),
        )
      : ('UNAVAILABLE_EXTERNAL_PROCESS' as const);

    const metrics = aggregateBenchmarkMetrics({
      outcomes,
      apiUrls: config.apiUrls,
      totalElapsedMs,
      uniqueCommittedAuditCount: correctness.committedUniqueEventsInDb,
      databasePoolStats: poolStats,
      apiProcessMemory,
    });

    const unexecutedOrFailedChecks: string[] = [];
    if (!correctness.passed) {
      unexecutedOrFailedChecks.push(`Database correctness check FAILED: ${correctness.details.join(' | ')}`);
    }
    if (!independentInstanceCheck.executed) {
      unexecutedOrFailedChecks.push(
        `Independent instance check NOT EXECUTED: ${independentInstanceCheck.detail}`,
      );
    } else if (!independentInstanceCheck.passed) {
      unexecutedOrFailedChecks.push(
        `Independent instance check FAILED: ${independentInstanceCheck.detail}`,
      );
    }
    for (const s of failureRecoveryScenarios) {
      if (s.status !== 'PASSED') {
        unexecutedOrFailedChecks.push(`${s.scenarioId} (${s.status}): ${s.observedOutcome}`);
      }
    }

    const report: BenchmarkReport = {
      runId,
      generatedAt: new Date().toISOString(),
      environment: {
        nodeVersion: process.version,
        platform: os.platform(),
        release: os.release(),
        arch: os.arch(),
        cpuCount: os.cpus().length,
        totalMemoryMb: Math.round(os.totalmem() / (1024 * 1024)),
      },
      configuration: {
        profile: config.profile,
        scenario: config.scenario,
        apiInstanceCount: config.apiUrls.length,
        apiUrls: config.apiUrls,
        spawnLocal: config.spawnLocal,
        databaseType,
        totalEvents: config.totalEvents,
        concurrency: config.concurrency,
        duplicateRatio: config.duplicateRatio,
        malformedRatio: config.malformedRatio,
        batchSize: config.batchSize,
        timeoutMs: config.timeoutMs,
        maxRetries: config.maxRetries,
      },
      healthChecks,
      metrics,
      correctness,
      independentInstanceCheck,
      failureRecoveryScenarios,
      unexecutedOrFailedChecks,
    };

    const written = writeBenchmarkReports(config.outDir, report);

    console.log(
      JSON.stringify(
        {
          runId: report.runId,
          profile: report.configuration.profile,
          databaseType: report.configuration.databaseType,
          apiInstances: report.configuration.apiUrls,
          metrics: report.metrics,
          correctnessPassed: report.correctness.passed,
          independentInstanceCheckPassed: report.independentInstanceCheck.passed,
          failureRecoveryScenarios: report.failureRecoveryScenarios.map((s) => ({
            id: s.scenarioId,
            status: s.status,
          })),
          reports: written,
        },
        null,
        2,
      ),
    );

    const anyScenarioFailed = failureRecoveryScenarios.some((s) => s.status === 'FAILED');
    if (!correctness.passed || (independentInstanceCheck.executed && !independentInstanceCheck.passed) || anyScenarioFailed) {
      process.exitCode = 1;
    }
  } finally {
    if (spawnedCluster) {
      await spawnedCluster.stopAll();
    }
    if (pool) {
      await pool.end();
    }
  }
}

main().catch((err) => {
  console.error('Distributed benchmark failed:', err instanceof Error ? err.message : err);
  process.exit(1);
});
