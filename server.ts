import 'dotenv/config';
import express from 'express';
import path from 'node:path';
import { createApiRouter } from './server/routes/api.js';
import { seedDemonstrationData } from './server/seed.js';
import { closeDatabase, getStore, initDatabase } from './server/store/index.js';
import { getNodeInstanceId, validateOrGenerateCorrelationId } from './server/store/utils.js';

export function correlationIdMiddleware(req: express.Request, res: express.Response, next: express.NextFunction) {
  const rawHeader = req.headers['x-correlation-id'];
  const correlationId = validateOrGenerateCorrelationId(rawHeader);
  (req as express.Request & { correlationId?: string; nodeInstanceId?: string }).correlationId = correlationId;
  (req as express.Request & { correlationId?: string; nodeInstanceId?: string }).nodeInstanceId = getNodeInstanceId();
  res.setHeader('X-Correlation-ID', correlationId);
  next();
}

export async function createApp(): Promise<express.Express> {
  const store = await initDatabase();
  await seedDemonstrationData(store);

  const app = express();
  app.use(express.json({ limit: '1mb' }));
  app.use(correlationIdMiddleware);

  // Handle malformed JSON bodies explicitly without crashing
  app.use((err: Error, _req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (err instanceof SyntaxError && 'body' in err) {
      return res.status(400).json({ error: 'Malformed JSON request body.' });
    }
    return next(err);
  });

  app.get('/health', async (_req, res) => {
    const active = getStore();
    try {
      await active.ping();
      return res.json({
        ok: true,
        service: 'voiceguard',
        status: 'healthy',
        database: active.dialect,
        timestamp: new Date().toISOString(),
      });
    } catch (err) {
      const rawMessage = err instanceof Error ? err.message : 'Database ping failed';
      const message = rawMessage
        .replace(/((?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?):\/\/)([^:/\s@]+):([^@\s]+)@/gi, '$1***:***@')
        .replace(/AIza[0-9A-Za-z_-]{20,}/g, '[REDACTED_API_KEY]');
      return res.status(503).json({
        ok: false,
        service: 'voiceguard',
        status: 'unhealthy',
        database: active.dialect,
        error: message,
        timestamp: new Date().toISOString(),
      });
    }
  });

  app.use('/api', createApiRouter());

  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd && process.env.VOICEGUARD_DISABLE_VITE !== '1') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (isProd) {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  return app;
}

async function bootstrap() {
  const app = await createApp();
  const port = Number(process.env.PORT || 3000);
  const server = app.listen(port, '0.0.0.0', () => {
    console.log(
      `VOICEGUARD server listening on http://0.0.0.0:${port} (db=${getStore().dialect})`,
    );
  });

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`Received ${signal}, shutting down VOICEGUARD gracefully...`);
    const forceTimer = setTimeout(() => {
      console.error('Forced shutdown after timeout.');
      process.exit(1);
    }, 10_000);
    forceTimer.unref();

    server.close(async (err) => {
      try {
        await closeDatabase();
      } catch (closeErr) {
        console.error('Error closing database pool:', closeErr);
      }
      clearTimeout(forceTimer);
      process.exit(err ? 1 : 0);
    });
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

if (process.env.VOICEGUARD_NO_AUTOSTART !== '1') {
  bootstrap().catch((err) => {
    console.error('Failed to start VOICEGUARD server:', err);
    process.exit(1);
  });
}
