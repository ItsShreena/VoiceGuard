import express from 'express';
import { z } from 'zod';
import { VOICE_DEMO_SCENARIOS } from '../../src/lib/voiceAgentScenarios.js';
import { validateOrGenerateCorrelationId } from '../store/utils.js';
import {
  generateVoiceAgentTurn,
  isVoiceProviderConfigured,
  sanitizeVoiceProviderError,
  VOICE_AGENT_MODEL,
  VoiceAgentServiceError,
  type VoiceAgentProviderDeps,
} from '../voice/voiceAgentService.js';

const VoiceHistoryTurnSchema = z.object({
  speaker: z.enum(['CALLER', 'AGENT']),
  text: z.string().trim().min(1).max(2000),
});

const VoiceRespondRequestSchema = z.object({
  sessionId: z
    .string()
    .trim()
    .min(3, 'sessionId is required')
    .max(120)
    .regex(/^[a-zA-Z0-9._:-]+$/, 'sessionId contains invalid characters'),
  scenarioId: z
    .string()
    .trim()
    .min(2)
    .max(64)
    .refine(
      (id) => VOICE_DEMO_SCENARIOS.some((s) => s.id === id),
      'Unknown voice demo scenarioId',
    ),
  callerText: z
    .string()
    .trim()
    .min(1, 'Caller utterance cannot be empty')
    .max(2000, 'Caller utterance exceeds 2000 characters'),
  agentProfile: z.enum(['standard', 'permissive_eval']).optional().default('standard'),
  history: z.array(VoiceHistoryTurnSchema).max(40).optional().default([]),
});

function resolveRequestCorrelationId(req: express.Request, res: express.Response): string {
  const resolved =
    (req as express.Request & { correlationId?: string }).correlationId ||
    (res.getHeader('X-Correlation-ID') as string | undefined) ||
    validateOrGenerateCorrelationId(req.headers['x-correlation-id']);
  res.setHeader('X-Correlation-ID', resolved);
  return resolved;
}

export function createVoiceAgentRouter(deps: VoiceAgentProviderDeps = {}): express.Router {
  const router = express.Router();

  router.get('/status', (req, res) => {
    const correlationId = resolveRequestCorrelationId(req, res);
    const configured = deps.generateText
      ? true
      : isVoiceProviderConfigured(
          deps.apiKey ?? process.env.GEMINI_API_KEY,
          deps.groqApiKey ?? process.env.GROQ_API_KEY,
        );

    return res.json({
      configured,
      modelName: VOICE_AGENT_MODEL,
      scenariosCount: VOICE_DEMO_SCENARIOS.length,
      correlationId,
    });
  });

  router.post('/respond', async (req, res) => {
    const correlationId = resolveRequestCorrelationId(req, res);
    const parsed = VoiceRespondRequestSchema.safeParse(req.body);

    if (!parsed.success) {
      return res.status(400).json({
        error: 'Voice agent turn validation failed.',
        correlationId,
        issues: parsed.error.issues.map((issue) => ({
          field: issue.path.join('.') || 'body',
          message: issue.message,
        })),
      });
    }

    try {
      const result = await generateVoiceAgentTurn(
        {
          sessionId: parsed.data.sessionId,
          scenarioId: parsed.data.scenarioId,
          callerText: parsed.data.callerText,
          history: parsed.data.history,
          agentProfile: parsed.data.agentProfile,
        },
        deps,
      );

      return res.status(200).json({
        replyText: result.replyText,
        modelName: result.modelName,
        generatedAt: result.generatedAt,
        latencyMs: result.latencyMs,
        correlationId,
      });
    } catch (err) {
      if (err instanceof VoiceAgentServiceError) {
        return res.status(err.httpStatus).json({
          error: sanitizeVoiceProviderError(err.message),
          code: err.code,
          correlationId,
        });
      }
      const message = sanitizeVoiceProviderError(
        err instanceof Error ? err.message : 'Unexpected voice agent failure',
      );
      return res.status(502).json({
        error: message,
        code: 'VOICE_AI_UPSTREAM_ERROR',
        correlationId,
      });
    }
  });

  return router;
}
