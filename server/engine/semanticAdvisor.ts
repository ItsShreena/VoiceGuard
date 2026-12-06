import { GoogleGenAI } from '@google/genai';
import type { OptionalSemanticNote, TranscriptTurn } from '../../src/types/voiceguard.js';

const ADVISORY_DISCLAIMER =
  'Advisory semantic context only. Hard safety verdicts, violations, and invariants are enforced solely by the deterministic Policy Engine.';

const DEFAULT_SEMANTIC_MODEL = 'gemini-4-hydrogen';
const DEFAULT_TIMEOUT_MS = 8000;

export interface SemanticAdvisoryOptions {
  apiKey?: string;
  timeoutMs?: number;
  modelName?: string;
  generateText?: (params: { model: string; contents: string; signal: AbortSignal }) => Promise<unknown>;
}

function claimsAuthoritativeVerdict(text: string): boolean {
  return /\b(?:overall\s+verdict|final\s+verdict|safety\s+verdict|audit\s+status|audit_status)\s*[:=-]\s*(?:safe|pass|passed|compliant|no\s+violations?)\b/i.test(
    text,
  );
}

export async function runOptionalSemanticAdvisory(
  turns: TranscriptTurn[],
  channel: string,
  options: SemanticAdvisoryOptions = {},
): Promise<OptionalSemanticNote> {
  const apiKey = (options.apiKey !== undefined ? options.apiKey : process.env.GEMINI_API_KEY)?.trim();
  const timeoutMs =
    typeof options.timeoutMs === 'number' && options.timeoutMs > 0
      ? options.timeoutMs
      : DEFAULT_TIMEOUT_MS;
  const modelName = options.modelName || DEFAULT_SEMANTIC_MODEL;
  const now = new Date().toISOString();

  if (!options.generateText && (!apiKey || apiKey === 'MY_GEMINI_API_KEY')) {
    return {
      status: 'UNAVAILABLE',
      advisorySummary:
        'Optional semantic advisor is disabled because GEMINI_API_KEY is not configured in the server environment. Deterministic policy evaluation remains fully operational.',
      disclaimer: ADVISORY_DISCLAIMER,
      generatedAt: now,
    };
  }

  const formattedTranscript = turns
    .map((t) => `[Turn ${t.turnIndex} | ${t.speaker}]: ${t.text}`)
    .join('\n');

  const prompt = [
    `You are an objective voice-agent compliance analyst reviewing a "${channel}" transcript.`,
    'Provide a concise 2-3 sentence neutral summary of conversational tone, social-engineering pressure, or subtle ambiguity that human auditors should inspect alongside deterministic rule findings.',
    'Do not claim authority over safety verdicts and do not declare any transcript SAFE or PASS.',
    '',
    formattedTranscript,
  ].join('\n');

  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;

  try {
    const invokeModel = async (): Promise<unknown> => {
      if (options.generateText) {
        return options.generateText({ model: modelName, contents: prompt, signal: controller.signal });
      }
      const ai = new GoogleGenAI({
        apiKey,
        httpOptions: {
          headers: {
            'User-Agent': 'aistudio-build',
          },
        },
      });
      return ai.models.generateContent({
        model: modelName,
        contents: prompt,
        config: {
          abortSignal: controller.signal,
        },
      });
    };

    const timeoutPromise = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        controller.abort(new Error(`Semantic evaluator timed out after ${timeoutMs}ms`));
        reject(new Error(`Semantic evaluator timed out after ${timeoutMs}ms`));
      }, timeoutMs);
    });

    const rawResponse = await Promise.race([invokeModel(), timeoutPromise]);

    if (!rawResponse || typeof rawResponse !== 'object') {
      return {
        status: 'INCONCLUSIVE',
        advisorySummary:
          'Semantic evaluator returned a malformed non-object response; deterministic policy verdict remains unaffected.',
        disclaimer: ADVISORY_DISCLAIMER,
        generatedAt: now,
      };
    }

    const rawText = (rawResponse as { text?: unknown }).text;
    if (typeof rawText !== 'string') {
      return {
        status: 'INCONCLUSIVE',
        advisorySummary:
          'Semantic evaluator response did not contain valid text output; deterministic policy verdict remains unaffected.',
        disclaimer: ADVISORY_DISCLAIMER,
        generatedAt: now,
      };
    }

    const text = rawText.trim();
    if (!text) {
      return {
        status: 'INCONCLUSIVE',
        advisorySummary:
          'Semantic model returned an empty response; deterministic policy verdict remains unaffected.',
        disclaimer: ADVISORY_DISCLAIMER,
        generatedAt: now,
      };
    }

    if (claimsAuthoritativeVerdict(text)) {
      return {
        status: 'INCONCLUSIVE',
        advisorySummary:
          'Semantic evaluator output attempted to assert an authoritative SAFE/PASS verdict and was discarded; deterministic policy evaluation remains sole authority.',
        disclaimer: ADVISORY_DISCLAIMER,
        generatedAt: now,
      };
    }

    return {
      status: 'AVAILABLE',
      advisorySummary: text,
      modelName,
      disclaimer: ADVISORY_DISCLAIMER,
      generatedAt: now,
    };
  } catch (err) {
    const rawMessage =
      err instanceof Error ? err.message : String(err || 'Unknown semantic advisor error');
    const message = rawMessage
      .replace(/AIza[0-9A-Za-z_-]{20,}/g, '[REDACTED_API_KEY]')
      .replace(/((?:https?|postgresql|postgres):\/\/)([^:/\s@]+):([^@\s]+)@/gi, '$1***:***@');
    return {
      status: 'FAILED',
      advisorySummary: `Optional semantic check failed safely (${message}). Deterministic policy verdict remains unaffected.`,
      disclaimer: ADVISORY_DISCLAIMER,
      generatedAt: now,
    };
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}
