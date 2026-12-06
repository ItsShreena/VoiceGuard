import crypto from 'node:crypto';

export function percentile(sortedValues: number[], p: number): number {
  if (sortedValues.length === 0) return 0;
  const idx = Math.min(
    sortedValues.length - 1,
    Math.max(0, Math.ceil((p / 100) * sortedValues.length) - 1),
  );
  return Number(sortedValues[idx].toFixed(3));
}

export function getNodeInstanceId(): string {
  return process.env.VOICEGUARD_INSTANCE_ID?.trim() || 'voiceguard-local-node';
}

export function validateOrGenerateCorrelationId(rawHeader: unknown): string {
  if (typeof rawHeader === 'string') {
    const trimmed = rawHeader.trim();
    if (trimmed.length > 0 && trimmed.length <= 128 && /^[a-zA-Z0-9._:-]+$/.test(trimmed)) {
      return trimmed;
    }
  }
  return crypto.randomUUID();
}
