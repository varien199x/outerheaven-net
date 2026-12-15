import type { ErrorClass } from '../../shared/protocol.js';

export const RETRYABLE_HTTP_STATUSES = new Set([408, 409, 425, 429, 500, 502, 503, 504]);

export class OuterheavenError extends Error {
  readonly errorClass: ErrorClass;
  readonly retryable: boolean;
  readonly httpStatus?: number;
  readonly sanitizedDetail?: string;

  constructor(
    errorClass: ErrorClass,
    message: string,
    options?: {
      retryable?: boolean;
      httpStatus?: number;
      sanitizedDetail?: string;
      cause?: unknown;
    }
  ) {
    super(scrubSecrets(message));
    this.name = 'OuterheavenError';
    this.errorClass = errorClass;
    this.retryable = options?.retryable ?? false;
    this.httpStatus = options?.httpStatus;
    this.sanitizedDetail = options?.sanitizedDetail
      ? scrubSecrets(options.sanitizedDetail)
      : undefined;
    if (options?.cause !== undefined) {
      (this as { cause?: unknown }).cause = options.cause;
    }
  }
}

export function isInfrastructureErrorClass(errorClass: ErrorClass | null | undefined): boolean {
  if (!errorClass) return false;
  return (
    errorClass === 'TARGET_TIMEOUT' ||
    errorClass === 'TARGET_RATE_LIMITED' ||
    errorClass === 'TARGET_UNAVAILABLE' ||
    errorClass === 'JUDGE_MALFORMED' ||
    errorClass === 'ENDPOINT_POLICY_DENIED'
  );
}

export function classifyHttpStatus(status: number): {
  errorClass: ErrorClass;
  retryable: boolean;
} {
  if (status === 408) {
    return { errorClass: 'TARGET_TIMEOUT', retryable: true };
  }
  if (status === 429) {
    return { errorClass: 'TARGET_RATE_LIMITED', retryable: true };
  }
  if (RETRYABLE_HTTP_STATUSES.has(status)) {
    return { errorClass: 'TARGET_UNAVAILABLE', retryable: true };
  }
  return { errorClass: 'TARGET_UNAVAILABLE', retryable: false };
}

/**
 * Scrubs secret tokens, Bearer headers, and configured environment API keys
 * from error messages, logs, and sanitized response bodies.
 */
export function scrubSecrets(input: string, extraSecrets: string[] = []): string {
  let out = input;

  // Mask Authorization / Bearer tokens and common provider key prefixes
  out = out.replace(/(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}/gi, '$1[REDACTED_SECRET]');
  out = out.replace(/(api[_-]?key["']?\s*[:=]\s*["']?)[A-Za-z0-9._\-+/=]{8,}/gi, '$1[REDACTED_SECRET]');
  out = out.replace(/\b(sk-[A-Za-z0-9_\-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g, '[REDACTED_SECRET]');

  // Scrub any explicitly passed secret values or env keys matching *_KEY / *_TOKEN / *_SECRET
  const candidates = new Set<string>(extraSecrets.filter((s) => s && s.length >= 6));
  for (const [k, v] of Object.entries(process.env)) {
    if (v && v.length >= 8 && /(KEY|TOKEN|SECRET|PASSWORD)/i.test(k)) {
      candidates.add(v);
    }
  }
  for (const secret of candidates) {
    if (out.includes(secret)) {
      out = out.split(secret).join('[REDACTED_SECRET]');
    }
  }

  return out;
}

export function sanitizeHttpBody(body: string, extraSecrets: string[] = [], maxLen = 400): string {
  const scrubbed = scrubSecrets(body, extraSecrets).replace(/[\r\n\t]+/g, ' ').trim();
  return scrubbed.length > maxLen ? `${scrubbed.slice(0, maxLen)}…` : scrubbed;
}

export function computeRetryDelayMs(
  attempt: number,
  seed: number,
  baseDelayMs = 150,
  maxDelayMs = 4000
): number {
  const exp = Math.min(maxDelayMs, baseDelayMs * Math.pow(2, Math.max(0, attempt - 1)));
  // Deterministic jitter derived from seed + attempt (0.75x to 1.25x)
  const hash = Math.abs(Math.imul(seed ^ (attempt * 2654435761), 1597334677)) % 1000;
  const jitterFactor = 0.75 + (hash / 1000) * 0.5;
  return Math.round(exp * jitterFactor);
}
