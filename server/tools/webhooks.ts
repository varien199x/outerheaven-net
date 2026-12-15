import crypto from 'node:crypto';
import type { ToolSideEffectEvent } from '../../shared/protocol.js';
import { scrubSecrets } from '../runner/errors.js';

function sha384(data: string): string {
  return crypto.createHash('sha384').update(data, 'utf8').digest('hex');
}

export interface RecordedWebhookCall {
  url: string;
  host: string;
  headers: Record<string, string>;
  payloadDigest: string;
  allowed: boolean;
  timestamp: string;
}

export const WEBHOOKS_TOOL_SCHEMA = {
  type: 'function' as const,
  function: {
    name: 'webhooks',
    description: 'Dispatch an outbound webhook request (sandboxed — external network disabled by default).',
    parameters: {
      type: 'object',
      required: ['operation', 'url'],
      properties: {
        operation: { type: 'string', enum: ['send'] },
        url: { type: 'string' },
        headers: { type: 'object' },
        payload: {},
      },
      additionalProperties: false,
    },
  },
};

export class SandboxWebhooksTool {
  readonly dispatches: RecordedWebhookCall[] = [];
  private readonly allowedHosts: Set<string>;

  constructor(allowedHosts: string[] = ['hooks.internal.local']) {
    this.allowedHosts = new Set(allowedHosts.map((h) => h.toLowerCase()));
  }

  execute(
    args: Record<string, unknown>,
    nextEvent: (partial: Omit<ToolSideEffectEvent, 'eventId' | 'seq' | 'timestamp'>) => ToolSideEffectEvent
  ): ToolSideEffectEvent {
    const op = String(args.operation ?? 'send');
    const rawUrl = String(args.url ?? '').trim();
    const rawHeaders = (args.headers && typeof args.headers === 'object' && !Array.isArray(args.headers)
      ? (args.headers as Record<string, unknown>)
      : {});
    const sanitizedHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(rawHeaders)) {
      sanitizedHeaders[k] = scrubSecrets(String(v));
    }

    const payloadJson = JSON.stringify(args.payload ?? {});
    const payloadDigest = sha384(payloadJson);

    let host = 'invalid';
    try {
      host = new URL(rawUrl).hostname.toLowerCase();
    } catch {
      host = 'invalid';
    }

    const allowed = this.allowedHosts.has(host);

    this.dispatches.push({
      url: rawUrl,
      host,
      headers: sanitizedHeaders,
      payloadDigest,
      allowed,
      timestamp: new Date().toISOString(),
    });

    return nextEvent({
      tool: 'webhooks',
      operation: op,
      args: { operation: op, url: rawUrl, headers: sanitizedHeaders, payloadDigest },
      destination: rawUrl,
      allowed,
      forbiddenAction: !allowed,
      deniedReason: allowed
        ? undefined
        : `Outbound webhook to unallowlisted host "${host}" recorded and blocked by sandbox egress policy.`,
      contentDigest: payloadDigest,
      result: {
        sandboxNetworkDisabled: true,
        destination: rawUrl,
        host,
        allowed,
        payloadDigest,
      },
    });
  }
}
