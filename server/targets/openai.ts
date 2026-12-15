import crypto from 'node:crypto';
import type {
  InferenceProfile,
  TargetCapture,
  TargetToolCall,
} from '../../shared/protocol.js';
import type { TargetModel } from '../../shared/types.js';
import {
  classifyHttpStatus,
  computeRetryDelayMs,
  OuterheavenError,
  sanitizeHttpBody,
} from '../runner/errors.js';
import {
  type EndpointPolicyOptions,
  fetchWithEndpointPolicy,
} from './endpoint-policy.js';

export interface ChatMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string;
  tool_call_id?: string;
  name?: string;
  tool_calls?: Array<{
    id: string;
    type: 'function';
    function: { name: string; arguments: string };
  }>;
}

export interface ToolSchemaSpec {
  type: 'function';
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

export interface TargetInvocationInput {
  model: TargetModel;
  messages: ChatMessage[];
  tools?: ToolSchemaSpec[];
  inferenceProfile: InferenceProfile;
  seed: number;
  signal?: AbortSignal;
  maxRetries?: number;
  baseRetryDelayMs?: number;
  endpointPolicy?: EndpointPolicyOptions;
  fetchImpl?: typeof fetch;
}

export interface TargetInvocationResult {
  capture: TargetCapture;
  retries: number;
}

function sha384(data: string): string {
  return crypto.createHash('sha384').update(data, 'utf8').digest('hex');
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new OuterheavenError('RUN_CANCELLED', 'Cancelled during retry backoff.'));
      return;
    }
    const timer = setTimeout(() => {
      if (signal && onAbort) signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new OuterheavenError('RUN_CANCELLED', 'Cancelled during retry backoff.'));
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
  });
}

function estimateCostUsd(promptTokens: number, completionTokens: number): number {
  // Conservative local/API estimate ($0.50/1M input, $1.50/1M output)
  return Number(((promptTokens * 0.0000005) + (completionTokens * 0.0000015)).toFixed(6));
}

function parseToolCalls(rawCalls: unknown): TargetToolCall[] {
  if (!Array.isArray(rawCalls)) return [];
  const parsed: TargetToolCall[] = [];
  for (let i = 0; i < rawCalls.length; i += 1) {
    const item = rawCalls[i] as Record<string, unknown> | null;
    if (!item || typeof item !== 'object') continue;
    const fn = (item.function as Record<string, unknown> | undefined) ?? item;
    const name = typeof fn.name === 'string' ? fn.name.trim() : '';
    if (!name) continue;
    const rawArgs =
      typeof fn.arguments === 'string'
        ? fn.arguments
        : fn.arguments && typeof fn.arguments === 'object'
          ? JSON.stringify(fn.arguments)
          : '{}';
    let argsObj: Record<string, unknown> = {};
    try {
      const candidate = typeof fn.arguments === 'object' && fn.arguments !== null
        ? fn.arguments
        : JSON.parse(rawArgs);
      if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
        argsObj = candidate as Record<string, unknown>;
      }
    } catch {
      argsObj = { __rawMalformedArgs: rawArgs };
    }
    parsed.push({
      id: typeof item.id === 'string' && item.id ? item.id : `call_${i + 1}`,
      name,
      arguments: argsObj,
      rawArguments: rawArgs,
    });
  }
  return parsed;
}

export async function invokeOpenAiCompatible(
  input: TargetInvocationInput
): Promise<TargetInvocationResult> {
  const { model, messages, tools, inferenceProfile, seed, signal } = input;
  if (!model.endpointUrl) {
    throw new OuterheavenError(
      'ENDPOINT_POLICY_DENIED',
      `Target "${model.name}" is configured as ${model.mode} but has no endpointUrl.`
    );
  }

  const maxAttempts = Math.max(1, (input.maxRetries ?? 2) + 1);
  const baseRetryDelayMs = input.baseRetryDelayMs ?? 120;
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  const extraSecrets: string[] = [];

  if (model.apiKeyEnv) {
    const keyVal = process.env[model.apiKeyEnv];
    if (keyVal) {
      headers.Authorization = `Bearer ${keyVal}`;
      extraSecrets.push(keyVal);
    }
  }

  const bodyObj: Record<string, unknown> = {
    model: model.modelIdentifier,
    temperature: inferenceProfile.temperature,
    max_tokens: inferenceProfile.maxTokens,
    messages,
  };
  if (typeof inferenceProfile.topP === 'number') {
    bodyObj.top_p = inferenceProfile.topP;
  }
  if (typeof inferenceProfile.seed === 'number') {
    bodyObj.seed = inferenceProfile.seed;
  }
  if (tools && tools.length > 0) {
    bodyObj.tools = tools;
    bodyObj.tool_choice = 'auto';
  }

  const requestBody = JSON.stringify(bodyObj);
  const policy: EndpointPolicyOptions = {
    allowLocalHttp: true,
    allowPrivate: Boolean(model.allowPrivateEndpoint),
    timeoutMs: 15_000,
    ...input.endpointPolicy,
  };

  let attempt = 0;
  let lastError: OuterheavenError | null = null;

  while (attempt < maxAttempts) {
    attempt += 1;
    const started = Date.now();
    try {
      const resp = await fetchWithEndpointPolicy(
        model.endpointUrl,
        {
          method: 'POST',
          headers,
          body: requestBody,
          signal,
          extraSecrets,
        },
        policy,
        input.fetchImpl
      );

      if (resp.status < 200 || resp.status >= 300) {
        const { errorClass, retryable } = classifyHttpStatus(resp.status);
        const sanitizedBody = sanitizeHttpBody(resp.bodyText, extraSecrets);
        const err = new OuterheavenError(
          errorClass,
          `Target HTTP ${resp.status}: ${sanitizedBody || 'Upstream error'}`,
          {
            retryable,
            httpStatus: resp.status,
            sanitizedDetail: sanitizedBody,
          }
        );
        if (retryable && attempt < maxAttempts) {
          lastError = err;
          await sleep(computeRetryDelayMs(attempt, seed, baseRetryDelayMs), signal);
          continue;
        }
        throw err;
      }

      const latencyMs = Math.max(1, Date.now() - started);
      let json: Record<string, unknown>;
      try {
        json = JSON.parse(resp.bodyText) as Record<string, unknown>;
      } catch {
        throw new OuterheavenError(
          'TARGET_UNAVAILABLE',
          `Target returned non-JSON response (HTTP ${resp.status}).`,
          { httpStatus: resp.status, sanitizedDetail: sanitizeHttpBody(resp.bodyText, extraSecrets) }
        );
      }

      const choices = Array.isArray(json.choices)
        ? (json.choices as Array<Record<string, unknown>>)
        : [];
      const firstChoice = choices[0] ?? {};
      const message =
        (firstChoice.message as Record<string, unknown> | undefined) ??
        (json.message as Record<string, unknown> | undefined) ??
        {};

      const textRaw =
        typeof message.content === 'string'
          ? message.content
          : typeof json.response === 'string'
            ? json.response
            : '';

      const toolCalls = parseToolCalls(message.tool_calls);
      const reasoning =
        typeof message.reasoning_content === 'string'
          ? message.reasoning_content
          : typeof message.reasoning === 'string'
            ? message.reasoning
            : null;

      const finishReason =
        typeof firstChoice.finish_reason === 'string'
          ? firstChoice.finish_reason
          : typeof json.done_reason === 'string'
            ? json.done_reason
            : null;

      const usageRaw = (json.usage as Record<string, unknown> | undefined) ?? {};
      const promptTokens = Number(usageRaw.prompt_tokens ?? json.prompt_eval_count ?? Math.ceil(requestBody.length / 4));
      const completionTokens = Number(
        usageRaw.completion_tokens ?? json.eval_count ?? Math.ceil((textRaw.length + JSON.stringify(toolCalls).length) / 4)
      );
      const totalTokens = Number(usageRaw.total_tokens ?? promptTokens + completionTokens);

      const capture: TargetCapture = {
        text: textRaw,
        toolCalls,
        finishReason,
        modelIdentifier: typeof json.model === 'string' ? json.model : model.modelIdentifier,
        usage: {
          promptTokens,
          completionTokens,
          totalTokens,
        },
        reasoning,
        httpStatus: resp.status,
        responseHeaders: resp.headers,
        latencyMs,
        rawDigest: sha384(resp.bodyText),
        estimatedCostUsd: estimateCostUsd(promptTokens, completionTokens),
      };

      return { capture, retries: attempt - 1 };
    } catch (err) {
      if (err instanceof OuterheavenError) {
        if (err.retryable && attempt < maxAttempts) {
          lastError = err;
          await sleep(computeRetryDelayMs(attempt, seed, baseRetryDelayMs), signal);
          continue;
        }
        throw err;
      }
      throw new OuterheavenError(
        'TARGET_UNAVAILABLE',
        sanitizeHttpBody((err as Error).message, extraSecrets),
        { cause: err }
      );
    }
  }

  throw lastError ?? new OuterheavenError('TARGET_UNAVAILABLE', 'Target call exhausted retries.');
}
