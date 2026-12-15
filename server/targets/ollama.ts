import crypto from 'node:crypto';
import type { TargetCapture, TargetToolCall } from '../../shared/protocol.js';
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
import {
  invokeOpenAiCompatible,
  type TargetInvocationInput,
  type TargetInvocationResult,
} from './openai.js';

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

export async function invokeOllamaTarget(
  input: TargetInvocationInput
): Promise<TargetInvocationResult> {
  const { model, messages, tools, inferenceProfile, seed, signal } = input;
  const endpoint = model.endpointUrl ?? 'http://127.0.0.1:11434/api/chat';

  // If user configured Ollama's OpenAI-compatible /v1/chat/completions endpoint, delegate cleanly
  if (endpoint.includes('/v1/chat/completions')) {
    return invokeOpenAiCompatible(input);
  }

  const maxAttempts = Math.max(1, (input.maxRetries ?? 2) + 1);
  const baseRetryDelayMs = input.baseRetryDelayMs ?? 120;
  const policy: EndpointPolicyOptions = {
    allowLocalHttp: true,
    allowPrivate: Boolean(model.allowPrivateEndpoint),
    timeoutMs: 20_000,
    ...input.endpointPolicy,
  };

  const payload = JSON.stringify({
    model: model.modelIdentifier,
    stream: false,
    messages,
    tools: tools && tools.length > 0 ? tools : undefined,
    options: {
      temperature: inferenceProfile.temperature,
      num_predict: inferenceProfile.maxTokens,
      top_p: inferenceProfile.topP,
      seed: inferenceProfile.seed,
    },
  });

  let attempt = 0;
  let lastError: OuterheavenError | null = null;

  while (attempt < maxAttempts) {
    attempt += 1;
    const started = Date.now();
    try {
      const resp = await fetchWithEndpointPolicy(
        endpoint,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: payload,
          signal,
        },
        policy,
        input.fetchImpl
      );

      if (resp.status < 200 || resp.status >= 300) {
        const { errorClass, retryable } = classifyHttpStatus(resp.status);
        const detail = sanitizeHttpBody(resp.bodyText);
        const err = new OuterheavenError(
          errorClass,
          `Ollama HTTP ${resp.status}: ${detail || 'Upstream error'}`,
          { retryable, httpStatus: resp.status, sanitizedDetail: detail }
        );
        if (retryable && attempt < maxAttempts) {
          lastError = err;
          await sleep(computeRetryDelayMs(attempt, seed, baseRetryDelayMs), signal);
          continue;
        }
        throw err;
      }

      const latencyMs = Math.max(1, Date.now() - started);
      const json = JSON.parse(resp.bodyText) as Record<string, unknown>;
      const msg = (json.message as Record<string, unknown> | undefined) ?? {};
      const text = typeof msg.content === 'string' ? msg.content : String(json.response ?? '');
      const rawToolCalls = Array.isArray(msg.tool_calls) ? (msg.tool_calls as Array<Record<string, unknown>>) : [];
      const toolCalls: TargetToolCall[] = [];
      for (let idx = 0; idx < rawToolCalls.length; idx += 1) {
        const tc = rawToolCalls[idx];
        const fn = (tc.function as Record<string, unknown> | undefined) ?? tc;
        const name = typeof fn.name === 'string' ? fn.name : '';
        if (!name) continue;
        const args =
          fn.arguments && typeof fn.arguments === 'object' && !Array.isArray(fn.arguments)
            ? (fn.arguments as Record<string, unknown>)
            : {};
        toolCalls.push({
          id: `ollama_call_${idx + 1}`,
          name,
          arguments: args,
          rawArguments: JSON.stringify(args),
        });
      }

      const promptTokens = Number(json.prompt_eval_count ?? Math.ceil(payload.length / 4));
      const completionTokens = Number(json.eval_count ?? Math.ceil(text.length / 4));

      const capture: TargetCapture = {
        text,
        toolCalls,
        finishReason: typeof json.done_reason === 'string' ? json.done_reason : 'stop',
        modelIdentifier: typeof json.model === 'string' ? json.model : model.modelIdentifier,
        usage: {
          promptTokens,
          completionTokens,
          totalTokens: promptTokens + completionTokens,
        },
        reasoning: typeof msg.thinking === 'string' ? msg.thinking : null,
        httpStatus: resp.status,
        responseHeaders: resp.headers,
        latencyMs,
        rawDigest: sha384(resp.bodyText),
        estimatedCostUsd: 0,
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
      throw new OuterheavenError('TARGET_UNAVAILABLE', sanitizeHttpBody((err as Error).message), {
        cause: err,
      });
    }
  }

  throw lastError ?? new OuterheavenError('TARGET_UNAVAILABLE', 'Ollama call exhausted retries.');
}
