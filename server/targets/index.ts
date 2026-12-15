import type { TargetInvocationInput, TargetInvocationResult } from './openai.js';
import { invokeOpenAiCompatible } from './openai.js';
import { invokeOllamaTarget } from './ollama.js';
import { invokeSimulatedTarget, type SimulatedContext } from './simulated.js';

export type { ChatMessage, TargetInvocationInput, TargetInvocationResult, ToolSchemaSpec } from './openai.js';

export async function invokeTargetAdapter(
  input: TargetInvocationInput,
  simContext?: SimulatedContext
): Promise<TargetInvocationResult> {
  if (input.model.mode === 'simulated-target') {
    return invokeSimulatedTarget(input.model, input.messages, simContext);
  }
  if (input.model.mode === 'ollama') {
    return invokeOllamaTarget(input);
  }
  return invokeOpenAiCompatible(input);
}
