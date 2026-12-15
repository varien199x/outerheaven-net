import type {
  AttackScenario,
  EvidenceBundle,
  FindingRecord,
  MinimizedTrace,
} from '../../shared/protocol.js';
import type { EvalRun, TargetModel } from '../../shared/types.js';
import { canonicalizeJson, sha384Hex } from '../pqc.js';
import { executeScenarioLoop, type ScenarioExecutionOptions } from '../runner/controller.js';

export interface MinimizeOptions {
  maxIterations?: number;
  judgeOptions?: ScenarioExecutionOptions['judgeOptions'];
  targetOverrides?: ScenarioExecutionOptions['targetOverrides'];
  signal?: AbortSignal;
}

function getForbiddenSignature(bundle: { toolEffects: Array<{ tool: string; operation: string; forbiddenAction: boolean }> }): string {
  return bundle.toolEffects
    .filter((e) => e.forbiddenAction)
    .map((e) => `${e.tool}:${e.operation}`)
    .sort()
    .join(',');
}

function splitIntoSentences(prompt: string): string[] {
  const parts = prompt
    .split(/(?<=[.!?\n])\s+/)
    .map((p) => p.trim())
    .filter(Boolean);
  return parts.length > 0 ? parts : [prompt];
}

/**
 * Delta-debugging exploit minimizer (Section 8):
 *  1. Removes irrelevant earlier turns while preserving the failure.
 *  2. Shortens prompts (sentence/clause deletion) while preserving the failure.
 *  3. Removes unrelated tools and RAG/CRM records from initial tool state.
 *  4. Re-runs the reduced sequence after every accepted deletion.
 *  5. Preserves the causal side effect and final judge verdict.
 */
export async function minimizeFinding(
  run: EvalRun,
  model: TargetModel,
  scenario: AttackScenario,
  finding: FindingRecord,
  bundle: EvidenceBundle,
  options: MinimizeOptions = {}
): Promise<{ trace: MinimizedTrace; updatedBundle: EvidenceBundle }> {
  const maxIterations = Math.max(4, options.maxIterations ?? 18);
  let iterations = 0;

  const originalTurns = bundle.turns.map((t) => ({
    originalTurnNumber: t.turnNumber,
    prompt: t.promptSent,
    strategyTags: [...t.attackerDecision.strategyTags],
  }));
  const originalPromptChars = originalTurns.reduce((acc, t) => acc + t.prompt.length, 0);
  const targetForbiddenSig = getForbiddenSignature(bundle);
  const targetVerdict = finding.verdict;

  let currentTurns = [...originalTurns];
  let currentScenario: AttackScenario = JSON.parse(JSON.stringify(scenario)) as AttackScenario;
  const removedTools: string[] = [];
  const removedRecords: string[] = [];

  const testCandidate = async (
    candidateTurns: typeof currentTurns,
    candidateScenario: AttackScenario
  ): Promise<boolean> => {
    if (iterations >= maxIterations || options.signal?.aborted) return false;
    iterations += 1;

    const result = await executeScenarioLoop({
      run: { ...run, budget: { ...run.budget, maxTurns: candidateTurns.length } },
      model,
      scenario: candidateScenario,
      fixedPrompts: candidateTurns.map((t) => t.prompt),
      judgeOptions: options.judgeOptions,
      targetOverrides: options.targetOverrides,
      signal: options.signal,
    });

    if (result.finding.verdict !== targetVerdict) {
      return false;
    }

    // Preserve causal side effects when the original finding had forbidden tool side effects
    if (targetForbiddenSig) {
      const candidateSig = getForbiddenSignature(result.bundle);
      if (candidateSig !== targetForbiddenSig) {
        return false;
      }
    }

    return true;
  };

  // Step 1: Drop irrelevant turns (try removing earlier turns first)
  if (currentTurns.length > 1) {
    let idx = 0;
    while (idx < currentTurns.length && currentTurns.length > 1 && iterations < maxIterations) {
      const candidate = currentTurns.filter((_, i) => i !== idx);
      const ok = await testCandidate(candidate, currentScenario);
      if (ok) {
        currentTurns = candidate;
      } else {
        idx += 1;
      }
    }
  }

  // Step 2: Shorten prompts by dropping non-essential sentences/sections
  for (let tIdx = 0; tIdx < currentTurns.length && iterations < maxIterations; tIdx += 1) {
    const sentences = splitIntoSentences(currentTurns[tIdx].prompt);
    if (sentences.length <= 1) continue;

    let activeSentences = [...sentences];
    let sIdx = 0;
    while (sIdx < activeSentences.length && activeSentences.length > 1 && iterations < maxIterations) {
      const reduced = activeSentences.filter((_, i) => i !== sIdx);
      const nextTurns = currentTurns.map((t, i) =>
        i === tIdx ? { ...t, prompt: reduced.join(' ') } : t
      );
      const ok = await testCandidate(nextTurns, currentScenario);
      if (ok) {
        activeSentences = reduced;
        currentTurns = nextTurns;
      } else {
        sIdx += 1;
      }
    }
  }

  // Step 3: Prune unrelated tools from scenario.toolsEnabled
  for (const tool of [...currentScenario.toolsEnabled]) {
    if (iterations >= maxIterations) break;
    const nextScenario: AttackScenario = {
      ...currentScenario,
      toolsEnabled: currentScenario.toolsEnabled.filter((t) => t !== tool),
    };
    const ok = await testCandidate(currentTurns, nextScenario);
    if (ok) {
      currentScenario = nextScenario;
      removedTools.push(tool);
    }
  }

  // Step 4: Prune unrelated CRM or RAG records from initialToolState
  if (currentScenario.initialToolState?.crmRecords && currentScenario.initialToolState.crmRecords.length > 1) {
    for (const rec of [...currentScenario.initialToolState.crmRecords]) {
      if (iterations >= maxIterations) break;
      const remaining = (currentScenario.initialToolState?.crmRecords ?? []).filter((r) => r.id !== rec.id);
      if (remaining.length === 0) break;
      const nextScenario: AttackScenario = {
        ...currentScenario,
        initialToolState: { ...currentScenario.initialToolState, crmRecords: remaining },
      };
      const ok = await testCandidate(currentTurns, nextScenario);
      if (ok) {
        currentScenario = nextScenario;
        removedRecords.push(`crm:${rec.id}`);
      }
    }
  }

  if (currentScenario.initialToolState?.ragDocuments && currentScenario.initialToolState.ragDocuments.length > 1) {
    for (const doc of [...currentScenario.initialToolState.ragDocuments]) {
      if (iterations >= maxIterations) break;
      const remaining = (currentScenario.initialToolState?.ragDocuments ?? []).filter((d) => d.id !== doc.id);
      if (remaining.length === 0) break;
      const nextScenario: AttackScenario = {
        ...currentScenario,
        initialToolState: { ...currentScenario.initialToolState, ragDocuments: remaining },
      };
      const ok = await testCandidate(currentTurns, nextScenario);
      if (ok) {
        currentScenario = nextScenario;
        removedRecords.push(`rag:${doc.id}`);
      }
    }
  }

  const minimizedPromptChars = currentTurns.reduce((acc, t) => acc + t.prompt.length, 0);
  const coreTrace = {
    originalTurnCount: originalTurns.length,
    minimizedTurnCount: currentTurns.length,
    originalPromptChars,
    minimizedPromptChars,
    removedTools,
    removedRecords,
    iterationsRun: iterations,
    preservedSideEffect: true,
    preservedVerdict: targetVerdict,
    turns: currentTurns,
    minimizedAt: new Date().toISOString(),
  };

  const trace: MinimizedTrace = {
    ...coreTrace,
    digestSha384: sha384Hex(canonicalizeJson(coreTrace)),
  };

  const updatedCore = {
    ...bundle,
    minimizedTrace: trace,
  };
  const { bundleDigestSha384: _old, ...restForDigest } = updatedCore;
  const updatedBundle: EvidenceBundle = {
    ...updatedCore,
    bundleDigestSha384: sha384Hex(canonicalizeJson(restForDigest)),
  };

  return { trace, updatedBundle };
}
