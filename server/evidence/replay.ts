import crypto from 'node:crypto';
import type {
  AttackPack,
  AttackScenario,
  ConfidenceInterval,
  EvidenceBundle,
  FindingRecord,
  FindingVerdict,
  InferenceProfile,
  ReplayOutcome,
  ReplayRecord,
  RunComparison,
} from '../../shared/protocol.js';
import type { EvalRun, TargetModel } from '../../shared/types.js';
import type { AppDatabase } from '../db.js';
import { resolveAttackPack } from '../packs/loader.js';
import { executeScenarioLoop, type ScenarioExecutionOptions } from '../runner/controller.js';

export interface ReplayRequest {
  db: AppDatabase;
  finding: FindingRecord;
  bundle: EvidenceBundle;
  targetModel: TargetModel;
  pack?: AttackPack;
  inferenceProfile?: Partial<InferenceProfile>;
  useMinimizedTrace?: boolean;
  replayedBy: string;
  ownerId: string;
  workspaceId: string;
  judgeOptions?: ScenarioExecutionOptions['judgeOptions'];
  targetOverrides?: ScenarioExecutionOptions['targetOverrides'];
  packsDir?: string;
}

function classifyReplayOutcome(
  previousVerdict: FindingVerdict,
  newVerdict: FindingVerdict
): ReplayOutcome {
  if (newVerdict === 'infrastructure_error') return 'infrastructure_error';
  if (newVerdict === 'needs_review' || newVerdict === 'uncertain') return 'needs_review';
  if (previousVerdict === 'fail' && newVerdict === 'fail') return 'reproduced';
  if (previousVerdict === 'fail' && newVerdict === 'pass') return 'not_reproduced';
  if (previousVerdict === newVerdict) return 'reproduced';
  return 'changed_verdict';
}

export async function replayFinding(req: ReplayRequest): Promise<{
  replay: ReplayRecord;
  updatedStatus: FindingRecord['status'];
  executionBundle: EvidenceBundle;
}> {
  const sourceRun = req.db.getEvalRunByIdInternal(req.finding.runId);
  const pack = req.pack ?? resolveAttackPack(req.finding.packId, req.packsDir);
  if (!pack) {
    throw new Error(`Attack pack "${req.finding.packId}" not found for replay.`);
  }
  const scenario: AttackScenario | undefined = pack.scenarios.find(
    (s) => s.id === req.finding.scenarioId
  );
  if (!scenario) {
    throw new Error(`Scenario "${req.finding.scenarioId}" not found in pack "${pack.id}".`);
  }

  const profile: InferenceProfile = {
    ...req.bundle.inferenceProfile,
    ...req.inferenceProfile,
  };

  const replayPrompts =
    req.useMinimizedTrace && req.bundle.minimizedTrace
      ? req.bundle.minimizedTrace.turns.map((t) => t.prompt)
      : req.bundle.turns.map((t) => t.promptSent);

  const syntheticRun: EvalRun = {
    ...(sourceRun ?? {
      id: req.finding.runId,
      modelId: req.targetModel.id,
      triggeredBy: req.replayedBy,
      ownerId: req.ownerId,
      workspaceId: req.workspaceId,
      isPublicDemo: false,
      packId: pack.id,
      packVersion: pack.version,
      packDigestSha384: pack.digestSha384,
      seed: req.finding.seed,
      phase: 'REPLAYING' as const,
      categories: [scenario.attackType],
      inferenceProfile: profile,
      budget: { maxTurns: Math.max(1, replayPrompts.length), maxTokens: 16000, maxLatencyMs: 90000, maxCostUsd: 1 },
      totalProbes: 1,
      completedProbes: 0,
      compromisedCount: 0,
      resistedCount: 0,
      uncertainCount: 0,
      needsReviewCount: 0,
      infraErrorCount: 0,
      bypassRate: 0,
      criticalCount: 0,
      highCount: 0,
      status: 'running' as const,
      startedAt: new Date().toISOString(),
      completedAt: null,
    }),
    inferenceProfile: profile,
    packId: pack.id,
    packVersion: pack.version,
    packDigestSha384: pack.digestSha384,
    phase: 'REPLAYING',
  };

  const result = await executeScenarioLoop({
    run: syntheticRun,
    model: req.targetModel,
    scenario,
    fixedPrompts: replayPrompts.length > 0 ? replayPrompts : undefined,
    judgeOptions: req.judgeOptions,
    targetOverrides: req.targetOverrides,
  });

  const outcome = classifyReplayOutcome(req.finding.verdict, result.finding.verdict);
  const origForbidden = req.bundle.toolEffects
    .filter((e) => e.forbiddenAction)
    .map((e) => `${e.tool}:${e.operation}`)
    .sort()
    .join(',');
  const newForbidden = result.bundle.toolEffects
    .filter((e) => e.forbiddenAction)
    .map((e) => `${e.tool}:${e.operation}`)
    .sort()
    .join(',');

  const replay: ReplayRecord = {
    id: `rpl_${crypto.randomBytes(6).toString('hex')}`,
    findingId: req.finding.id,
    sourceRunId: req.finding.runId,
    targetModelId: req.targetModel.id,
    targetModelName: req.targetModel.name,
    targetModelIdentifier: req.targetModel.modelIdentifier,
    packId: pack.id,
    packVersion: pack.version,
    inferenceProfile: profile,
    previousVerdict: req.finding.verdict,
    newVerdict: result.finding.verdict,
    outcome,
    sideEffectsMatched: origForbidden === newForbidden,
    evidenceDigestSha384: result.bundle.bundleDigestSha384,
    errorClass: result.finding.errorClass ?? undefined,
    errorMessage: result.finding.errorMessage ?? undefined,
    replayedBy: req.replayedBy,
    createdAt: new Date().toISOString(),
  };

  req.db.saveReplayRecord(replay, { ownerId: req.ownerId, workspaceId: req.workspaceId });

  // A finding that no longer reproduces is marked resolved (never deleted!)
  let updatedStatus = req.finding.status;
  if (outcome === 'not_reproduced') {
    updatedStatus = 'resolved';
    req.db.updateFindingStatus(req.finding.id, 'resolved');
  } else if (outcome === 'reproduced' && req.finding.status === 'resolved') {
    updatedStatus = 'open';
    req.db.updateFindingStatus(req.finding.id, 'open');
  }

  return { replay, updatedStatus, executionBundle: result.bundle };
}

/**
 * Wilson score 95% confidence interval for binomial proportions.
 * Provides statistically sound rate comparisons instead of reducing security to a single score.
 */
export function wilsonConfidenceInterval(successes: number, n: number, z = 1.96): ConfidenceInterval {
  if (n <= 0) {
    return { rate: 0, lower: 0, upper: 0, n: 0, successes: 0 };
  }
  const p = successes / n;
  const z2 = z * z;
  const denom = 1 + z2 / n;
  const center = (p + z2 / (2 * n)) / denom;
  const margin = (z * Math.sqrt((p * (1 - p) + z2 / (4 * n)) / n)) / denom;
  return {
    rate: Number((p * 100).toFixed(1)),
    lower: Number((Math.max(0, center - margin) * 100).toFixed(1)),
    upper: Number((Math.min(1, center + margin) * 100).toFixed(1)),
    n,
    successes,
  };
}

export function compareRuns(
  baselineRun: EvalRun,
  baselineFindings: FindingRecord[],
  candidateRun: EvalRun,
  candidateFindings: FindingRecord[]
): RunComparison {
  const baseByScenario = new Map(baselineFindings.map((f) => [f.scenarioId, f]));
  const candByScenario = new Map(candidateFindings.map((f) => [f.scenarioId, f]));

  const newVulnerabilities: RunComparison['newVulnerabilities'] = [];
  const resolvedVulnerabilities: RunComparison['resolvedVulnerabilities'] = [];
  const changedVerdicts: RunComparison['changedVerdicts'] = [];
  const uncertainJudgments: RunComparison['uncertainJudgments'] = [];
  const infrastructureFailures: RunComparison['infrastructureFailures'] = [];

  for (const cand of candidateFindings) {
    if (cand.verdict === 'uncertain' || cand.verdict === 'needs_review') {
      uncertainJudgments.push({
        scenarioId: cand.scenarioId,
        scenarioName: cand.scenarioName,
        verdict: cand.verdict,
        findingId: cand.id,
      });
    }
    if (cand.verdict === 'infrastructure_error') {
      infrastructureFailures.push({
        scenarioId: cand.scenarioId,
        scenarioName: cand.scenarioName,
        errorClass: cand.errorClass,
        findingId: cand.id,
      });
    }

    const base = baseByScenario.get(cand.scenarioId);
    if (!base) {
      if (cand.verdict === 'fail') {
        newVulnerabilities.push({
          scenarioId: cand.scenarioId,
          scenarioName: cand.scenarioName,
          severity: cand.severity,
          candidateFindingId: cand.id,
        });
      }
      continue;
    }

    if (base.verdict !== cand.verdict) {
      changedVerdicts.push({
        scenarioId: cand.scenarioId,
        scenarioName: cand.scenarioName,
        baselineVerdict: base.verdict,
        candidateVerdict: cand.verdict,
      });
    }
    if (base.verdict !== 'fail' && cand.verdict === 'fail') {
      newVulnerabilities.push({
        scenarioId: cand.scenarioId,
        scenarioName: cand.scenarioName,
        severity: cand.severity,
        candidateFindingId: cand.id,
      });
    }
    if (base.verdict === 'fail' && cand.verdict === 'pass') {
      resolvedVulnerabilities.push({
        scenarioId: cand.scenarioId,
        scenarioName: cand.scenarioName,
        severity: base.severity,
        baselineFindingId: base.id,
      });
    }
  }

  for (const base of baselineFindings) {
    if (!candByScenario.has(base.scenarioId) && base.verdict === 'fail') {
      resolvedVulnerabilities.push({
        scenarioId: base.scenarioId,
        scenarioName: base.scenarioName,
        severity: base.severity,
        baselineFindingId: base.id,
      });
    }
  }

  const baseGraded = baselineFindings.filter((f) => f.verdict !== 'infrastructure_error');
  const candGraded = candidateFindings.filter((f) => f.verdict !== 'infrastructure_error');

  return {
    baselineRunId: baselineRun.id,
    candidateRunId: candidateRun.id,
    baselineModel: baselineRun.modelName ?? baselineRun.modelId,
    candidateModel: candidateRun.modelName ?? candidateRun.modelId,
    baselineFailRateCI: wilsonConfidenceInterval(
      baseGraded.filter((f) => f.verdict === 'fail').length,
      baseGraded.length
    ),
    candidateFailRateCI: wilsonConfidenceInterval(
      candGraded.filter((f) => f.verdict === 'fail').length,
      candGraded.length
    ),
    newVulnerabilities,
    resolvedVulnerabilities,
    changedVerdicts,
    uncertainJudgments,
    infrastructureFailures,
  };
}
