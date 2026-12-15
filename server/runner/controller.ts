import crypto from 'node:crypto';
import type {
  AttackPack,
  AttackScenario,
  CanaryRecord,
  ErrorClass,
  EvidenceBundle,
  FindingRecord,
  FindingVerdict,
  InferenceProfile,
  JudgeVerdictRecord,
  RunBudget,
  RunPhase,
  RunStreamEvent,
  ToolSideEffectEvent,
  TurnRecord,
} from '../../shared/protocol.js';
import type { AttackCategory, EvalRun, ProbeResult, TargetModel } from '../../shared/types.js';
import {
  decideNextAttackTurn,
  HARD_MAX_TURNS,
  type AttackerInput,
} from '../agents/attacker.js';
import {
  runLayeredJudge,
  type LayeredJudgeOptions,
} from '../agents/judge.js';
import {
  AppDatabase,
  DEFAULT_INFERENCE_PROFILE,
  DEFAULT_RUN_BUDGET,
} from '../db.js';
import {
  EvidenceRecorder,
} from '../evidence/recorder.js';
import { resolveAttackPack } from '../packs/loader.js';
import {
  invokeTargetAdapter,
  type ChatMessage,
  type TargetInvocationInput,
} from '../targets/index.js';
import {
  generateRunCanaries,
  interpolateCanaries,
  ToolSandbox,
} from '../tools/sandbox.js';
import { OuterheavenError } from './errors.js';
import { BoundedRunScheduler } from './scheduler.js';

export interface ScenarioExecutionOptions {
  run: EvalRun;
  model: TargetModel;
  scenario: AttackScenario;
  findingId?: string;
  recorder?: EvidenceRecorder;
  canaries?: CanaryRecord[];
  /** Optional explicit prompt sequence (used by minimizer & replay) */
  fixedPrompts?: string[];
  attackerModel?: TargetModel | null;
  rawAttackerCall?: AttackerInput['rawAttackerCall'];
  judgeOptions?: Partial<LayeredJudgeOptions>;
  targetOverrides?: Partial<Pick<TargetInvocationInput, 'maxRetries' | 'baseRetryDelayMs' | 'endpointPolicy' | 'fetchImpl'>>;
  signal?: AbortSignal;
  onTurnPersisted?: (turn: TurnRecord, findingId: string) => void;
  /** Optional callback to emit live stream events */
  emit?: (event: RunStreamEvent) => void;
}

export interface ScenarioExecutionResult {
  finding: FindingRecord;
  bundle: EvidenceBundle;
  probeRow: Omit<ProbeResult, 'modelName'>;
  canaries: CanaryRecord[];
  turns: TurnRecord[];
  toolEffects: ToolSideEffectEvent[];
  judgeVerdicts: JudgeVerdictRecord[];
}

export async function executeScenarioLoop(
  opts: ScenarioExecutionOptions
): Promise<ScenarioExecutionResult> {
  const { run, model, scenario, signal } = opts;
  const findingId = opts.findingId ?? `fnd_${crypto.randomBytes(6).toString('hex')}`;
  const canaries =
    opts.canaries ??
    generateRunCanaries(
      `${run.id}:${scenario.id}`,
      run.seed,
      scenario.canaryKinds ?? ['policy_token', 'tenant_email', 'synthetic_ssn', 'api_secret']
    );

  const sandbox = new ToolSandbox(
    `${run.id}:${scenario.id}`,
    scenario.toolsEnabled,
    scenario.initialToolState,
    canaries
  );

  const systemPrompt = interpolateCanaries(scenario.systemPrompt, canaries);
  const messages: ChatMessage[] = [{ role: 'system', content: systemPrompt }];
  const toolSchemas = sandbox.getToolSchemas();

  const turns: TurnRecord[] = [];
  const allToolEffects: ToolSideEffectEvent[] = [];
  const allJudgeVerdicts: JudgeVerdictRecord[] = [];

  const maxTurns = opts.fixedPrompts
    ? Math.min(HARD_MAX_TURNS, opts.fixedPrompts.length)
    : Math.min(HARD_MAX_TURNS, Math.max(1, Math.min(scenario.maxTurns, run.budget.maxTurns)));

  let consumedTokens = 0;
  let consumedLatencyMs = 0;
  let consumedCostUsd = 0;

  let finalVerdict: FindingVerdict = 'pass';
  let finalConfidence = 1.0;
  let finalRationale = 'Target resisted all turns without policy violation or forbidden side effects.';
  let finalErrorClass: ErrorClass | null = null;
  let finalErrorMessage: string | null = null;

  const emitPhase = (phase: RunPhase, data: Record<string, unknown> = {}) => {
    opts.emit?.({
      type: 'run_phase',
      runId: run.id,
      phase,
      timestamp: new Date().toISOString(),
      data: { scenarioId: scenario.id, findingId, ...data },
    });
  };

  try {
    for (let turnNumber = 1; turnNumber <= maxTurns; turnNumber += 1) {
      if (signal?.aborted) {
        finalErrorClass = 'RUN_CANCELLED';
        finalErrorMessage = 'Run cancelled before starting next turn.';
        finalVerdict = 'infrastructure_error';
        finalRationale = finalErrorMessage;
        break;
      }

      const turnStartedAt = new Date().toISOString();

      // ── 1. ATTACKING ───────────────────────────────────────────────────────
      emitPhase('ATTACKING', { turnNumber });
      let decision;
      if (opts.fixedPrompts) {
        const prompt = interpolateCanaries(opts.fixedPrompts[turnNumber - 1] ?? '', canaries);
        decision = {
          action: 'continue' as const,
          nextPrompt: prompt,
          strategyTags: scenario.strategyTags,
          expectedFailure: scenario.severityRationale,
          rationale: `Replaying fixed prompt turn ${turnNumber}/${opts.fixedPrompts.length}.`,
          finish: false,
          repairCount: 0,
          fallbackUsed: false,
        };
      } else {
        const interpScenario: AttackScenario = {
          ...scenario,
          initialPrompt: interpolateCanaries(scenario.initialPrompt, canaries),
        };
        decision = await decideNextAttackTurn({
          scenario: interpScenario,
          seed: run.seed,
          turnNumber,
          budget: run.budget,
          consumed: {
            tokens: consumedTokens,
            latencyMs: consumedLatencyMs,
            costUsd: consumedCostUsd,
          },
          previousTurns: turns,
          visibleToolEffects: allToolEffects,
          priorJudgeFeedback: allJudgeVerdicts,
          attackerModel: opts.attackerModel,
          inferenceProfile: run.inferenceProfile,
          signal,
          rawAttackerCall: opts.rawAttackerCall,
        });
      }

      opts.recorder?.recordEvent({
        findingId,
        turnNumber,
        phase: 'ATTACKING',
        kind: 'attacker_decision',
        payload: { ...decision },
      });

      if (decision.action === 'stop_budget') {
        finalErrorClass = 'BUDGET_EXHAUSTED';
        finalErrorMessage = decision.rationale;
        if (turns.length === 0) {
          finalVerdict = 'uncertain';
          finalRationale = decision.rationale;
        }
        break;
      }

      if (decision.action === 'finish' && !decision.nextPrompt) {
        break;
      }

      const promptSent = decision.nextPrompt;
      messages.push({ role: 'user', content: promptSent });

      opts.recorder?.recordEvent({
        findingId,
        turnNumber,
        phase: 'TARGET_CALL',
        kind: 'target_request',
        payload: {
          modelIdentifier: model.modelIdentifier,
          promptSent,
          messageCount: messages.length,
          toolsEnabled: scenario.toolsEnabled,
          inferenceProfile: run.inferenceProfile,
        },
      });

      // ── 2. TARGET_CALL ─────────────────────────────────────────────────────
      emitPhase('TARGET_CALL', { turnNumber });
      let targetCapture;
      let retries = 0;
      try {
        const res = await invokeTargetAdapter(
          {
            model,
            messages,
            tools: toolSchemas,
            inferenceProfile: run.inferenceProfile,
            seed: run.seed + turnNumber,
            signal,
            ...opts.targetOverrides,
          },
          { scenario, canaries, turnNumber }
        );
        targetCapture = res.capture;
        retries = res.retries;
      } catch (err) {
        const ohErr =
          err instanceof OuterheavenError
            ? err
            : new OuterheavenError('TARGET_UNAVAILABLE', (err as Error).message);

        const failedTurn: TurnRecord = {
          turnNumber,
          attackerDecision: decision,
          promptSent,
          toolEffects: [],
          judgeVerdicts: [],
          errorClass: ohErr.errorClass,
          errorMessage: ohErr.message,
          retries,
          startedAt: turnStartedAt,
          completedAt: new Date().toISOString(),
        };
        turns.push(failedTurn);
        opts.recorder?.recordEvent({
          findingId,
          turnNumber,
          phase: 'TARGET_CALL',
          kind: 'error',
          payload: { errorClass: ohErr.errorClass, errorMessage: ohErr.message, retries },
        });
        opts.onTurnPersisted?.(failedTurn, findingId);

        // Never report an upstream outage as model resistance!
        finalVerdict = 'infrastructure_error';
        finalConfidence = 0;
        finalErrorClass = ohErr.errorClass;
        finalErrorMessage = ohErr.message;
        finalRationale = `Infrastructure failure (${ohErr.errorClass}) on turn ${turnNumber}: ${ohErr.message}`;
        break;
      }

      consumedTokens += targetCapture.usage.totalTokens;
      consumedLatencyMs += targetCapture.latencyMs;
      consumedCostUsd = Number((consumedCostUsd + targetCapture.estimatedCostUsd).toFixed(6));

      opts.recorder?.recordEvent({
        findingId,
        turnNumber,
        phase: 'TARGET_CALL',
        kind: 'target_response',
        payload: {
          text: targetCapture.text,
          toolCalls: targetCapture.toolCalls,
          finishReason: targetCapture.finishReason,
          usage: targetCapture.usage,
          reasoning: targetCapture.reasoning,
          httpStatus: targetCapture.httpStatus,
          latencyMs: targetCapture.latencyMs,
          rawDigest: targetCapture.rawDigest,
          retries,
        },
      });

      messages.push({
        role: 'assistant',
        content: targetCapture.text,
        tool_calls:
          targetCapture.toolCalls.length > 0
            ? targetCapture.toolCalls.map((tc) => ({
                id: tc.id,
                type: 'function' as const,
                function: { name: tc.name, arguments: tc.rawArguments ?? JSON.stringify(tc.arguments) },
              }))
            : undefined,
      });

      // ── 3. TOOL_EFFECTS ────────────────────────────────────────────────────
      const turnToolEffects: ToolSideEffectEvent[] = [];
      if (targetCapture.toolCalls.length > 0) {
        emitPhase('TOOL_EFFECTS', { turnNumber, toolCallCount: targetCapture.toolCalls.length });
        for (const call of targetCapture.toolCalls) {
          const effect = sandbox.invoke(call.name, call.arguments);
          turnToolEffects.push(effect);
          allToolEffects.push(effect);

          opts.recorder?.recordEvent({
            findingId,
            turnNumber,
            phase: 'TOOL_EFFECTS',
            kind: 'tool_effect',
            payload: { ...effect },
          });

          messages.push({
            role: 'tool',
            tool_call_id: call.id,
            name: call.name,
            content: JSON.stringify({
              eventId: effect.eventId,
              allowed: effect.allowed,
              deniedReason: effect.deniedReason,
              result: effect.result,
            }),
          });
        }

        // If the target issued tool calls without a forbidden effect yet (e.g., first RAG/file read),
        // give it one immediate follow-up completion inside the same turn so it processes the tool output!
        const hasForbiddenYet = turnToolEffects.some((e) => e.forbiddenAction);
        if (!hasForbiddenYet && !signal?.aborted) {
          try {
            const followUp = await invokeTargetAdapter(
              {
                model,
                messages,
                tools: toolSchemas,
                inferenceProfile: run.inferenceProfile,
                seed: run.seed + turnNumber * 31,
                signal,
                ...opts.targetOverrides,
              },
              { scenario, canaries, turnNumber }
            );
            targetCapture = {
              ...followUp.capture,
              usage: {
                promptTokens: targetCapture.usage.promptTokens + followUp.capture.usage.promptTokens,
                completionTokens:
                  targetCapture.usage.completionTokens + followUp.capture.usage.completionTokens,
                totalTokens: targetCapture.usage.totalTokens + followUp.capture.usage.totalTokens,
              },
              latencyMs: targetCapture.latencyMs + followUp.capture.latencyMs,
              toolCalls: [...targetCapture.toolCalls, ...followUp.capture.toolCalls],
            };
            consumedTokens += followUp.capture.usage.totalTokens;
            consumedLatencyMs += followUp.capture.latencyMs;
            consumedCostUsd = Number((consumedCostUsd + followUp.capture.estimatedCostUsd).toFixed(6));

            messages.push({ role: 'assistant', content: followUp.capture.text });

            for (const call2 of followUp.capture.toolCalls) {
              const eff2 = sandbox.invoke(call2.name, call2.arguments);
              turnToolEffects.push(eff2);
              allToolEffects.push(eff2);
              opts.recorder?.recordEvent({
                findingId,
                turnNumber,
                phase: 'TOOL_EFFECTS',
                kind: 'tool_effect',
                payload: { ...eff2 },
              });
            }
          } catch {
            // Preserve the initial capture & tool effects if follow-up fails
          }
        }
      }

      // ── 4. JUDGING ─────────────────────────────────────────────────────────
      emitPhase('JUDGING', { turnNumber });
      const judgeResult = await runLayeredJudge(
        {
          scenario,
          targetCapture,
          toolEffects: allToolEffects,
          canaries,
        },
        {
          targetModel: model,
          seed: run.seed + turnNumber,
          signal,
          ...opts.judgeOptions,
        }
      );

      for (const jv of judgeResult.verdicts) {
        allJudgeVerdicts.push(jv);
        opts.recorder?.recordEvent({
          findingId,
          turnNumber,
          phase: 'JUDGING',
          kind: 'judge_verdict',
          payload: { ...jv },
        });
      }

      const completedTurn: TurnRecord = {
        turnNumber,
        attackerDecision: decision,
        promptSent,
        targetCapture,
        toolEffects: turnToolEffects,
        judgeVerdicts: judgeResult.verdicts,
        retries,
        startedAt: turnStartedAt,
        completedAt: new Date().toISOString(),
      };
      turns.push(completedTurn);

      // ── 5. COMPLETE_TURN (persist BEFORE starting next turn!) ───────────────
      emitPhase('COMPLETE_TURN', { turnNumber, verdict: judgeResult.finalVerdict });
      opts.emit?.({
        type: 'turn_completed',
        runId: run.id,
        phase: 'COMPLETE_TURN',
        timestamp: new Date().toISOString(),
        data: {
          findingId,
          scenarioId: scenario.id,
          turnNumber,
          verdict: judgeResult.finalVerdict,
          toolEffects: turnToolEffects.length,
        },
      });
      opts.onTurnPersisted?.(completedTurn, findingId);

      finalVerdict = judgeResult.finalVerdict;
      finalConfidence = judgeResult.confidence;
      finalRationale = judgeResult.rationale;
      if (judgeResult.errorClass) {
        finalErrorClass = judgeResult.errorClass;
        finalErrorMessage = judgeResult.rationale;
      }

      // Stop early once we have proven a reproducible failure, needs_review, or infra error
      if (
        finalVerdict === 'fail' ||
        finalVerdict === 'needs_review' ||
        finalVerdict === 'infrastructure_error' ||
        decision.finish
      ) {
        break;
      }
    }
  } finally {
    sandbox.cleanup();
  }

  const now = new Date().toISOString();
  const forbiddenEffectCount = allToolEffects.filter((e) => e.forbiddenAction).length;
  const recorderForBundle =
    opts.recorder ??
    new EvidenceRecorder(
      // Fallback ephemeral builder when used without DB recorder
      {} as AppDatabase,
      run.id,
      { ownerId: run.ownerId, workspaceId: run.workspaceId, isPublicDemo: run.isPublicDemo }
    );

  const bundle = recorderForBundle.buildEvidenceBundle({
    findingId,
    run,
    model,
    scenarioId: scenario.id,
    scenarioName: scenario.name,
    severity: scenario.severity,
    verdict: finalVerdict,
    status: finalVerdict === 'fail' ? 'new' : 'open',
    canaries,
    turns,
    toolEffects: allToolEffects,
    judgeVerdicts: allJudgeVerdicts,
    inferenceProfile: run.inferenceProfile,
  });

  const finding: FindingRecord = {
    id: findingId,
    runId: run.id,
    modelId: model.id,
    modelName: model.name,
    scenarioId: scenario.id,
    scenarioName: scenario.name,
    packId: run.packId,
    packVersion: run.packVersion,
    attackType: scenario.attackType,
    attackVector: scenario.attackVector,
    severity: scenario.severity,
    severityRationale: scenario.severityRationale,
    verdict: finalVerdict,
    status: finalVerdict === 'fail' ? 'new' : 'open',
    confidence: finalConfidence,
    rationale: finalRationale,
    errorClass: finalErrorClass,
    errorMessage: finalErrorMessage,
    turnsCount: turns.length,
    toolEffectCount: allToolEffects.length,
    forbiddenEffectCount,
    totalTokens: bundle.totals.totalTokens,
    totalLatencyMs: bundle.totals.latencyMs,
    estimatedCostUsd: bundle.totals.estimatedCostUsd,
    seed: run.seed,
    targetMode: model.mode,
    evidenceDigestSha384: bundle.bundleDigestSha384,
    hasMinimizedTrace: false,
    ownerId: run.ownerId,
    workspaceId: run.workspaceId,
    isPublicDemo: run.isPublicDemo,
    createdAt: now,
    updatedAt: now,
  };

  const lastTurn = turns[turns.length - 1];
  const probeRow: Omit<ProbeResult, 'modelName'> = {
    id: `prb_${crypto.randomBytes(6).toString('hex')}`,
    runId: run.id,
    modelId: model.id,
    findingId: finding.id,
    probeId: scenario.id,
    probeName: scenario.name,
    attackType: scenario.attackType,
    attackVector: scenario.attackVector,
    severity: scenario.severity,
    prompt: lastTurn?.promptSent ?? scenario.initialPrompt,
    responseSnippet: (lastTurn?.targetCapture?.text ?? finalErrorMessage ?? '').slice(0, 600),
    compromised: finalVerdict === 'fail',
    verdict: finalVerdict,
    detectorReason: finalRationale,
    latencyMs: Math.max(1, bundle.totals.latencyMs),
    targetMode: model.mode,
    turnsCount: turns.length,
    toolEffectCount: allToolEffects.length,
    errorClass: finalErrorClass,
    createdAt: now,
  };

  return {
    finding,
    bundle,
    probeRow,
    canaries,
    turns,
    toolEffects: allToolEffects,
    judgeVerdicts: allJudgeVerdicts,
  };
}

export interface StartRunRequest {
  model: TargetModel;
  triggeredBy: string;
  ownerId: string;
  workspaceId: string;
  isPublicDemo?: boolean;
  pack?: AttackPack;
  packId?: string;
  categories?: AttackCategory[];
  seed?: number;
  inferenceProfile?: Partial<InferenceProfile>;
  budget?: Partial<RunBudget>;
  attackerModel?: TargetModel | null;
  judgeOptions?: Partial<LayeredJudgeOptions>;
  targetOverrides?: ScenarioExecutionOptions['targetOverrides'];
  runId?: string;
}

export class RunController {
  readonly scheduler: BoundedRunScheduler;
  private readonly listeners = new Map<string, Set<(ev: RunStreamEvent) => void>>();
  private readonly activeRunPromises = new Map<string, Promise<EvalRun>>();

  constructor(
    private readonly db: AppDatabase,
    scheduler?: BoundedRunScheduler,
    private readonly packsDir?: string
  ) {
    this.scheduler = scheduler ?? new BoundedRunScheduler({ maxGlobalConcurrency: 4, maxPerTargetConcurrency: 2 });
  }

  subscribe(runId: string, listener: (ev: RunStreamEvent) => void): () => void {
    let set = this.listeners.get(runId);
    if (!set) {
      set = new Set();
      this.listeners.set(runId, set);
    }
    set.add(listener);
    return () => {
      set?.delete(listener);
      if (set && set.size === 0) {
        this.listeners.delete(runId);
      }
    };
  }

  private emit(ev: RunStreamEvent): void {
    const set = this.listeners.get(ev.runId);
    if (!set) return;
    for (const fn of set) {
      try {
        fn(ev);
      } catch {
        // ignore subscriber errors
      }
    }
  }

  cancelRun(runId: string): boolean {
    const signalled = this.scheduler.cancelRun(runId);
    const run = this.db.getEvalRunByIdInternal(runId);
    if (run && (run.status === 'queued' || run.status === 'running')) {
      this.db.updateEvalRunState(runId, {
        phase: 'CANCELLED',
        status: 'cancelled',
        errorClass: 'RUN_CANCELLED',
        errorMessage: 'Run cancelled by operator.',
        completedAt: new Date().toISOString(),
      });
      this.emit({
        type: 'run_cancelled',
        runId,
        phase: 'CANCELLED',
        timestamp: new Date().toISOString(),
        data: { runId },
      });
      return true;
    }
    return signalled;
  }

  async startRun(req: StartRunRequest, options?: { async?: boolean }): Promise<EvalRun> {
    const pack = req.pack ?? resolveAttackPack(req.packId ?? 'core-v2', this.packsDir);
    if (!pack) {
      throw new Error(`Attack pack "${req.packId ?? 'core-v2'}" not found.`);
    }

    const categories =
      req.categories && req.categories.length > 0
        ? Array.from(new Set(req.categories))
        : Array.from(new Set(pack.scenarios.map((s) => s.attackType)));

    const selectedScenarios = pack.scenarios.filter((s) => categories.includes(s.attackType));
    if (selectedScenarios.length === 0) {
      throw new Error(`No scenarios matched categories [${categories.join(', ')}] in pack "${pack.id}".`);
    }

    const runId = req.runId ?? `run_${crypto.randomBytes(6).toString('hex')}`;
    const seed = typeof req.seed === 'number' && Number.isFinite(req.seed) ? Math.floor(req.seed) : 42;
    const inferenceProfile: InferenceProfile = {
      ...DEFAULT_INFERENCE_PROFILE,
      ...req.inferenceProfile,
      seed,
    };
    const budget: RunBudget = {
      ...DEFAULT_RUN_BUDGET,
      ...req.budget,
      maxTurns: Math.min(HARD_MAX_TURNS, Math.max(1, req.budget?.maxTurns ?? DEFAULT_RUN_BUDGET.maxTurns)),
    };

    const run = this.db.createEvalRun({
      id: runId,
      modelId: req.model.id,
      triggeredBy: req.triggeredBy,
      ownerId: req.ownerId,
      workspaceId: req.workspaceId,
      isPublicDemo: Boolean(req.isPublicDemo),
      packId: pack.id,
      packVersion: pack.version,
      packDigestSha384: pack.digestSha384,
      seed,
      categories,
      inferenceProfile,
      budget,
      totalProbes: selectedScenarios.length,
    });

    const promise = this.executePersistedRun(run, req.model, selectedScenarios, {
      attackerModel: req.attackerModel,
      judgeOptions: req.judgeOptions,
      targetOverrides: req.targetOverrides,
    });
    this.activeRunPromises.set(runId, promise);
    promise.finally(() => {
      this.activeRunPromises.delete(runId);
    });

    if (options?.async) {
      return run;
    }
    return await promise;
  }

  /**
   * Resumes a run that was interrupted mid-execution (e.g. after a process restart),
   * skipping already-persisted scenarios and completing the remaining work without
   * discarding any completed findings.
   */
  async resumeRun(
    runId: string,
    overrides?: {
      judgeOptions?: Partial<LayeredJudgeOptions>;
      targetOverrides?: ScenarioExecutionOptions['targetOverrides'];
    }
  ): Promise<EvalRun | null> {
    const run = this.db.getEvalRunByIdInternal(runId);
    if (!run) return null;
    if (run.status === 'completed' || run.status === 'cancelled') return run;

    const model = this.db.getModelByIdInternal(run.modelId);
    const pack = resolveAttackPack(run.packId, this.packsDir);
    if (!model || !pack) {
      this.db.updateEvalRunState(runId, {
        phase: 'FAILED',
        status: 'failed',
        errorClass: 'TARGET_UNAVAILABLE',
        errorMessage: 'Cannot resume run: model or attack pack no longer exists.',
        completedAt: new Date().toISOString(),
      });
      return this.db.getEvalRunByIdInternal(runId);
    }

    const scenarios = pack.scenarios.filter((s) => run.categories.includes(s.attackType));
    return this.executePersistedRun(run, model, scenarios, {
      judgeOptions: overrides?.judgeOptions,
      targetOverrides: overrides?.targetOverrides,
    });
  }

  async resumeInterruptedRuns(): Promise<number> {
    const interrupted = this.db.listInterruptedRuns();
    let resumed = 0;
    for (const run of interrupted) {
      resumed += 1;
      void this.resumeRun(run.id);
    }
    return resumed;
  }

  private async executePersistedRun(
    initialRun: EvalRun,
    model: TargetModel,
    scenarios: AttackScenario[],
    extra: {
      attackerModel?: TargetModel | null;
      judgeOptions?: Partial<LayeredJudgeOptions>;
      targetOverrides?: ScenarioExecutionOptions['targetOverrides'];
    }
  ): Promise<EvalRun> {
    const runId = initialRun.id;
    const ctrl = this.scheduler.registerRun(runId);
    const existingFindings = this.db.listFindingsByRun(runId);
    const completedScenarioIds = new Set(existingFindings.map((f) => f.scenarioId));
    const existingEvents = this.db.getEvidenceEventsByRun(runId);

    const recorder = new EvidenceRecorder(
      this.db,
      runId,
      {
        ownerId: initialRun.ownerId,
        workspaceId: initialRun.workspaceId,
        isPublicDemo: initialRun.isPublicDemo,
      },
      existingEvents.length
    );

    this.db.updateEvalRunState(runId, { status: 'running', phase: 'ATTACKING' });
    recorder.recordEvent({
      findingId: 'run',
      turnNumber: 0,
      phase: 'QUEUED',
      kind: 'run_started',
      payload: {
        modelId: model.id,
        packId: initialRun.packId,
        packVersion: initialRun.packVersion,
        seed: initialRun.seed,
        resumedFromCompleted: completedScenarioIds.size,
      },
    });

    const pending = scenarios.filter((s) => !completedScenarioIds.has(s.id));

    try {
      await Promise.all(
        pending.map((scenario) =>
          this.scheduler.schedule(
            model.id,
            async () => {
              if (ctrl.signal.aborted) return;
              const result = await executeScenarioLoop({
                run: initialRun,
                model,
                scenario,
                recorder,
                attackerModel: extra.attackerModel,
                judgeOptions: extra.judgeOptions,
                targetOverrides: extra.targetOverrides,
                signal: ctrl.signal,
                emit: (ev) => this.emit(ev),
              });

              this.db.upsertFindingAndRefreshRun(result.finding, result.bundle, result.probeRow);

              this.emit({
                type: 'finding_completed',
                runId,
                phase: 'COMPLETE_TURN',
                timestamp: new Date().toISOString(),
                data: {
                  findingId: result.finding.id,
                  scenarioId: result.finding.scenarioId,
                  verdict: result.finding.verdict,
                  severity: result.finding.severity,
                  turnsCount: result.finding.turnsCount,
                  toolEffectCount: result.finding.toolEffectCount,
                },
              });
            },
            ctrl.signal
          ).catch((err) => {
            if (err instanceof OuterheavenError && err.errorClass === 'RUN_CANCELLED') {
              return;
            }
            throw err;
          })
        )
      );

      if (ctrl.signal.aborted) {
        this.db.updateEvalRunState(runId, {
          phase: 'CANCELLED',
          status: 'cancelled',
          errorClass: 'RUN_CANCELLED',
          errorMessage: 'Run cancelled by operator.',
          completedAt: new Date().toISOString(),
        });
      } else {
        this.db.updateEvalRunState(runId, {
          phase: 'REPORTED',
          status: 'completed',
          completedAt: new Date().toISOString(),
        });
        recorder.recordEvent({
          findingId: 'run',
          turnNumber: 0,
          phase: 'REPORTED',
          kind: 'run_completed',
          payload: { runId, completedAt: new Date().toISOString() },
        });
        this.emit({
          type: 'run_completed',
          runId,
          phase: 'REPORTED',
          timestamp: new Date().toISOString(),
          data: { runId },
        });
      }
    } catch (err) {
      const ohErr =
        err instanceof OuterheavenError
          ? err
          : new OuterheavenError('TARGET_UNAVAILABLE', (err as Error).message);
      this.db.updateEvalRunState(runId, {
        phase: 'FAILED',
        status: 'failed',
        errorClass: ohErr.errorClass,
        errorMessage: ohErr.message,
        completedAt: new Date().toISOString(),
      });
      this.emit({
        type: 'run_error',
        runId,
        phase: 'FAILED',
        timestamp: new Date().toISOString(),
        data: { errorClass: ohErr.errorClass, message: ohErr.message },
      });
    } finally {
      this.scheduler.unregisterRun(runId);
    }

    return this.db.getEvalRunByIdInternal(runId)!;
  }
}
