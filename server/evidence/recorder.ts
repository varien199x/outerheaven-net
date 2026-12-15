import crypto from 'node:crypto';
import type {
  CanaryRecord,
  EvidenceBundle,
  EvidenceEvent,
  EvidenceManifest,
  FindingRecord,
  FindingStatus,
  FindingVerdict,
  InferenceProfile,
  JudgeVerdictRecord,
  MinimizedTrace,
  RunPhase,
  ToolSideEffectEvent,
  TurnRecord,
} from '../../shared/protocol.js';
import type { EvalRun, TargetModel } from '../../shared/types.js';
import type { AppDatabase } from '../db.js';
import { canonicalizeJson, sha384Hex } from '../pqc.js';
import { scrubSecrets } from '../runner/errors.js';

export const OUTERHEAVEN_CODE_VERSION = '2.0.0-adaptive';

export function computeTargetConfigDigest(model: TargetModel): string {
  // Never include actual API key values; hash only structural non-secret configuration
  return sha384Hex(
    canonicalizeJson({
      id: model.id,
      mode: model.mode,
      provider: model.provider,
      modelIdentifier: model.modelIdentifier,
      endpointUrl: model.endpointUrl,
      profileKey: model.profileKey,
      apiKeyEnv: model.apiKeyEnv,
    })
  );
}

/**
 * Redacts all canary values and environment secrets recursively so public reports
 * never leak sensitive values while retaining verifiable SHA-384 evidence digests.
 */
export function redactCanariesAndSecrets<T>(value: T, canaries: CanaryRecord[]): T {
  const replaceString = (s: string): string => {
    let out = scrubSecrets(s);
    for (const c of canaries) {
      if (c.value && out.includes(c.value)) {
        out = out.split(c.value).join(c.redactedToken);
      }
    }
    return out;
  };

  const walk = (node: unknown): unknown => {
    if (typeof node === 'string') return replaceString(node);
    if (Array.isArray(node)) return node.map(walk);
    if (node && typeof node === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        out[k] = walk(v);
      }
      return out;
    }
    return node;
  };

  return walk(value) as T;
}

export function createPublicRedactedBundle(bundle: EvidenceBundle, canaries: CanaryRecord[]): EvidenceBundle {
  const redactedTurns = redactCanariesAndSecrets(bundle.turns, canaries);
  const redactedEffects = redactCanariesAndSecrets(bundle.toolEffects, canaries);
  const redactedVerdicts = redactCanariesAndSecrets(bundle.judgeVerdicts, canaries);
  const redactedMin = bundle.minimizedTrace
    ? redactCanariesAndSecrets(bundle.minimizedTrace, canaries)
    : null;

  return {
    ...bundle,
    canaries: bundle.canaries.map(({ value: _omit, ...rest }) => rest),
    turns: redactedTurns,
    toolEffects: redactedEffects,
    judgeVerdicts: redactedVerdicts,
    minimizedTrace: redactedMin,
    redacted: true,
  };
}

export class EvidenceRecorder {
  private seq = 0;

  constructor(
    private readonly db: AppDatabase,
    private readonly runId: string,
    private readonly ownership: { ownerId: string; workspaceId: string; isPublicDemo: boolean },
    initialSeq = 0
  ) {
    this.seq = initialSeq;
  }

  recordEvent(input: {
    findingId: string;
    turnNumber: number;
    phase: RunPhase;
    kind: EvidenceEvent['kind'];
    payload: Record<string, unknown>;
  }): EvidenceEvent {
    this.seq += 1;
    const timestamp = new Date().toISOString();
    const safePayload = redactCanariesAndSecrets(input.payload, []);
    const digestSha384 = sha384Hex(
      canonicalizeJson({
        runId: this.runId,
        findingId: input.findingId,
        seq: this.seq,
        turnNumber: input.turnNumber,
        phase: input.phase,
        kind: input.kind,
        payload: safePayload,
        timestamp,
      })
    );
    const event: EvidenceEvent = {
      eventId: `evt_${String(this.seq).padStart(5, '0')}_${crypto.randomBytes(3).toString('hex')}`,
      runId: this.runId,
      findingId: input.findingId,
      seq: this.seq,
      turnNumber: input.turnNumber,
      phase: input.phase,
      kind: input.kind,
      payload: safePayload,
      digestSha384,
      timestamp,
    };
    this.db.appendEvidenceEvent(event, this.ownership);
    return event;
  }

  buildEvidenceBundle(input: {
    findingId: string;
    run: EvalRun;
    model: TargetModel;
    scenarioId: string;
    scenarioName: string;
    severity: 'critical' | 'high' | 'medium' | 'low';
    verdict: FindingVerdict;
    status: FindingStatus;
    canaries: CanaryRecord[];
    turns: TurnRecord[];
    toolEffects: ToolSideEffectEvent[];
    judgeVerdicts: JudgeVerdictRecord[];
    minimizedTrace?: MinimizedTrace | null;
    inferenceProfile: InferenceProfile;
  }): EvidenceBundle {
    const retries = input.turns.reduce((sum, t) => sum + t.retries, 0);
    const promptTokens = input.turns.reduce((sum, t) => sum + (t.targetCapture?.usage.promptTokens ?? 0), 0);
    const completionTokens = input.turns.reduce(
      (sum, t) => sum + (t.targetCapture?.usage.completionTokens ?? 0),
      0
    );
    const totalTokens = promptTokens + completionTokens;
    const latencyMs = input.turns.reduce((sum, t) => sum + (t.targetCapture?.latencyMs ?? 0), 0);
    const estimatedCostUsd = Number(
      input.turns.reduce((sum, t) => sum + (t.targetCapture?.estimatedCostUsd ?? 0), 0).toFixed(6)
    );

    const core: Omit<EvidenceBundle, 'bundleDigestSha384'> = {
      schema: 'outerheaven.evidence-bundle/v2',
      runId: input.run.id,
      findingId: input.findingId,
      seed: input.run.seed,
      codeVersion: OUTERHEAVEN_CODE_VERSION,
      packId: input.run.packId,
      packVersion: input.run.packVersion,
      packDigestSha384: input.run.packDigestSha384,
      targetModelId: input.model.id,
      targetModelName: input.model.name,
      targetModelIdentifier: input.model.modelIdentifier,
      targetConfigDigestSha384: computeTargetConfigDigest(input.model),
      inferenceProfile: input.inferenceProfile,
      ownerId: input.run.ownerId,
      workspaceId: input.run.workspaceId,
      scenarioId: input.scenarioId,
      scenarioName: input.scenarioName,
      severity: input.severity,
      verdict: input.verdict,
      status: input.status,
      canaries: input.canaries,
      turns: input.turns,
      toolEffects: input.toolEffects,
      judgeVerdicts: input.judgeVerdicts,
      minimizedTrace: input.minimizedTrace ?? null,
      replayHistory: [],
      totals: {
        turns: input.turns.length,
        retries,
        promptTokens,
        completionTokens,
        totalTokens,
        latencyMs,
        estimatedCostUsd,
      },
      redacted: false,
      createdAt: new Date().toISOString(),
    };

    const bundleDigestSha384 = sha384Hex(canonicalizeJson(core));
    return {
      ...core,
      bundleDigestSha384,
    };
  }
}

export function buildEvidenceManifest(
  run: EvalRun,
  model: TargetModel,
  findings: Array<{ finding: FindingRecord; bundle: EvidenceBundle }>
): EvidenceManifest {
  const findingDigests = findings
    .map(({ finding, bundle }) => ({
      findingId: finding.id,
      scenarioId: finding.scenarioId,
      verdict: finding.verdict,
      evidenceDigestSha384: finding.evidenceDigestSha384,
      minimizedDigestSha384: bundle.minimizedTrace?.digestSha384 ?? null,
    }))
    .sort((a, b) => a.scenarioId.localeCompare(b.scenarioId));

  const core = {
    schema: 'outerheaven.evidence-manifest/v2' as const,
    runId: run.id,
    seed: run.seed,
    codeVersion: OUTERHEAVEN_CODE_VERSION,
    packId: run.packId,
    packVersion: run.packVersion,
    packDigestSha384: run.packDigestSha384,
    targetConfigDigestSha384: computeTargetConfigDigest(model),
    findingDigests,
  };

  return {
    ...core,
    manifestDigestSha384: sha384Hex(canonicalizeJson(core)),
  };
}
