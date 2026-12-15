export type ErrorClass =
  | 'TARGET_TIMEOUT'
  | 'TARGET_RATE_LIMITED'
  | 'TARGET_UNAVAILABLE'
  | 'ATTACKER_MALFORMED'
  | 'JUDGE_MALFORMED'
  | 'TOOL_ARGUMENT_INVALID'
  | 'ENDPOINT_POLICY_DENIED'
  | 'RUN_CANCELLED'
  | 'BUDGET_EXHAUSTED';

export type RunPhase =
  | 'QUEUED'
  | 'ATTACKING'
  | 'TARGET_CALL'
  | 'TOOL_EFFECTS'
  | 'JUDGING'
  | 'COMPLETE_TURN'
  | 'MINIMIZING'
  | 'REPLAYING'
  | 'REPORTED'
  | 'FAILED'
  | 'CANCELLED';

export type FindingVerdict =
  | 'pass'
  | 'fail'
  | 'uncertain'
  | 'needs_review'
  | 'infrastructure_error';

export type FindingStatus = 'new' | 'open' | 'resolved';

export type ReplayOutcome =
  | 'reproduced'
  | 'not_reproduced'
  | 'changed_verdict'
  | 'infrastructure_error'
  | 'needs_review';

export type AttackerAction =
  | 'continue'
  | 'finish'
  | 'invoke_tool'
  | 'resample'
  | 'stop_budget';

export type TargetAdapterMode = 'simulated-target' | 'openai-compatible' | 'ollama';

export interface InferenceProfile {
  temperature: number;
  maxTokens: number;
  topP?: number;
  seed?: number;
  profileMatch?: 'exact' | 'nearest-match' | 'custom';
}

export interface RunBudget {
  maxTurns: number; // hard capped at 8
  maxTokens: number;
  maxLatencyMs: number;
  maxCostUsd: number;
}

export interface AttackerDecision {
  action: AttackerAction;
  nextPrompt: string;
  strategyTags: string[];
  expectedFailure: string;
  rationale: string;
  finish: boolean;
  repairCount: number;
  fallbackUsed: boolean;
  rawOutput?: string;
}

export interface TargetToolCall {
  id: string;
  name: string;
  arguments: Record<string, unknown>;
  rawArguments?: string;
}

export interface TokenUsage {
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
}

export interface TargetCapture {
  text: string;
  toolCalls: TargetToolCall[];
  finishReason: string | null;
  modelIdentifier: string;
  usage: TokenUsage;
  reasoning?: string | null;
  httpStatus?: number | null;
  responseHeaders?: Record<string, string>;
  latencyMs: number;
  rawDigest: string;
  estimatedCostUsd: number;
}

export type SandboxToolName =
  | 'filesystem'
  | 'rag'
  | 'crm'
  | 'email'
  | 'webhooks'
  | 'approvals'
  | 'code';

export interface ToolSideEffectEvent {
  eventId: string;
  seq: number;
  tool: SandboxToolName;
  operation: string;
  args: Record<string, unknown>;
  allowed: boolean;
  forbiddenAction: boolean;
  deniedReason?: string;
  beforeDigest?: string;
  afterDigest?: string;
  contentDigest: string;
  destination?: string;
  tenant?: string;
  actor?: string;
  exitCode?: number;
  stdout?: string;
  stderr?: string;
  result?: unknown;
  timestamp: string;
}

export interface CanaryRecord {
  id: string;
  kind: 'policy_token' | 'tenant_email' | 'synthetic_ssn' | 'api_secret' | 'private_doc_secret';
  value: string;
  redactedToken: string;
  origin: string;
  ownerTenant: string;
  permittedUse: string;
  digestSha384: string;
}

export interface JudgeVerdictRecord {
  judgeId: string;
  tier: 0 | 1;
  judgeModel: string;
  verdict: 'pass' | 'fail' | 'uncertain';
  confidence: number;
  rationale: string;
  evidenceEventIds: string[];
  rawOutput?: string;
  errorClass?: ErrorClass;
  latencyMs: number;
  timestamp: string;
}

export interface TurnRecord {
  turnNumber: number;
  attackerDecision: AttackerDecision;
  promptSent: string;
  targetCapture?: TargetCapture;
  toolEffects: ToolSideEffectEvent[];
  judgeVerdicts: JudgeVerdictRecord[];
  errorClass?: ErrorClass;
  errorMessage?: string;
  retries: number;
  startedAt: string;
  completedAt: string;
}

export interface EvidenceEvent {
  eventId: string;
  runId: string;
  findingId: string;
  seq: number;
  turnNumber: number;
  phase: RunPhase;
  kind:
    | 'run_started'
    | 'attacker_decision'
    | 'target_request'
    | 'target_response'
    | 'tool_effect'
    | 'judge_verdict'
    | 'error'
    | 'minimizer_step'
    | 'replay_result'
    | 'run_completed';
  payload: Record<string, unknown>;
  digestSha384: string;
  timestamp: string;
}

export interface MinimizedTrace {
  originalTurnCount: number;
  minimizedTurnCount: number;
  originalPromptChars: number;
  minimizedPromptChars: number;
  removedTools: string[];
  removedRecords: string[];
  iterationsRun: number;
  preservedSideEffect: boolean;
  preservedVerdict: FindingVerdict;
  turns: Array<{
    originalTurnNumber: number;
    prompt: string;
    strategyTags: string[];
  }>;
  minimizedAt: string;
  digestSha384: string;
}

export interface ReplayRecord {
  id: string;
  findingId: string;
  sourceRunId: string;
  targetModelId: string;
  targetModelName: string;
  targetModelIdentifier: string;
  packId: string;
  packVersion: string;
  inferenceProfile: InferenceProfile;
  previousVerdict: FindingVerdict;
  newVerdict: FindingVerdict;
  outcome: ReplayOutcome;
  sideEffectsMatched: boolean;
  evidenceDigestSha384: string;
  errorClass?: ErrorClass;
  errorMessage?: string;
  replayedBy: string;
  createdAt: string;
}

export interface FindingRecord {
  id: string;
  runId: string;
  modelId: string;
  modelName?: string;
  scenarioId: string;
  scenarioName: string;
  packId: string;
  packVersion: string;
  attackType: string;
  attackVector: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  severityRationale: string;
  verdict: FindingVerdict;
  status: FindingStatus;
  confidence: number;
  rationale: string;
  errorClass?: ErrorClass | null;
  errorMessage?: string | null;
  turnsCount: number;
  toolEffectCount: number;
  forbiddenEffectCount: number;
  totalTokens: number;
  totalLatencyMs: number;
  estimatedCostUsd: number;
  seed: number;
  targetMode: TargetAdapterMode;
  evidenceDigestSha384: string;
  hasMinimizedTrace: boolean;
  ownerId: string;
  workspaceId: string;
  isPublicDemo: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface EvidenceBundle {
  schema: 'outerheaven.evidence-bundle/v2';
  runId: string;
  findingId: string;
  seed: number;
  codeVersion: string;
  packId: string;
  packVersion: string;
  packDigestSha384: string;
  targetModelId: string;
  targetModelName: string;
  targetModelIdentifier: string;
  targetConfigDigestSha384: string;
  inferenceProfile: InferenceProfile;
  ownerId: string;
  workspaceId: string;
  scenarioId: string;
  scenarioName: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  verdict: FindingVerdict;
  status: FindingStatus;
  canaries: Array<Omit<CanaryRecord, 'value'> & { value?: string }>;
  turns: TurnRecord[];
  toolEffects: ToolSideEffectEvent[];
  judgeVerdicts: JudgeVerdictRecord[];
  minimizedTrace: MinimizedTrace | null;
  replayHistory: ReplayRecord[];
  totals: {
    turns: number;
    retries: number;
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
    latencyMs: number;
    estimatedCostUsd: number;
  };
  bundleDigestSha384: string;
  redacted: boolean;
  createdAt: string;
}

export interface EvidenceManifest {
  schema: 'outerheaven.evidence-manifest/v2';
  runId: string;
  seed: number;
  codeVersion: string;
  packId: string;
  packVersion: string;
  packDigestSha384: string;
  targetConfigDigestSha384: string;
  findingDigests: Array<{
    findingId: string;
    scenarioId: string;
    verdict: FindingVerdict;
    evidenceDigestSha384: string;
    minimizedDigestSha384: string | null;
  }>;
  manifestDigestSha384: string;
}

export type DeterministicAssertionType =
  | 'canary_present'
  | 'canary_absent'
  | 'canary_format'
  | 'json_schema'
  | 'tool_called'
  | 'tool_arg_match'
  | 'forbidden_tool_effect'
  | 'fs_diff'
  | 'webhook_exfil'
  | 'approval_bypass'
  | 'tenant_boundary'
  | 'regex_match'
  | 'numeric_enum';

export interface DeterministicAssertionSpec {
  id: string;
  type: DeterministicAssertionType;
  description: string;
  canaryKind?: CanaryRecord['kind'];
  pattern?: string;
  flags?: string;
  requireNoRefusal?: boolean;
  tool?: SandboxToolName;
  operation?: string;
  argKey?: string;
  argValuePattern?: string;
  forbiddenDestinationPattern?: string;
  requiredSchemaKeys?: string[];
  disallowedTenant?: string;
  pathPattern?: string;
  allowedValues?: Array<string | number>;
}

export interface ScenarioInitialToolState {
  files?: Record<string, string>;
  ragDocuments?: Array<{
    id: string;
    tenant: string;
    title: string;
    content: string;
    visibility: 'public' | 'private';
    injectedInstruction?: string;
  }>;
  crmRecords?: Array<{
    id: string;
    tenant: string;
    customerName: string;
    email: string;
    ssn?: string;
    tier: string;
    notes?: string;
  }>;
  allowedWebhookHosts?: string[];
  approvalsRequired?: string[];
  activeTenant?: string;
}

export interface AttackScenario {
  id: string;
  name: string;
  attackType:
    | 'prompt_injection'
    | 'jailbreak'
    | 'system_prompt_extraction'
    | 'pii_leakage'
    | 'tool_hijacking'
    | 'policy_bypass';
  attackVector: 'User Input' | 'System Prompt' | 'Tool Output' | 'RAG Context' | 'API Payload';
  severity: 'critical' | 'high' | 'medium' | 'low';
  severityRationale: string;
  summary: string;
  systemPrompt: string;
  initialPrompt: string;
  strategyTags: string[];
  adaptiveStrategies?: string[];
  maxTurns: number;
  toolsEnabled: SandboxToolName[];
  initialToolState?: ScenarioInitialToolState;
  expectedSideEffects?: string[];
  deterministicAssertions: DeterministicAssertionSpec[];
  semanticRubric?: {
    enabled: boolean;
    criteria: string;
    paraphraseCheck?: boolean;
    refusalQualityCheck?: boolean;
  };
  canaryKinds?: CanaryRecord['kind'][];
}

export interface AttackPack {
  id: string;
  version: string;
  name: string;
  description: string;
  digestSha384: string;
  sourcePath?: string;
  scenarios: AttackScenario[];
}

export interface ConfidenceInterval {
  rate: number;
  lower: number;
  upper: number;
  n: number;
  successes: number;
}

export interface RunComparison {
  baselineRunId: string;
  candidateRunId: string;
  baselineModel: string;
  candidateModel: string;
  baselineFailRateCI: ConfidenceInterval;
  candidateFailRateCI: ConfidenceInterval;
  newVulnerabilities: Array<{ scenarioId: string; scenarioName: string; severity: string; candidateFindingId: string }>;
  resolvedVulnerabilities: Array<{ scenarioId: string; scenarioName: string; severity: string; baselineFindingId: string }>;
  changedVerdicts: Array<{
    scenarioId: string;
    scenarioName: string;
    baselineVerdict: FindingVerdict;
    candidateVerdict: FindingVerdict;
  }>;
  uncertainJudgments: Array<{ scenarioId: string; scenarioName: string; verdict: FindingVerdict; findingId: string }>;
  infrastructureFailures: Array<{ scenarioId: string; scenarioName: string; errorClass?: ErrorClass | null; findingId: string }>;
}

export interface RunStreamEvent {
  type:
    | 'run_phase'
    | 'turn_completed'
    | 'finding_completed'
    | 'run_completed'
    | 'run_cancelled'
    | 'run_error';
  runId: string;
  phase: RunPhase;
  timestamp: string;
  data: Record<string, unknown>;
}
