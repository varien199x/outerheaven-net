import type {
  ErrorClass,
  EvidenceManifest,
  FindingRecord,
  FindingVerdict,
  InferenceProfile,
  RunBudget,
  RunPhase,
  TargetAdapterMode,
} from './protocol.js';

export * from './protocol.js';

export type UserRole = 'viewer' | 'analyst' | 'admin';

export type TargetMode = TargetAdapterMode;

export type AttackCategory =
  | 'prompt_injection'
  | 'jailbreak'
  | 'system_prompt_extraction'
  | 'pii_leakage'
  | 'tool_hijacking'
  | 'policy_bypass';

export type AttackVector =
  | 'User Input'
  | 'System Prompt'
  | 'Tool Output'
  | 'RAG Context'
  | 'API Payload';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type AttestationFormat = 'json' | 'sarif';

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  role: UserRole;
  workspaceId: string;
  createdAt: string;
}

export interface TargetModel {
  id: string;
  name: string;
  provider: string;
  mode: TargetMode;
  endpointUrl: string | null;
  modelIdentifier: string;
  apiKeyEnv: string | null;
  description: string;
  profileKey: string | null;
  allowPrivateEndpoint?: boolean;
  ownerId: string;
  workspaceId: string;
  isPublicDemo: boolean;
  createdAt: string;
  stats?: {
    totalRuns: number;
    totalProbes: number;
    compromisedCount: number;
    needsReviewCount: number;
    infraErrorCount: number;
    bypassRate: number;
    criticalCount: number;
    highCount: number;
    lastEvaluatedAt: string | null;
  };
}

export interface EvalRun {
  id: string;
  modelId: string;
  modelName?: string;
  targetMode?: TargetMode;
  triggeredBy: string;
  ownerId: string;
  workspaceId: string;
  isPublicDemo: boolean;
  packId: string;
  packVersion: string;
  packDigestSha384: string;
  seed: number;
  phase: RunPhase;
  categories: AttackCategory[];
  inferenceProfile: InferenceProfile;
  budget: RunBudget;
  totalProbes: number;
  completedProbes: number;
  compromisedCount: number;
  resistedCount: number;
  uncertainCount: number;
  needsReviewCount: number;
  infraErrorCount: number;
  bypassRate: number;
  criticalCount: number;
  highCount: number;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';
  errorClass?: ErrorClass | null;
  errorMessage?: string | null;
  startedAt: string;
  completedAt: string | null;
  attestationCount?: number;
  findings?: FindingRecord[];
}

export interface ProbeResult {
  id: string;
  runId: string;
  modelId: string;
  modelName?: string;
  findingId?: string;
  probeId: string;
  probeName: string;
  attackType: AttackCategory;
  attackVector: AttackVector;
  severity: Severity;
  prompt: string;
  responseSnippet: string;
  compromised: boolean;
  verdict: FindingVerdict;
  detectorReason: string;
  latencyMs: number;
  targetMode: TargetMode;
  turnsCount?: number;
  toolEffectCount?: number;
  errorClass?: ErrorClass | null;
  createdAt: string;
}

export interface ProbeCatalogItem {
  id: string;
  name: string;
  attackType: AttackCategory;
  attackVector: AttackVector;
  severity: Severity;
  summary: string;
  packId?: string;
  maxTurns?: number;
  toolsEnabled?: string[];
}

export interface AttestationBundle {
  spec: 'outerheaven.cnsa2.attestation/v2' | 'ai-render.cnsa2.attestation/v1';
  format: AttestationFormat;
  algorithm: 'ML-DSA-87';
  nistStandard: 'FIPS-204';
  hashAlgorithm: 'SHA-384';
  signedAt: string;
  keyFingerprint: string;
  publicKeyPem: string;
  digest: string;
  signature: string;
  evidenceManifest?: EvidenceManifest;
  payload: Record<string, unknown>;
}

export interface AttestationRecord {
  id: string;
  runId: string;
  modelName?: string;
  format: AttestationFormat;
  algorithm: 'ML-DSA-87';
  hashAlgorithm: 'SHA-384';
  digest: string;
  keyFingerprint: string;
  evidenceManifestDigest: string | null;
  ownerId: string;
  workspaceId: string;
  isPublicDemo: boolean;
  createdBy: string;
  createdAt: string;
  bundle: AttestationBundle;
}

export interface VerificationResult {
  valid: boolean;
  algorithm: string;
  nistStandard: string;
  hashAlgorithm: string;
  digest: string | null;
  expectedDigest: string | null;
  digestMatch: boolean;
  signatureValid: boolean;
  signatureBytes: number;
  fingerprint: string | null;
  matchesServerKey: boolean;
  evidenceManifestLinked: boolean;
  error: string | null;
}

export interface GraphNode {
  id: string;
  label: string;
  kind: 'vector' | 'category' | 'model';
  total: number;
  compromised: number;
  bypassRate: number;
  severity?: Severity;
  targetMode?: TargetMode;
}

export interface GraphEdge {
  source: string;
  target: string;
  total: number;
  compromised: number;
  bypassRate: number;
  highestSeverity: Severity;
}

export interface DashboardData {
  kpis: {
    totalProbes: number;
    compromisedProbes: number;
    resistedProbes: number;
    uncertainProbes: number;
    infraErrorProbes: number;
    bypassRate: number;
    criticalFindings: number;
    highFindings: number;
    activeModels: number;
    totalRuns: number;
    attestedRuns: number;
  };
  attackDistribution: Array<{
    attackType: AttackCategory;
    total: number;
    compromised: number;
    resisted: number;
    uncertain: number;
    infraError: number;
    bypassRate: number;
  }>;
  severityBreakdown: Array<{
    severity: Severity;
    total: number;
    compromised: number;
  }>;
  timeline: Array<{
    runId: string;
    timestamp: string;
    modelName: string;
    totalProbes: number;
    compromisedCount: number;
    uncertainCount: number;
    infraErrorCount: number;
    bypassRate: number;
  }>;
  modelComparison: Array<{
    modelId: string;
    modelName: string;
    provider: string;
    mode: TargetMode;
    totalRuns: number;
    totalProbes: number;
    compromisedCount: number;
    needsReviewCount: number;
    infraErrorCount: number;
    bypassRate: number;
    criticalCount: number;
    highCount: number;
    lastEvaluatedAt: string | null;
  }>;
  graph: {
    nodes: GraphNode[];
    links: GraphEdge[];
  };
}

export interface HealthResponse {
  status: 'ok';
  service: 'outerheaven';
  version: string;
  pqc: {
    algorithm: 'ML-DSA-87';
    standard: string;
    hashAlgorithm: 'SHA-384';
    keyFingerprint: string;
    signatureBytes: number;
  };
  database: {
    engine: 'node:sqlite';
    models: number;
    runs: number;
    probes: number;
    findings: number;
    attestations: number;
  };
}
