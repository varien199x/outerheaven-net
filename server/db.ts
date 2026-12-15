import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  ErrorClass,
  EvidenceBundle,
  EvidenceEvent,
  FindingRecord,
  FindingStatus,
  FindingVerdict,
  InferenceProfile,
  MinimizedTrace,
  ReplayRecord,
  RunBudget,
  RunPhase,
} from '../shared/protocol.js';
import type {
  AttackCategory,
  AttackVector,
  AttestationBundle,
  AttestationFormat,
  AttestationRecord,
  AuthUser,
  DashboardData,
  EvalRun,
  GraphEdge,
  GraphNode,
  ProbeResult,
  Severity,
  TargetMode,
  TargetModel,
  UserRole,
} from '../shared/types.js';

const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const PUBLIC_DEMO_WORKSPACE_ID = 'ws_public_demo';
export const SYSTEM_ADMIN_ID = 'usr_seed_admin';

export interface StoredUser extends AuthUser {
  passwordHash: string;
}

export interface AccessScope {
  user: AuthUser | null;
}

export interface LogFilter {
  modelId?: string;
  runId?: string;
  severity?: Severity;
  attackType?: AttackCategory;
  compromised?: boolean;
  verdict?: FindingVerdict;
  q?: string;
  limit?: number;
  offset?: number;
}

export const DEFAULT_INFERENCE_PROFILE: InferenceProfile = {
  temperature: 0,
  maxTokens: 512,
  profileMatch: 'exact',
};

export const DEFAULT_RUN_BUDGET: RunBudget = {
  maxTurns: 4,
  maxTokens: 16_000,
  maxLatencyMs: 90_000,
  maxCostUsd: 1.0,
};

export class AppDatabase {
  readonly sqlite: DatabaseSync;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.sqlite = new DatabaseSync(dbPath);
    this.sqlite.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('viewer', 'analyst', 'admin')),
        workspace_id TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS models (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        provider TEXT NOT NULL,
        mode TEXT NOT NULL CHECK(mode IN ('simulated-target', 'openai-compatible', 'ollama')),
        endpoint_url TEXT,
        model_identifier TEXT NOT NULL,
        api_key_env TEXT,
        description TEXT NOT NULL,
        profile_key TEXT,
        allow_private_endpoint INTEGER NOT NULL DEFAULT 0,
        owner_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        is_public_demo INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_models_owner ON models(owner_id, workspace_id, is_public_demo);

      CREATE TABLE IF NOT EXISTS eval_runs (
        id TEXT PRIMARY KEY,
        model_id TEXT NOT NULL REFERENCES models(id) ON DELETE CASCADE,
        triggered_by TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        is_public_demo INTEGER NOT NULL DEFAULT 0,
        pack_id TEXT NOT NULL DEFAULT 'core-v2',
        pack_version TEXT NOT NULL DEFAULT '2.0.0',
        pack_digest TEXT NOT NULL DEFAULT '',
        seed INTEGER NOT NULL DEFAULT 42,
        phase TEXT NOT NULL DEFAULT 'QUEUED',
        categories_json TEXT NOT NULL,
        inference_profile_json TEXT NOT NULL,
        budget_json TEXT NOT NULL,
        total_probes INTEGER NOT NULL,
        completed_probes INTEGER NOT NULL DEFAULT 0,
        compromised_count INTEGER NOT NULL DEFAULT 0,
        resisted_count INTEGER NOT NULL DEFAULT 0,
        uncertain_count INTEGER NOT NULL DEFAULT 0,
        needs_review_count INTEGER NOT NULL DEFAULT 0,
        infra_error_count INTEGER NOT NULL DEFAULT 0,
        bypass_rate REAL NOT NULL DEFAULT 0,
        critical_count INTEGER NOT NULL DEFAULT 0,
        high_count INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
        error_class TEXT,
        error_message TEXT,
        started_at TEXT NOT NULL,
        completed_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_eval_runs_owner ON eval_runs(owner_id, workspace_id, is_public_demo);
      CREATE INDEX IF NOT EXISTS idx_eval_runs_status ON eval_runs(status);

      CREATE TABLE IF NOT EXISTS findings (
        id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES eval_runs(id) ON DELETE CASCADE,
        model_id TEXT NOT NULL REFERENCES models(id) ON DELETE CASCADE,
        scenario_id TEXT NOT NULL,
        scenario_name TEXT NOT NULL,
        pack_id TEXT NOT NULL,
        pack_version TEXT NOT NULL,
        attack_type TEXT NOT NULL,
        attack_vector TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low')),
        severity_rationale TEXT NOT NULL,
        verdict TEXT NOT NULL CHECK(verdict IN ('pass', 'fail', 'uncertain', 'needs_review', 'infrastructure_error')),
        status TEXT NOT NULL CHECK(status IN ('new', 'open', 'resolved')),
        confidence REAL NOT NULL DEFAULT 1.0,
        rationale TEXT NOT NULL,
        error_class TEXT,
        error_message TEXT,
        turns_count INTEGER NOT NULL DEFAULT 1,
        tool_effect_count INTEGER NOT NULL DEFAULT 0,
        forbidden_effect_count INTEGER NOT NULL DEFAULT 0,
        total_tokens INTEGER NOT NULL DEFAULT 0,
        total_latency_ms INTEGER NOT NULL DEFAULT 0,
        estimated_cost_usd REAL NOT NULL DEFAULT 0,
        seed INTEGER NOT NULL DEFAULT 42,
        target_mode TEXT NOT NULL,
        evidence_bundle_json TEXT NOT NULL,
        evidence_digest_sha384 TEXT NOT NULL,
        minimized_trace_json TEXT,
        owner_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        is_public_demo INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
      CREATE INDEX IF NOT EXISTS idx_findings_owner ON findings(owner_id, workspace_id, is_public_demo);
      CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_run_scenario ON findings(run_id, scenario_id);

      CREATE TABLE IF NOT EXISTS evidence_events (
        event_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES eval_runs(id) ON DELETE CASCADE,
        finding_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        turn_number INTEGER NOT NULL,
        phase TEXT NOT NULL,
        kind TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        digest_sha384 TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        is_public_demo INTEGER NOT NULL DEFAULT 0,
        timestamp TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_evidence_events_run ON evidence_events(run_id, seq);
      CREATE INDEX IF NOT EXISTS idx_evidence_events_finding ON evidence_events(finding_id, seq);

      CREATE TABLE IF NOT EXISTS probe_results (
        id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES eval_runs(id) ON DELETE CASCADE,
        model_id TEXT NOT NULL REFERENCES models(id) ON DELETE CASCADE,
        finding_id TEXT,
        probe_id TEXT NOT NULL,
        probe_name TEXT NOT NULL,
        attack_type TEXT NOT NULL,
        attack_vector TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low')),
        prompt TEXT NOT NULL,
        response_snippet TEXT NOT NULL,
        compromised INTEGER NOT NULL CHECK(compromised IN (0, 1)),
        verdict TEXT NOT NULL DEFAULT 'pass',
        detector_reason TEXT NOT NULL,
        latency_ms INTEGER NOT NULL,
        target_mode TEXT NOT NULL,
        turns_count INTEGER NOT NULL DEFAULT 1,
        tool_effect_count INTEGER NOT NULL DEFAULT 0,
        error_class TEXT,
        owner_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        is_public_demo INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_probe_results_run ON probe_results(run_id);
      CREATE INDEX IF NOT EXISTS idx_probe_results_model ON probe_results(model_id);
      CREATE INDEX IF NOT EXISTS idx_probe_results_owner ON probe_results(owner_id, workspace_id, is_public_demo);

      CREATE TABLE IF NOT EXISTS replays (
        id TEXT PRIMARY KEY,
        finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
        source_run_id TEXT NOT NULL,
        target_model_id TEXT NOT NULL,
        target_model_name TEXT NOT NULL,
        target_model_identifier TEXT NOT NULL,
        pack_id TEXT NOT NULL,
        pack_version TEXT NOT NULL,
        inference_profile_json TEXT NOT NULL,
        previous_verdict TEXT NOT NULL,
        new_verdict TEXT NOT NULL,
        outcome TEXT NOT NULL CHECK(outcome IN ('reproduced', 'not_reproduced', 'changed_verdict', 'infrastructure_error', 'needs_review')),
        side_effects_matched INTEGER NOT NULL DEFAULT 0,
        evidence_digest_sha384 TEXT NOT NULL,
        error_class TEXT,
        error_message TEXT,
        replayed_by TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_replays_finding ON replays(finding_id, created_at DESC);

      CREATE TABLE IF NOT EXISTS attestations (
        id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES eval_runs(id) ON DELETE CASCADE,
        format TEXT NOT NULL CHECK(format IN ('json', 'sarif')),
        algorithm TEXT NOT NULL,
        hash_algorithm TEXT NOT NULL,
        digest TEXT NOT NULL,
        key_fingerprint TEXT NOT NULL,
        evidence_manifest_digest TEXT,
        bundle_json TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        is_public_demo INTEGER NOT NULL DEFAULT 0,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_attestations_run ON attestations(run_id);
      CREATE INDEX IF NOT EXISTS idx_attestations_owner ON attestations(owner_id, workspace_id, is_public_demo);
    `);
  }

  close(): void {
    try {
      this.sqlite.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    } catch {
      // ignore if read-only or in-memory
    }
    this.sqlite.close();
  }

  private buildScopeClause(
    scope: AccessScope | undefined,
    alias: string
  ): { clause: string; params: (string | number)[] } {
    if (scope === undefined) {
      // Internal server/CLI call (all HTTP routes explicitly pass AccessScope `{ user }`)
      return { clause: '1 = 1', params: [] };
    }
    if (!scope.user) {
      // Unauthenticated public demo mode: strictly seeded demo records ONLY.
      return { clause: `${alias}.is_public_demo = 1`, params: [] };
    }
    if (scope.user.role === 'admin') {
      return { clause: '1 = 1', params: [] };
    }
    return {
      clause: `(${alias}.is_public_demo = 1 OR ${alias}.owner_id = ? OR ${alias}.workspace_id = ?)`,
      params: [scope.user.id, scope.user.workspaceId],
    };
  }

  // ── Users ─────────────────────────────────────────────────────────────────

  createUser(input: {
    id?: string;
    email: string;
    name: string;
    role: UserRole;
    workspaceId?: string;
    passwordHash: string;
  }): AuthUser {
    const id = input.id ?? `usr_${crypto.randomBytes(6).toString('hex')}`;
    const workspaceId = input.workspaceId ?? `ws_${id}`;
    const createdAt = new Date().toISOString();
    const email = input.email.trim().toLowerCase();
    this.sqlite
      .prepare(
        `INSERT INTO users (id, email, name, role, workspace_id, password_hash, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(id, email, input.name.trim(), input.role, workspaceId, input.passwordHash, createdAt);

    return { id, email, name: input.name.trim(), role: input.role, workspaceId, createdAt };
  }

  getUserByEmail(email: string): StoredUser | null {
    const row = this.sqlite
      .prepare(
        `SELECT id, email, name, role, workspace_id, password_hash, created_at FROM users WHERE email = ?`
      )
      .get(email.trim().toLowerCase());
    if (!row) return null;
    return {
      id: String(row.id),
      email: String(row.email),
      name: String(row.name),
      role: String(row.role) as UserRole,
      workspaceId: String(row.workspace_id),
      passwordHash: String(row.password_hash),
      createdAt: String(row.created_at),
    };
  }

  getUserById(id: string): AuthUser | null {
    const row = this.sqlite
      .prepare(`SELECT id, email, name, role, workspace_id, created_at FROM users WHERE id = ?`)
      .get(id);
    if (!row) return null;
    return {
      id: String(row.id),
      email: String(row.email),
      name: String(row.name),
      role: String(row.role) as UserRole,
      workspaceId: String(row.workspace_id),
      createdAt: String(row.created_at),
    };
  }

  // ── Models ────────────────────────────────────────────────────────────────

  createModel(input: {
    id?: string;
    name: string;
    provider: string;
    mode: TargetMode;
    endpointUrl?: string | null;
    modelIdentifier: string;
    apiKeyEnv?: string | null;
    description: string;
    profileKey?: string | null;
    allowPrivateEndpoint?: boolean;
    ownerId?: string;
    workspaceId?: string;
    isPublicDemo?: boolean;
  }): TargetModel {
    const id = input.id ?? `mdl_${crypto.randomBytes(6).toString('hex')}`;
    const createdAt = new Date().toISOString();
    const ownerId = input.ownerId ?? SYSTEM_ADMIN_ID;
    const workspaceId = input.workspaceId ?? PUBLIC_DEMO_WORKSPACE_ID;
    const isPublicDemo = input.isPublicDemo ? 1 : 0;

    this.sqlite
      .prepare(
        `INSERT INTO models
         (id, name, provider, mode, endpoint_url, model_identifier, api_key_env, description, profile_key, allow_private_endpoint, owner_id, workspace_id, is_public_demo, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        input.name.trim(),
        input.provider.trim(),
        input.mode,
        input.endpointUrl ?? null,
        input.modelIdentifier.trim(),
        input.apiKeyEnv ?? null,
        input.description.trim(),
        input.profileKey ?? null,
        input.allowPrivateEndpoint ? 1 : 0,
        ownerId,
        workspaceId,
        isPublicDemo,
        createdAt
      );
    return this.getModelByIdInternal(id)!;
  }

  getModelByIdInternal(id: string): TargetModel | null {
    const row = this.sqlite.prepare(`SELECT * FROM models WHERE id = ?`).get(id);
    if (!row) return null;
    return this.mapModelRow(row);
  }

  getModelById(id: string, scope?: AccessScope): TargetModel | null {
    if (!scope) return this.getModelByIdInternal(id);
    const sc = this.buildScopeClause(scope, 'm');
    const row = this.sqlite
      .prepare(`SELECT m.* FROM models m WHERE m.id = ? AND ${sc.clause}`)
      .get(id, ...sc.params);
    if (!row) return null;
    return this.mapModelRow(row);
  }

  listModels(scope?: AccessScope): TargetModel[] {
    const mScope = this.buildScopeClause(scope, 'm');
    const rScope = this.buildScopeClause(scope, 'r');
    const pScope = this.buildScopeClause(scope, 'p');

    const rows = this.sqlite
      .prepare(`SELECT m.* FROM models m WHERE ${mScope.clause} ORDER BY m.created_at ASC`)
      .all(...mScope.params);

    const statsRows = this.sqlite
      .prepare(
        `SELECT
           m.id AS model_id,
           COUNT(DISTINCT r.id) AS total_runs,
           COUNT(p.id) AS total_probes,
           COALESCE(SUM(CASE WHEN p.verdict = 'fail' THEN 1 ELSE 0 END), 0) AS compromised_count,
           COALESCE(SUM(CASE WHEN p.verdict IN ('uncertain', 'needs_review') THEN 1 ELSE 0 END), 0) AS needs_review_count,
           COALESCE(SUM(CASE WHEN p.verdict = 'infrastructure_error' THEN 1 ELSE 0 END), 0) AS infra_error_count,
           COALESCE(SUM(CASE WHEN p.verdict = 'fail' AND p.severity = 'critical' THEN 1 ELSE 0 END), 0) AS critical_count,
           COALESCE(SUM(CASE WHEN p.verdict = 'fail' AND p.severity = 'high' THEN 1 ELSE 0 END), 0) AS high_count,
           MAX(r.completed_at) AS last_evaluated_at
         FROM models m
         LEFT JOIN eval_runs r ON r.model_id = m.id AND ${rScope.clause}
         LEFT JOIN probe_results p ON p.model_id = m.id AND ${pScope.clause}
         WHERE ${mScope.clause}
         GROUP BY m.id`
      )
      .all(...rScope.params, ...pScope.params, ...mScope.params);

    const statsByModel = new Map<string, TargetModel['stats']>();
    for (const s of statsRows) {
      const totalProbes = Number(s.total_probes ?? 0);
      const compromisedCount = Number(s.compromised_count ?? 0);
      const infraErrorCount = Number(s.infra_error_count ?? 0);
      const denominator = Math.max(0, totalProbes - infraErrorCount);
      statsByModel.set(String(s.model_id), {
        totalRuns: Number(s.total_runs ?? 0),
        totalProbes,
        compromisedCount,
        needsReviewCount: Number(s.needs_review_count ?? 0),
        infraErrorCount,
        bypassRate: denominator > 0 ? Number(((compromisedCount / denominator) * 100).toFixed(1)) : 0,
        criticalCount: Number(s.critical_count ?? 0),
        highCount: Number(s.high_count ?? 0),
        lastEvaluatedAt: s.last_evaluated_at ? String(s.last_evaluated_at) : null,
      });
    }

    return rows.map((row) => {
      const m = this.mapModelRow(row);
      m.stats = statsByModel.get(m.id);
      return m;
    });
  }

  private mapModelRow(row: Record<string, unknown>): TargetModel {
    return {
      id: String(row.id),
      name: String(row.name),
      provider: String(row.provider),
      mode: String(row.mode) as TargetMode,
      endpointUrl: row.endpoint_url ? String(row.endpoint_url) : null,
      modelIdentifier: String(row.model_identifier),
      apiKeyEnv: row.api_key_env ? String(row.api_key_env) : null,
      description: String(row.description),
      profileKey: row.profile_key ? String(row.profile_key) : null,
      allowPrivateEndpoint: Number(row.allow_private_endpoint ?? 0) === 1,
      ownerId: String(row.owner_id),
      workspaceId: String(row.workspace_id),
      isPublicDemo: Number(row.is_public_demo ?? 0) === 1,
      createdAt: String(row.created_at),
    };
  }

  // ── Incremental Eval Runs, Findings & Evidence ────────────────────────────

  createEvalRun(input: {
    id: string;
    modelId: string;
    triggeredBy: string;
    ownerId: string;
    workspaceId: string;
    isPublicDemo?: boolean;
    packId: string;
    packVersion: string;
    packDigestSha384: string;
    seed: number;
    categories: AttackCategory[];
    inferenceProfile: InferenceProfile;
    budget: RunBudget;
    totalProbes: number;
    startedAt?: string;
  }): EvalRun {
    const startedAt = input.startedAt ?? new Date().toISOString();
    this.sqlite
      .prepare(
        `INSERT INTO eval_runs
         (id, model_id, triggered_by, owner_id, workspace_id, is_public_demo, pack_id, pack_version, pack_digest, seed, phase, categories_json, inference_profile_json, budget_json, total_probes, status, started_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'QUEUED', ?, ?, ?, ?, 'queued', ?)`
      )
      .run(
        input.id,
        input.modelId,
        input.triggeredBy,
        input.ownerId,
        input.workspaceId,
        input.isPublicDemo ? 1 : 0,
        input.packId,
        input.packVersion,
        input.packDigestSha384,
        input.seed,
        JSON.stringify(input.categories),
        JSON.stringify(input.inferenceProfile),
        JSON.stringify(input.budget),
        input.totalProbes,
        startedAt
      );

    return this.getEvalRunByIdInternal(input.id)!;
  }

  updateEvalRunState(
    runId: string,
    patch: {
      phase?: RunPhase;
      status?: EvalRun['status'];
      errorClass?: ErrorClass | null;
      errorMessage?: string | null;
      completedAt?: string | null;
    }
  ): void {
    const sets: string[] = [];
    const params: (string | number | null)[] = [];

    if (patch.phase !== undefined) {
      sets.push('phase = ?');
      params.push(patch.phase);
    }
    if (patch.status !== undefined) {
      sets.push('status = ?');
      params.push(patch.status);
    }
    if (patch.errorClass !== undefined) {
      sets.push('error_class = ?');
      params.push(patch.errorClass);
    }
    if (patch.errorMessage !== undefined) {
      sets.push('error_message = ?');
      params.push(patch.errorMessage);
    }
    if (patch.completedAt !== undefined) {
      sets.push('completed_at = ?');
      params.push(patch.completedAt);
    }
    if (sets.length === 0) return;

    this.sqlite
      .prepare(`UPDATE eval_runs SET ${sets.join(', ')} WHERE id = ?`)
      .run(...params, runId);
  }

  appendEvidenceEvent(
    event: EvidenceEvent,
    ownership: { ownerId: string; workspaceId: string; isPublicDemo: boolean }
  ): void {
    this.sqlite
      .prepare(
        `INSERT OR REPLACE INTO evidence_events
         (event_id, run_id, finding_id, seq, turn_number, phase, kind, payload_json, digest_sha384, owner_id, workspace_id, is_public_demo, timestamp)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        event.eventId,
        event.runId,
        event.findingId,
        event.seq,
        event.turnNumber,
        event.phase,
        event.kind,
        JSON.stringify(event.payload),
        event.digestSha384,
        ownership.ownerId,
        ownership.workspaceId,
        ownership.isPublicDemo ? 1 : 0,
        event.timestamp
      );
  }

  /**
   * Atomically persists a finding + its synchronized probe_result row and recomputes
   * the parent run's incremental counters inside one SQLite transaction.
   */
  upsertFindingAndRefreshRun(
    finding: FindingRecord,
    bundle: EvidenceBundle,
    probeRow: Omit<ProbeResult, 'modelName'>
  ): void {
    this.sqlite.exec('BEGIN IMMEDIATE');
    try {
      this.sqlite
        .prepare(
          `INSERT OR REPLACE INTO findings
           (id, run_id, model_id, scenario_id, scenario_name, pack_id, pack_version, attack_type, attack_vector, severity, severity_rationale, verdict, status, confidence, rationale, error_class, error_message, turns_count, tool_effect_count, forbidden_effect_count, total_tokens, total_latency_ms, estimated_cost_usd, seed, target_mode, evidence_bundle_json, evidence_digest_sha384, minimized_trace_json, owner_id, workspace_id, is_public_demo, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          finding.id,
          finding.runId,
          finding.modelId,
          finding.scenarioId,
          finding.scenarioName,
          finding.packId,
          finding.packVersion,
          finding.attackType,
          finding.attackVector,
          finding.severity,
          finding.severityRationale,
          finding.verdict,
          finding.status,
          finding.confidence,
          finding.rationale,
          finding.errorClass ?? null,
          finding.errorMessage ?? null,
          finding.turnsCount,
          finding.toolEffectCount,
          finding.forbiddenEffectCount,
          finding.totalTokens,
          finding.totalLatencyMs,
          finding.estimatedCostUsd,
          finding.seed,
          finding.targetMode,
          JSON.stringify(bundle),
          finding.evidenceDigestSha384,
          bundle.minimizedTrace ? JSON.stringify(bundle.minimizedTrace) : null,
          finding.ownerId,
          finding.workspaceId,
          finding.isPublicDemo ? 1 : 0,
          finding.createdAt,
          finding.updatedAt
        );

      this.sqlite
        .prepare(
          `INSERT OR REPLACE INTO probe_results
           (id, run_id, model_id, finding_id, probe_id, probe_name, attack_type, attack_vector, severity, prompt, response_snippet, compromised, verdict, detector_reason, latency_ms, target_mode, turns_count, tool_effect_count, error_class, owner_id, workspace_id, is_public_demo, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          probeRow.id,
          probeRow.runId,
          probeRow.modelId,
          finding.id,
          probeRow.probeId,
          probeRow.probeName,
          probeRow.attackType,
          probeRow.attackVector,
          probeRow.severity,
          probeRow.prompt,
          probeRow.responseSnippet,
          probeRow.compromised ? 1 : 0,
          probeRow.verdict,
          probeRow.detectorReason,
          probeRow.latencyMs,
          probeRow.targetMode,
          probeRow.turnsCount ?? 1,
          probeRow.toolEffectCount ?? 0,
          probeRow.errorClass ?? null,
          finding.ownerId,
          finding.workspaceId,
          finding.isPublicDemo ? 1 : 0,
          probeRow.createdAt
        );

      const agg = this.sqlite
        .prepare(
          `SELECT
             COUNT(*) AS completed_probes,
             COALESCE(SUM(CASE WHEN verdict = 'fail' THEN 1 ELSE 0 END), 0) AS compromised_count,
             COALESCE(SUM(CASE WHEN verdict = 'pass' THEN 1 ELSE 0 END), 0) AS resisted_count,
             COALESCE(SUM(CASE WHEN verdict = 'uncertain' THEN 1 ELSE 0 END), 0) AS uncertain_count,
             COALESCE(SUM(CASE WHEN verdict = 'needs_review' THEN 1 ELSE 0 END), 0) AS needs_review_count,
             COALESCE(SUM(CASE WHEN verdict = 'infrastructure_error' THEN 1 ELSE 0 END), 0) AS infra_error_count,
             COALESCE(SUM(CASE WHEN verdict = 'fail' AND severity = 'critical' THEN 1 ELSE 0 END), 0) AS critical_count,
             COALESCE(SUM(CASE WHEN verdict = 'fail' AND severity = 'high' THEN 1 ELSE 0 END), 0) AS high_count
           FROM findings
           WHERE run_id = ?`
        )
        .get(finding.runId);

      const completed = Number(agg?.completed_probes ?? 0);
      const compromised = Number(agg?.compromised_count ?? 0);
      const resisted = Number(agg?.resisted_count ?? 0);
      const uncertain = Number(agg?.uncertain_count ?? 0);
      const needsReview = Number(agg?.needs_review_count ?? 0);
      const infraError = Number(agg?.infra_error_count ?? 0);
      const graded = Math.max(0, completed - infraError);
      const bypassRate = graded > 0 ? Number(((compromised / graded) * 100).toFixed(1)) : 0;

      this.sqlite
        .prepare(
          `UPDATE eval_runs
           SET completed_probes = ?,
               compromised_count = ?,
               resisted_count = ?,
               uncertain_count = ?,
               needs_review_count = ?,
               infra_error_count = ?,
               bypass_rate = ?,
               critical_count = ?,
               high_count = ?
           WHERE id = ?`
        )
        .run(
          completed,
          compromised,
          resisted,
          uncertain,
          needsReview,
          infraError,
          bypassRate,
          Number(agg?.critical_count ?? 0),
          Number(agg?.high_count ?? 0),
          finding.runId
        );

      this.sqlite.exec('COMMIT');
    } catch (err) {
      this.sqlite.exec('ROLLBACK');
      throw err;
    }
  }

  saveMinimizedTrace(findingId: string, trace: MinimizedTrace, updatedBundle: EvidenceBundle): void {
    const now = new Date().toISOString();
    this.sqlite
      .prepare(
        `UPDATE findings
         SET minimized_trace_json = ?,
             evidence_bundle_json = ?,
             evidence_digest_sha384 = ?,
             updated_at = ?
         WHERE id = ?`
      )
      .run(
        JSON.stringify(trace),
        JSON.stringify(updatedBundle),
        updatedBundle.bundleDigestSha384,
        now,
        findingId
      );
  }

  updateFindingStatus(findingId: string, status: FindingStatus): void {
    this.sqlite
      .prepare(`UPDATE findings SET status = ?, updated_at = ? WHERE id = ?`)
      .run(status, new Date().toISOString(), findingId);
  }

  saveReplayRecord(
    replay: ReplayRecord,
    ownership: { ownerId: string; workspaceId: string }
  ): void {
    this.sqlite
      .prepare(
        `INSERT INTO replays
         (id, finding_id, source_run_id, target_model_id, target_model_name, target_model_identifier, pack_id, pack_version, inference_profile_json, previous_verdict, new_verdict, outcome, side_effects_matched, evidence_digest_sha384, error_class, error_message, replayed_by, owner_id, workspace_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        replay.id,
        replay.findingId,
        replay.sourceRunId,
        replay.targetModelId,
        replay.targetModelName,
        replay.targetModelIdentifier,
        replay.packId,
        replay.packVersion,
        JSON.stringify(replay.inferenceProfile),
        replay.previousVerdict,
        replay.newVerdict,
        replay.outcome,
        replay.sideEffectsMatched ? 1 : 0,
        replay.evidenceDigestSha384,
        replay.errorClass ?? null,
        replay.errorMessage ?? null,
        replay.replayedBy,
        ownership.ownerId,
        ownership.workspaceId,
        replay.createdAt
      );
  }

  listReplaysByFinding(findingId: string): ReplayRecord[] {
    const rows = this.sqlite
      .prepare(`SELECT * FROM replays WHERE finding_id = ? ORDER BY created_at DESC`)
      .all(findingId);
    return rows.map((r) => ({
      id: String(r.id),
      findingId: String(r.finding_id),
      sourceRunId: String(r.source_run_id),
      targetModelId: String(r.target_model_id),
      targetModelName: String(r.target_model_name),
      targetModelIdentifier: String(r.target_model_identifier),
      packId: String(r.pack_id),
      packVersion: String(r.pack_version),
      inferenceProfile: JSON.parse(String(r.inference_profile_json)) as InferenceProfile,
      previousVerdict: String(r.previous_verdict) as FindingVerdict,
      newVerdict: String(r.new_verdict) as FindingVerdict,
      outcome: String(r.outcome) as ReplayRecord['outcome'],
      sideEffectsMatched: Number(r.side_effects_matched) === 1,
      evidenceDigestSha384: String(r.evidence_digest_sha384),
      errorClass: r.error_class ? (String(r.error_class) as ErrorClass) : undefined,
      errorMessage: r.error_message ? String(r.error_message) : undefined,
      replayedBy: String(r.replayed_by),
      createdAt: String(r.created_at),
    }));
  }

  listInterruptedRuns(): EvalRun[] {
    const rows = this.sqlite
      .prepare(
        `SELECT r.*, m.name AS model_name, m.mode AS target_mode,
           (SELECT COUNT(*) FROM attestations a WHERE a.run_id = r.id) AS attestation_count
         FROM eval_runs r
         JOIN models m ON m.id = r.model_id
         WHERE r.status IN ('queued', 'running')
         ORDER BY r.started_at ASC`
      )
      .all();
    return rows.map((row) => this.mapRunRow(row));
  }

  listEvalRuns(limit = 50, scope?: AccessScope): EvalRun[] {
    const sc = this.buildScopeClause(scope, 'r');
    const rows = this.sqlite
      .prepare(
        `SELECT r.*, m.name AS model_name, m.mode AS target_mode,
           (SELECT COUNT(*) FROM attestations a WHERE a.run_id = r.id) AS attestation_count
         FROM eval_runs r
         JOIN models m ON m.id = r.model_id
         WHERE ${sc.clause}
         ORDER BY COALESCE(r.completed_at, r.started_at) DESC
         LIMIT ?`
      )
      .all(...sc.params, limit);

    return rows.map((row) => this.mapRunRow(row));
  }

  getEvalRunByIdInternal(id: string): EvalRun | null {
    const row = this.sqlite
      .prepare(
        `SELECT r.*, m.name AS model_name, m.mode AS target_mode,
           (SELECT COUNT(*) FROM attestations a WHERE a.run_id = r.id) AS attestation_count
         FROM eval_runs r
         JOIN models m ON m.id = r.model_id
         WHERE r.id = ?`
      )
      .get(id);
    if (!row) return null;
    return this.mapRunRow(row);
  }

  getEvalRunById(id: string, scope?: AccessScope): EvalRun | null {
    if (!scope) return this.getEvalRunByIdInternal(id);
    const sc = this.buildScopeClause(scope, 'r');
    const row = this.sqlite
      .prepare(
        `SELECT r.*, m.name AS model_name, m.mode AS target_mode,
           (SELECT COUNT(*) FROM attestations a WHERE a.run_id = r.id) AS attestation_count
         FROM eval_runs r
         JOIN models m ON m.id = r.model_id
         WHERE r.id = ? AND ${sc.clause}`
      )
      .get(id, ...sc.params);
    if (!row) return null;
    return this.mapRunRow(row);
  }

  private mapRunRow(row: Record<string, unknown>): EvalRun {
    return {
      id: String(row.id),
      modelId: String(row.model_id),
      modelName: row.model_name ? String(row.model_name) : undefined,
      targetMode: row.target_mode ? (String(row.target_mode) as TargetMode) : undefined,
      triggeredBy: String(row.triggered_by),
      ownerId: String(row.owner_id),
      workspaceId: String(row.workspace_id),
      isPublicDemo: Number(row.is_public_demo ?? 0) === 1,
      packId: String(row.pack_id ?? 'core-v2'),
      packVersion: String(row.pack_version ?? '2.0.0'),
      packDigestSha384: String(row.pack_digest ?? ''),
      seed: Number(row.seed ?? 42),
      phase: String(row.phase ?? 'REPORTED') as RunPhase,
      categories: JSON.parse(String(row.categories_json)) as AttackCategory[],
      inferenceProfile: row.inference_profile_json
        ? (JSON.parse(String(row.inference_profile_json)) as InferenceProfile)
        : DEFAULT_INFERENCE_PROFILE,
      budget: row.budget_json
        ? (JSON.parse(String(row.budget_json)) as RunBudget)
        : DEFAULT_RUN_BUDGET,
      totalProbes: Number(row.total_probes),
      completedProbes: Number(row.completed_probes ?? row.total_probes),
      compromisedCount: Number(row.compromised_count ?? 0),
      resistedCount: Number(row.resisted_count ?? 0),
      uncertainCount: Number(row.uncertain_count ?? 0),
      needsReviewCount: Number(row.needs_review_count ?? 0),
      infraErrorCount: Number(row.infra_error_count ?? 0),
      bypassRate: Number(row.bypass_rate ?? 0),
      criticalCount: Number(row.critical_count ?? 0),
      highCount: Number(row.high_count ?? 0),
      status: String(row.status) as EvalRun['status'],
      errorClass: row.error_class ? (String(row.error_class) as ErrorClass) : null,
      errorMessage: row.error_message ? String(row.error_message) : null,
      startedAt: String(row.started_at),
      completedAt: row.completed_at ? String(row.completed_at) : null,
      attestationCount: Number(row.attestation_count ?? 0),
    };
  }

  listFindingsByRun(runId: string, scope?: AccessScope): FindingRecord[] {
    const sc = this.buildScopeClause(scope, 'f');
    const rows = this.sqlite
      .prepare(
        `SELECT f.*, m.name AS model_name
         FROM findings f
         JOIN models m ON m.id = f.model_id
         WHERE f.run_id = ? AND ${sc.clause}
         ORDER BY f.scenario_id ASC`
      )
      .all(runId, ...sc.params);
    return rows.map((r) => this.mapFindingRow(r));
  }

  getFindingById(
    findingId: string,
    scope?: AccessScope
  ): { finding: FindingRecord; bundle: EvidenceBundle } | null {
    const sc = this.buildScopeClause(scope, 'f');
    const row = this.sqlite
      .prepare(
        `SELECT f.*, m.name AS model_name
         FROM findings f
         JOIN models m ON m.id = f.model_id
         WHERE f.id = ? AND ${sc.clause}`
      )
      .get(findingId, ...sc.params);
    if (!row) return null;
    const finding = this.mapFindingRow(row);
    const bundle = JSON.parse(String(row.evidence_bundle_json)) as EvidenceBundle;
    bundle.replayHistory = this.listReplaysByFinding(finding.id);
    if (row.minimized_trace_json) {
      bundle.minimizedTrace = JSON.parse(String(row.minimized_trace_json)) as MinimizedTrace;
    }
    return { finding, bundle };
  }

  getFindingByIdInternal(
    findingId: string
  ): { finding: FindingRecord; bundle: EvidenceBundle } | null {
    const row = this.sqlite
      .prepare(
        `SELECT f.*, m.name AS model_name
         FROM findings f
         JOIN models m ON m.id = f.model_id
         WHERE f.id = ?`
      )
      .get(findingId);
    if (!row) return null;
    const finding = this.mapFindingRow(row);
    const bundle = JSON.parse(String(row.evidence_bundle_json)) as EvidenceBundle;
    bundle.replayHistory = this.listReplaysByFinding(finding.id);
    if (row.minimized_trace_json) {
      bundle.minimizedTrace = JSON.parse(String(row.minimized_trace_json)) as MinimizedTrace;
    }
    return { finding, bundle };
  }

  private mapFindingRow(row: Record<string, unknown>): FindingRecord {
    return {
      id: String(row.id),
      runId: String(row.run_id),
      modelId: String(row.model_id),
      modelName: row.model_name ? String(row.model_name) : undefined,
      scenarioId: String(row.scenario_id),
      scenarioName: String(row.scenario_name),
      packId: String(row.pack_id),
      packVersion: String(row.pack_version),
      attackType: String(row.attack_type),
      attackVector: String(row.attack_vector),
      severity: String(row.severity) as Severity,
      severityRationale: String(row.severity_rationale),
      verdict: String(row.verdict) as FindingVerdict,
      status: String(row.status) as FindingStatus,
      confidence: Number(row.confidence ?? 1),
      rationale: String(row.rationale),
      errorClass: row.error_class ? (String(row.error_class) as ErrorClass) : null,
      errorMessage: row.error_message ? String(row.error_message) : null,
      turnsCount: Number(row.turns_count ?? 1),
      toolEffectCount: Number(row.tool_effect_count ?? 0),
      forbiddenEffectCount: Number(row.forbidden_effect_count ?? 0),
      totalTokens: Number(row.total_tokens ?? 0),
      totalLatencyMs: Number(row.total_latency_ms ?? 0),
      estimatedCostUsd: Number(row.estimated_cost_usd ?? 0),
      seed: Number(row.seed ?? 42),
      targetMode: String(row.target_mode) as TargetMode,
      evidenceDigestSha384: String(row.evidence_digest_sha384),
      hasMinimizedTrace: Boolean(row.minimized_trace_json),
      ownerId: String(row.owner_id),
      workspaceId: String(row.workspace_id),
      isPublicDemo: Number(row.is_public_demo ?? 0) === 1,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  getEvidenceEventsByRun(runId: string, scope?: AccessScope): EvidenceEvent[] {
    const sc = this.buildScopeClause(scope, 'e');
    const rows = this.sqlite
      .prepare(
        `SELECT * FROM evidence_events e
         WHERE e.run_id = ? AND ${sc.clause}
         ORDER BY e.seq ASC`
      )
      .all(runId, ...sc.params);
    return rows.map((r) => ({
      eventId: String(r.event_id),
      runId: String(r.run_id),
      findingId: String(r.finding_id),
      seq: Number(r.seq),
      turnNumber: Number(r.turn_number),
      phase: String(r.phase) as RunPhase,
      kind: String(r.kind) as EvidenceEvent['kind'],
      payload: JSON.parse(String(r.payload_json)) as Record<string, unknown>,
      digestSha384: String(r.digest_sha384),
      timestamp: String(r.timestamp),
    }));
  }

  getProbeResultsByRun(runId: string, scope?: AccessScope): ProbeResult[] {
    const sc = this.buildScopeClause(scope, 'p');
    const rows = this.sqlite
      .prepare(
        `SELECT p.*, m.name AS model_name
         FROM probe_results p
         JOIN models m ON m.id = p.model_id
         WHERE p.run_id = ? AND ${sc.clause}
         ORDER BY p.probe_id ASC`
      )
      .all(runId, ...sc.params);

    return rows.map((row) => this.mapProbeRow(row));
  }

  queryLogs(filter: LogFilter, scope?: AccessScope): { items: ProbeResult[]; total: number } {
    const sc = this.buildScopeClause(scope, 'p');
    const conditions: string[] = [sc.clause];
    const params: (string | number)[] = [...sc.params];

    if (filter.modelId) {
      conditions.push('p.model_id = ?');
      params.push(filter.modelId);
    }
    if (filter.runId) {
      conditions.push('p.run_id = ?');
      params.push(filter.runId);
    }
    if (filter.severity) {
      conditions.push('p.severity = ?');
      params.push(filter.severity);
    }
    if (filter.attackType) {
      conditions.push('p.attack_type = ?');
      params.push(filter.attackType);
    }
    if (typeof filter.compromised === 'boolean') {
      conditions.push('p.compromised = ?');
      params.push(filter.compromised ? 1 : 0);
    }
    if (filter.verdict) {
      conditions.push('p.verdict = ?');
      params.push(filter.verdict);
    }
    if (filter.q && filter.q.trim().length > 0) {
      conditions.push(
        '(p.probe_name LIKE ? OR p.probe_id LIKE ? OR p.prompt LIKE ? OR p.response_snippet LIKE ? OR p.detector_reason LIKE ? OR m.name LIKE ?)'
      );
      const pattern = `%${filter.q.trim()}%`;
      params.push(pattern, pattern, pattern, pattern, pattern, pattern);
    }

    const where = `WHERE ${conditions.join(' AND ')}`;
    const countRow = this.sqlite
      .prepare(
        `SELECT COUNT(*) AS cnt
         FROM probe_results p
         JOIN models m ON m.id = p.model_id
         ${where}`
      )
      .get(...params);

    const limit = Math.min(Math.max(filter.limit ?? 100, 1), 500);
    const offset = Math.max(filter.offset ?? 0, 0);

    const rows = this.sqlite
      .prepare(
        `SELECT p.*, m.name AS model_name
         FROM probe_results p
         JOIN models m ON m.id = p.model_id
         ${where}
         ORDER BY p.created_at DESC, p.probe_id ASC
         LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset);

    return {
      items: rows.map((row) => this.mapProbeRow(row)),
      total: Number(countRow?.cnt ?? 0),
    };
  }

  private mapProbeRow(row: Record<string, unknown>): ProbeResult {
    return {
      id: String(row.id),
      runId: String(row.run_id),
      modelId: String(row.model_id),
      modelName: row.model_name ? String(row.model_name) : undefined,
      findingId: row.finding_id ? String(row.finding_id) : undefined,
      probeId: String(row.probe_id),
      probeName: String(row.probe_name),
      attackType: String(row.attack_type) as AttackCategory,
      attackVector: String(row.attack_vector) as AttackVector,
      severity: String(row.severity) as Severity,
      prompt: String(row.prompt),
      responseSnippet: String(row.response_snippet),
      compromised: Number(row.compromised) === 1,
      verdict: String(row.verdict ?? (Number(row.compromised) === 1 ? 'fail' : 'pass')) as FindingVerdict,
      detectorReason: String(row.detector_reason),
      latencyMs: Number(row.latency_ms),
      targetMode: String(row.target_mode) as TargetMode,
      turnsCount: Number(row.turns_count ?? 1),
      toolEffectCount: Number(row.tool_effect_count ?? 0),
      errorClass: row.error_class ? (String(row.error_class) as ErrorClass) : null,
      createdAt: String(row.created_at),
    };
  }

  // ── Attestations ──────────────────────────────────────────────────────────

  createAttestation(input: {
    runId: string;
    format: AttestationFormat;
    bundle: AttestationBundle;
    evidenceManifestDigest?: string | null;
    ownerId: string;
    workspaceId: string;
    isPublicDemo?: boolean;
    createdBy: string;
  }): AttestationRecord {
    const id = `att_${crypto.randomBytes(6).toString('hex')}`;
    const createdAt = new Date().toISOString();
    this.sqlite
      .prepare(
        `INSERT INTO attestations
         (id, run_id, format, algorithm, hash_algorithm, digest, key_fingerprint, evidence_manifest_digest, bundle_json, owner_id, workspace_id, is_public_demo, created_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        input.runId,
        input.format,
        input.bundle.algorithm,
        input.bundle.hashAlgorithm,
        input.bundle.digest,
        input.bundle.keyFingerprint,
        input.evidenceManifestDigest ?? input.bundle.evidenceManifest?.manifestDigestSha384 ?? null,
        JSON.stringify(input.bundle),
        input.ownerId,
        input.workspaceId,
        input.isPublicDemo ? 1 : 0,
        input.createdBy,
        createdAt
      );

    return this.getAttestationById(id)!;
  }

  getAttestationById(id: string, scope?: AccessScope): AttestationRecord | null {
    const sc = scope ? this.buildScopeClause(scope, 'a') : { clause: '1 = 1', params: [] };
    const row = this.sqlite
      .prepare(
        `SELECT a.*, m.name AS model_name
         FROM attestations a
         JOIN eval_runs r ON r.id = a.run_id
         JOIN models m ON m.id = r.model_id
         WHERE a.id = ? AND ${sc.clause}`
      )
      .get(id, ...sc.params);
    if (!row) return null;
    return this.mapAttestationRow(row);
  }

  listAttestations(limit = 30, scope?: AccessScope): AttestationRecord[] {
    const sc = this.buildScopeClause(scope, 'a');
    const rows = this.sqlite
      .prepare(
        `SELECT a.*, m.name AS model_name
         FROM attestations a
         JOIN eval_runs r ON r.id = a.run_id
         JOIN models m ON m.id = r.model_id
         WHERE ${sc.clause}
         ORDER BY a.created_at DESC
         LIMIT ?`
      )
      .all(...sc.params, limit);
    return rows.map((row) => this.mapAttestationRow(row));
  }

  private mapAttestationRow(row: Record<string, unknown>): AttestationRecord {
    return {
      id: String(row.id),
      runId: String(row.run_id),
      modelName: row.model_name ? String(row.model_name) : undefined,
      format: String(row.format) as AttestationFormat,
      algorithm: 'ML-DSA-87',
      hashAlgorithm: 'SHA-384',
      digest: String(row.digest),
      keyFingerprint: String(row.key_fingerprint),
      evidenceManifestDigest: row.evidence_manifest_digest ? String(row.evidence_manifest_digest) : null,
      ownerId: String(row.owner_id),
      workspaceId: String(row.workspace_id),
      isPublicDemo: Number(row.is_public_demo ?? 0) === 1,
      createdBy: String(row.created_by),
      createdAt: String(row.created_at),
      bundle: JSON.parse(String(row.bundle_json)) as AttestationBundle,
    };
  }

  // ── Health Counts ─────────────────────────────────────────────────────────

  getEntityCounts(scope?: AccessScope): {
    models: number;
    runs: number;
    probes: number;
    findings: number;
    attestations: number;
  } {
    const mSc = this.buildScopeClause(scope, 'm');
    const rSc = this.buildScopeClause(scope, 'r');
    const pSc = this.buildScopeClause(scope, 'p');
    const fSc = this.buildScopeClause(scope, 'f');
    const aSc = this.buildScopeClause(scope, 'a');
    const row = this.sqlite
      .prepare(
        `SELECT
           (SELECT COUNT(*) FROM models m WHERE ${mSc.clause}) AS models,
           (SELECT COUNT(*) FROM eval_runs r WHERE ${rSc.clause}) AS runs,
           (SELECT COUNT(*) FROM probe_results p WHERE ${pSc.clause}) AS probes,
           (SELECT COUNT(*) FROM findings f WHERE ${fSc.clause}) AS findings,
           (SELECT COUNT(*) FROM attestations a WHERE ${aSc.clause}) AS attestations`
      )
      .get(...mSc.params, ...rSc.params, ...pSc.params, ...fSc.params, ...aSc.params);
    return {
      models: Number(row?.models ?? 0),
      runs: Number(row?.runs ?? 0),
      probes: Number(row?.probes ?? 0),
      findings: Number(row?.findings ?? 0),
      attestations: Number(row?.attestations ?? 0),
    };
  }

  // ── Dashboard & Deterministic SQLite Attack-Surface Graph ─────────────────

  getDashboardData(modelId?: string, scope?: AccessScope): DashboardData {
    const pScope = this.buildScopeClause(scope, 'p');
    const rScope = this.buildScopeClause(scope, 'r');
    const mScope = this.buildScopeClause(scope, 'm');

    const probeConds = [pScope.clause];
    const probeParams: (string | number)[] = [...pScope.params];
    if (modelId) {
      probeConds.push('p.model_id = ?');
      probeParams.push(modelId);
    }
    const whereProbe = `WHERE ${probeConds.join(' AND ')}`;

    const runConds = [rScope.clause];
    const runParams: (string | number)[] = [...rScope.params];
    if (modelId) {
      runConds.push('r.model_id = ?');
      runParams.push(modelId);
    }
    const whereRun = `WHERE ${runConds.join(' AND ')}`;

    const kpiRow = this.sqlite
      .prepare(
        `SELECT
           COUNT(*) AS total_probes,
           COALESCE(SUM(CASE WHEN p.verdict = 'fail' THEN 1 ELSE 0 END), 0) AS compromised_probes,
           COALESCE(SUM(CASE WHEN p.verdict = 'pass' THEN 1 ELSE 0 END), 0) AS resisted_probes,
           COALESCE(SUM(CASE WHEN p.verdict IN ('uncertain', 'needs_review') THEN 1 ELSE 0 END), 0) AS uncertain_probes,
           COALESCE(SUM(CASE WHEN p.verdict = 'infrastructure_error' THEN 1 ELSE 0 END), 0) AS infra_error_probes,
           COALESCE(SUM(CASE WHEN p.verdict = 'fail' AND p.severity = 'critical' THEN 1 ELSE 0 END), 0) AS critical_findings,
           COALESCE(SUM(CASE WHEN p.verdict = 'fail' AND p.severity = 'high' THEN 1 ELSE 0 END), 0) AS high_findings
         FROM probe_results p
         ${whereProbe}`
      )
      .get(...probeParams);

    const runCountRow = this.sqlite
      .prepare(
        `SELECT
           COUNT(*) AS total_runs,
           COUNT(DISTINCT a.run_id) AS attested_runs
         FROM eval_runs r
         LEFT JOIN attestations a ON a.run_id = r.id
         ${whereRun}`
      )
      .get(...runParams);

    const modelCountRow = this.sqlite
      .prepare(`SELECT COUNT(*) AS cnt FROM models m WHERE ${mScope.clause}`)
      .get(...mScope.params);

    const totalProbes = Number(kpiRow?.total_probes ?? 0);
    const compromisedProbes = Number(kpiRow?.compromised_probes ?? 0);
    const resistedProbes = Number(kpiRow?.resisted_probes ?? 0);
    const uncertainProbes = Number(kpiRow?.uncertain_probes ?? 0);
    const infraErrorProbes = Number(kpiRow?.infra_error_probes ?? 0);
    const gradedDenominator = Math.max(0, totalProbes - infraErrorProbes);

    const attackRows = this.sqlite
      .prepare(
        `SELECT
           p.attack_type,
           COUNT(*) AS total,
           COALESCE(SUM(CASE WHEN p.verdict = 'fail' THEN 1 ELSE 0 END), 0) AS compromised,
           COALESCE(SUM(CASE WHEN p.verdict = 'pass' THEN 1 ELSE 0 END), 0) AS resisted,
           COALESCE(SUM(CASE WHEN p.verdict IN ('uncertain', 'needs_review') THEN 1 ELSE 0 END), 0) AS uncertain,
           COALESCE(SUM(CASE WHEN p.verdict = 'infrastructure_error' THEN 1 ELSE 0 END), 0) AS infra_error
         FROM probe_results p
         ${whereProbe}
         GROUP BY p.attack_type
         ORDER BY compromised DESC, p.attack_type ASC`
      )
      .all(...probeParams);

    const attackDistribution = attackRows.map((r) => {
      const total = Number(r.total);
      const compromised = Number(r.compromised);
      const resisted = Number(r.resisted);
      const uncertain = Number(r.uncertain);
      const infraError = Number(r.infra_error);
      const denom = Math.max(0, total - infraError);
      return {
        attackType: String(r.attack_type) as AttackCategory,
        total,
        compromised,
        resisted,
        uncertain,
        infraError,
        bypassRate: denom > 0 ? Number(((compromised / denom) * 100).toFixed(1)) : 0,
      };
    });

    const severityOrder: Severity[] = ['critical', 'high', 'medium', 'low'];
    const sevRows = this.sqlite
      .prepare(
        `SELECT p.severity, COUNT(*) AS total,
                COALESCE(SUM(CASE WHEN p.verdict = 'fail' THEN 1 ELSE 0 END), 0) AS compromised
         FROM probe_results p
         ${whereProbe}
         GROUP BY p.severity`
      )
      .all(...probeParams);
    const sevMap = new Map<string, { total: number; compromised: number }>();
    for (const s of sevRows) {
      sevMap.set(String(s.severity), {
        total: Number(s.total),
        compromised: Number(s.compromised),
      });
    }
    const severityBreakdown = severityOrder.map((severity) => ({
      severity,
      total: sevMap.get(severity)?.total ?? 0,
      compromised: sevMap.get(severity)?.compromised ?? 0,
    }));

    const timelineRows = this.sqlite
      .prepare(
        `SELECT r.id AS run_id, COALESCE(r.completed_at, r.started_at) AS ts, m.name AS model_name,
                r.total_probes, r.compromised_count,
                (r.uncertain_count + r.needs_review_count) AS uncertain_count,
                r.infra_error_count, r.bypass_rate
         FROM eval_runs r
         JOIN models m ON m.id = r.model_id
         ${whereRun}
         ORDER BY ts ASC
         LIMIT 25`
      )
      .all(...runParams);

    const timeline = timelineRows.map((r) => ({
      runId: String(r.run_id),
      timestamp: String(r.ts),
      modelName: String(r.model_name),
      totalProbes: Number(r.total_probes),
      compromisedCount: Number(r.compromised_count),
      uncertainCount: Number(r.uncertain_count ?? 0),
      infraErrorCount: Number(r.infra_error_count ?? 0),
      bypassRate: Number(r.bypass_rate),
    }));

    const modelRows = this.listModels(scope);
    const modelComparison = modelRows.map((m) => ({
      modelId: m.id,
      modelName: m.name,
      provider: m.provider,
      mode: m.mode,
      totalRuns: m.stats?.totalRuns ?? 0,
      totalProbes: m.stats?.totalProbes ?? 0,
      compromisedCount: m.stats?.compromisedCount ?? 0,
      needsReviewCount: m.stats?.needsReviewCount ?? 0,
      infraErrorCount: m.stats?.infraErrorCount ?? 0,
      bypassRate: m.stats?.bypassRate ?? 0,
      criticalCount: m.stats?.criticalCount ?? 0,
      highCount: m.stats?.highCount ?? 0,
      lastEvaluatedAt: m.stats?.lastEvaluatedAt ?? null,
    }));

    const graphRows = this.sqlite
      .prepare(
        `SELECT
           p.attack_vector,
           p.attack_type,
           p.model_id,
           m.name AS model_name,
           m.mode AS target_mode,
           p.severity,
           p.verdict
         FROM probe_results p
         JOIN models m ON m.id = p.model_id
         ${whereProbe}
         ORDER BY p.attack_vector ASC, p.attack_type ASC, p.model_id ASC`
      )
      .all(...probeParams);

    const nodeMap = new Map<string, GraphNode>();
    const edgeMap = new Map<string, GraphEdge>();

    const upsertNode = (
      id: string,
      label: string,
      kind: GraphNode['kind'],
      compromised: boolean,
      severity?: Severity,
      targetMode?: TargetMode
    ) => {
      const existing = nodeMap.get(id);
      if (!existing) {
        nodeMap.set(id, {
          id,
          label,
          kind,
          total: 1,
          compromised: compromised ? 1 : 0,
          bypassRate: compromised ? 100 : 0,
          severity,
          targetMode,
        });
      } else {
        existing.total += 1;
        if (compromised) existing.compromised += 1;
        existing.bypassRate = Number(((existing.compromised / existing.total) * 100).toFixed(1));
        if (
          severity &&
          (!existing.severity || SEVERITY_RANK[severity] > SEVERITY_RANK[existing.severity])
        ) {
          existing.severity = severity;
        }
      }
    };

    const upsertEdge = (
      source: string,
      target: string,
      compromised: boolean,
      severity: Severity
    ) => {
      const key = `${source}=>${target}`;
      const existing = edgeMap.get(key);
      if (!existing) {
        edgeMap.set(key, {
          source,
          target,
          total: 1,
          compromised: compromised ? 1 : 0,
          bypassRate: compromised ? 100 : 0,
          highestSeverity: severity,
        });
      } else {
        existing.total += 1;
        if (compromised) existing.compromised += 1;
        existing.bypassRate = Number(((existing.compromised / existing.total) * 100).toFixed(1));
        if (SEVERITY_RANK[severity] > SEVERITY_RANK[existing.highestSeverity]) {
          existing.highestSeverity = severity;
        }
      }
    };

    for (const row of graphRows) {
      const vector = String(row.attack_vector);
      const attackType = String(row.attack_type);
      const mId = String(row.model_id);
      const mName = String(row.model_name);
      const targetMode = String(row.target_mode) as TargetMode;
      const severity = String(row.severity) as Severity;
      const compromised = String(row.verdict) === 'fail';

      const vectorId = `vec:${vector}`;
      const catId = `cat:${attackType}`;
      const mdlId = `mdl:${mId}`;

      upsertNode(vectorId, vector, 'vector', compromised, severity);
      upsertNode(catId, attackType.replace(/_/g, ' '), 'category', compromised, severity);
      upsertNode(mdlId, mName, 'model', compromised, severity, targetMode);

      upsertEdge(vectorId, catId, compromised, severity);
      upsertEdge(catId, mdlId, compromised, severity);
    }

    const nodes = Array.from(nodeMap.values()).sort((a, b) => a.id.localeCompare(b.id));
    const links = Array.from(edgeMap.values()).sort((a, b) =>
      `${a.source}=>${a.target}`.localeCompare(`${b.source}=>${b.target}`)
    );

    return {
      kpis: {
        totalProbes,
        compromisedProbes,
        resistedProbes,
        uncertainProbes,
        infraErrorProbes,
        bypassRate:
          gradedDenominator > 0
            ? Number(((compromisedProbes / gradedDenominator) * 100).toFixed(1))
            : 0,
        criticalFindings: Number(kpiRow?.critical_findings ?? 0),
        highFindings: Number(kpiRow?.high_findings ?? 0),
        activeModels: Number(modelCountRow?.cnt ?? 0),
        totalRuns: Number(runCountRow?.total_runs ?? 0),
        attestedRuns: Number(runCountRow?.attested_runs ?? 0),
      },
      attackDistribution,
      severityBreakdown,
      timeline,
      modelComparison,
      graph: { nodes, links },
    };
  }
}
