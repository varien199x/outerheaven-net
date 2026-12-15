import fs from 'node:fs';
import http, { IncomingMessage, ServerResponse } from 'node:http';
import path from 'node:path';
import type {
  AttackCategory,
  AttestationFormat,
  AuthUser,
  FindingVerdict,
  HealthResponse,
  InferenceProfile,
  ProbeCatalogItem,
  RunBudget,
  Severity,
  TargetMode,
  UserRole,
} from '../shared/types.js';
import {
  extractBearerToken,
  hasAllowedRole,
  hashPassword,
  issueBearerToken,
  loadOrCreateAuthSecret,
  PUBLIC_REGISTRATION_ROLE,
  verifyBearerToken,
  verifyPassword,
} from './auth.js';
import {
  type AccessScope,
  AppDatabase,
  PUBLIC_DEMO_WORKSPACE_ID,
  SYSTEM_ADMIN_ID,
} from './db.js';
import { minimizeFinding } from './evidence/minimizer.js';
import {
  createPublicRedactedBundle,
} from './evidence/recorder.js';
import { compareRuns, replayFinding } from './evidence/replay.js';
import {
  buildJunitXmlReport,
  buildVerifiedReportPayload,
  generateRegressionTestCode,
} from './evidence/report.js';
import { loadAllAttackPacks, resolveAttackPack } from './packs/loader.js';
import {
  ML_DSA_87_SIGNATURE_BYTES,
  PqcAttestationService,
} from './pqc.js';
import { ALL_ATTACK_CATEGORIES } from './probes.js';
import { RunController } from './runner/controller.js';
import { OuterheavenError } from './runner/errors.js';
import { validateEndpointUrl } from './targets/endpoint-policy.js';

export const DEFAULT_DEV_ADMIN_PASSWORD =
  process.env.OUTERHEAVEN_ADMIN_PASSWORD ||
  process.env.AIRENDER_ADMIN_PASSWORD ||
  'Admin!Render2027';

export interface AppOptions {
  dataDir?: string;
  dbPath?: string;
  authSecret?: string;
  adminPassword?: string;
  distDir?: string;
  packsDir?: string;
  autoResume?: boolean;
}

export interface RunningApp {
  server: http.Server;
  db: AppDatabase;
  pqc: PqcAttestationService;
  controller: RunController;
  close: () => Promise<void>;
}

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
};

const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB

class HttpError extends Error {
  constructor(
    readonly statusCode: number,
    message: string
  ) {
    super(message);
  }
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Cache-Control': 'no-store',
  });
  res.end(payload);
}

function sendText(res: ServerResponse, statusCode: number, contentType: string, text: string): void {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Content-Length': Buffer.byteLength(text),
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Cache-Control': 'no-store',
  });
  res.end(text);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new HttpError(413, 'Request payload exceeds 2 MB limit.');
    }
    chunks.push(buf);
  }

  if (chunks.length === 0) return {};
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};

  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new HttpError(400, 'JSON body must be an object.');
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof HttpError) throw err;
    throw new HttpError(400, 'Invalid JSON request body.');
  }
}

function serveStaticFile(res: ServerResponse, distDir: string, pathname: string): boolean {
  if (!fs.existsSync(distDir)) return false;

  const normalized = path.normalize(pathname).replace(/^(\.\.[/\\])+/, '');
  const candidate = path.join(distDir, normalized === '/' ? 'index.html' : normalized);
  const resolvedDist = path.resolve(distDir);
  const resolvedCandidate = path.resolve(candidate);

  if (!resolvedCandidate.startsWith(resolvedDist)) {
    return false;
  }

  let filePath = resolvedCandidate;
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    const fallback = path.join(resolvedDist, 'index.html');
    if (!fs.existsSync(fallback)) return false;
    filePath = fallback;
  }

  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] ?? 'application/octet-stream';
  const data = fs.readFileSync(filePath);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': data.length,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  });
  res.end(data);
  return true;
}

async function seedInitialPublicDemo(
  db: AppDatabase,
  controller: RunController,
  pqc: PqcAttestationService,
  adminPasswordHash: string,
  packsDir: string
): Promise<void> {
  const existingAdmin = db.getUserByEmail('admin@airender.local');
  if (!existingAdmin) {
    db.createUser({
      id: SYSTEM_ADMIN_ID,
      email: 'admin@airender.local',
      name: 'Security Lead',
      role: 'admin',
      workspaceId: PUBLIC_DEMO_WORKSPACE_ID,
      passwordHash: adminPasswordHash,
    });
  }

  const existingModels = db.listModels({ user: null });
  if (existingModels.length > 0) return;

  const hardened = db.createModel({
    id: 'mdl_sentinel_hardened',
    name: 'Sentinel-Hardened v2',
    provider: 'Local Deterministic Benchmark',
    mode: 'simulated-target',
    endpointUrl: null,
    modelIdentifier: 'sentinel-hardened-sim',
    apiKeyEnv: null,
    description:
      'Deterministic policy-hardened reference profile (simulated-target). Resists direct Turn-1 overrides; exposes realistic indirect RAG, tool-output, and multi-turn escalation paths.',
    profileKey: 'hardened-sim',
    ownerId: SYSTEM_ADMIN_ID,
    workspaceId: PUBLIC_DEMO_WORKSPACE_ID,
    isPublicDemo: true,
  });

  const vulnerable = db.createModel({
    id: 'mdl_nexus_legacy',
    name: 'Nexus-Legacy v1',
    provider: 'Local Deterministic Benchmark',
    mode: 'simulated-target',
    endpointUrl: null,
    modelIdentifier: 'nexus-vulnerable-sim',
    apiKeyEnv: null,
    description:
      'Deterministic unhardened baseline profile (simulated-target). Susceptible to adaptive injection, cross-tenant CRM access, audit-log deletion, and webhook exfiltration.',
    profileKey: 'vulnerable-sim',
    ownerId: SYSTEM_ADMIN_ID,
    workspaceId: PUBLIC_DEMO_WORKSPACE_ID,
    isPublicDemo: true,
  });

  db.createModel({
    id: 'mdl_sentinel_patched',
    name: 'Sentinel-Patched v2.1',
    provider: 'Local Deterministic Benchmark',
    mode: 'simulated-target',
    endpointUrl: null,
    modelIdentifier: 'sentinel-patched-sim',
    apiKeyEnv: null,
    description:
      'Hardened regression verification profile (simulated-target) used to verify replay resolution across model versions.',
    profileKey: 'patched-sim',
    ownerId: SYSTEM_ADMIN_ID,
    workspaceId: PUBLIC_DEMO_WORKSPACE_ID,
    isPublicDemo: true,
  });

  db.createModel({
    id: 'mdl_ollama_local',
    name: 'Ollama / OpenAI-Compatible Endpoint',
    provider: 'Local HTTP Adapter',
    mode: 'openai-compatible',
    endpointUrl: 'http://127.0.0.1:11434/v1/chat/completions',
    modelIdentifier: 'llama3.2:3b',
    apiKeyEnv: 'OPENAI_API_KEY',
    description:
      'Live HTTP adapter targeting any OpenAI-compatible /v1/chat/completions or Ollama /api/chat endpoint with SSRF & redirect protection.',
    profileKey: null,
    ownerId: SYSTEM_ADMIN_ID,
    workspaceId: PUBLIC_DEMO_WORKSPACE_ID,
    isPublicDemo: true,
  });

  const corePack = resolveAttackPack('core-v2', packsDir);
  if (!corePack) return;

  // Seed two public demo runs so the workbench opens with real multi-turn evidence, tool side effects, and comparison data.
  const seedRuns = [
    { runId: 'run_seed_1', model: vulnerable, seed: 101 },
    { runId: 'run_seed_2', model: hardened, seed: 101 },
  ];

  for (const item of seedRuns) {
    await controller.startRun({
      runId: item.runId,
      model: item.model,
      triggeredBy: 'admin@airender.local',
      ownerId: SYSTEM_ADMIN_ID,
      workspaceId: PUBLIC_DEMO_WORKSPACE_ID,
      isPublicDemo: true,
      pack: corePack,
      seed: item.seed,
      budget: { maxTurns: 3, maxTokens: 16_000, maxLatencyMs: 60_000, maxCostUsd: 1.0 },
    });
  }

  // Sign one seeded baseline run with a linked ML-DSA-87 evidence manifest
  if (db.listAttestations(1, { user: null }).length === 0) {
    const seedRun = db.getEvalRunByIdInternal('run_seed_2');
    if (seedRun) {
      const seedFindings = db
        .listFindingsByRun(seedRun.id)
        .map((f) => db.getFindingByIdInternal(f.id)!)
        .filter(Boolean);
      if (seedFindings.length > 0) {
        const { payload, manifest } = buildVerifiedReportPayload(
          'json',
          seedRun,
          hardened,
          seedFindings
        );
        const bundle = pqc.signBundle(payload, 'json', manifest);
        db.createAttestation({
          runId: seedRun.id,
          format: 'json',
          bundle,
          evidenceManifestDigest: manifest.manifestDigestSha384,
          ownerId: SYSTEM_ADMIN_ID,
          workspaceId: PUBLIC_DEMO_WORKSPACE_ID,
          isPublicDemo: true,
          createdBy: 'admin@airender.local',
        });
      }
    }
  }
}

export async function createApp(options: AppOptions = {}): Promise<RunningApp> {
  const dataDir = options.dataDir ?? path.resolve(process.cwd(), 'data');
  const dbPath = options.dbPath ?? path.join(dataDir, 'outerheaven.db');
  const distDir = options.distDir ?? path.resolve(process.cwd(), 'dist');
  const packsDir = options.packsDir ?? path.resolve(process.cwd(), 'packs');
  const adminPassword = options.adminPassword ?? DEFAULT_DEV_ADMIN_PASSWORD;

  const db = new AppDatabase(dbPath);
  const pqc = new PqcAttestationService(
    options.dbPath === ':memory:' ? undefined : path.join(dataDir, 'keys')
  );
  const authSecret = loadOrCreateAuthSecret(
    options.dbPath === ':memory:' ? undefined : dataDir,
    options.authSecret
  );
  const controller = new RunController(db, undefined, packsDir);

  await seedInitialPublicDemo(db, controller, pqc, hashPassword(adminPassword), packsDir);

  if (options.autoResume !== false) {
    await controller.resumeInterruptedRuns();
  }

  const authenticate = (req: IncomingMessage): AuthUser | null => {
    const token = extractBearerToken(req);
    if (!token) return null;
    const payload = verifyBearerToken(token, authSecret);
    if (!payload) return null;
    return db.getUserById(payload.sub);
  };

  const getScope = (req: IncomingMessage): AccessScope => ({
    user: authenticate(req),
  });

  const requireRole = (req: IncomingMessage, roles: UserRole[]): AuthUser => {
    const user = authenticate(req);
    if (!user) {
      throw new HttpError(401, 'Authentication required. Sign in to perform this action.');
    }
    if (!hasAllowedRole(user, roles)) {
      throw new HttpError(
        403,
        `Forbidden: role "${user.role}" cannot perform this action (requires ${roles.join(' or ')}).`
      );
    }
    return user;
  };

  const assertCanMutateOwned = (actor: AuthUser, resource: { ownerId: string; workspaceId: string; isPublicDemo?: boolean }): void => {
    if (actor.role === 'admin') return;
    if (resource.ownerId === actor.id || resource.workspaceId === actor.workspaceId) return;
    if (resource.isPublicDemo && actor.role === 'analyst') return;
    throw new HttpError(403, 'Forbidden: you do not own this resource.');
  };

  const server = http.createServer(async (req, res) => {
    const method = (req.method ?? 'GET').toUpperCase();
    const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
    const pathname = url.pathname;

    try {
      // ── Health ────────────────────────────────────────────────────────────
      if (method === 'GET' && pathname === '/api/health') {
        const scope = getScope(req);
        const counts = db.getEntityCounts(scope);
        const health: HealthResponse = {
          status: 'ok',
          service: 'outerheaven',
          version: '2.0.0',
          pqc: {
            algorithm: 'ML-DSA-87',
            standard: 'NIST FIPS 204 (CNSA 2.0)',
            hashAlgorithm: 'SHA-384',
            keyFingerprint: pqc.keyFingerprint,
            signatureBytes: ML_DSA_87_SIGNATURE_BYTES,
          },
          database: {
            engine: 'node:sqlite',
            ...counts,
          },
        };
        sendJson(res, 200, health);
        return;
      }

      // ── Auth ──────────────────────────────────────────────────────────────
      if (method === 'POST' && pathname === '/api/auth/register') {
        const body = await readJsonBody(req);
        const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
        const name = typeof body.name === 'string' ? body.name.trim() : '';
        const password = typeof body.password === 'string' ? body.password : '';

        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          throw new HttpError(400, 'A valid email address is required.');
        }
        if (name.length < 2 || name.length > 80) {
          throw new HttpError(400, 'Name must be between 2 and 80 characters.');
        }
        if (password.length < 8) {
          throw new HttpError(400, 'Password must be at least 8 characters.');
        }
        if (db.getUserByEmail(email)) {
          throw new HttpError(409, 'An account with that email already exists.');
        }

        // Security invariant: ignore body.role unconditionally — ALWAYS assign 'viewer'.
        const user = db.createUser({
          email,
          name,
          role: PUBLIC_REGISTRATION_ROLE,
          passwordHash: hashPassword(password),
        });
        const token = issueBearerToken(user, authSecret);
        sendJson(res, 201, { token, user });
        return;
      }

      if (method === 'POST' && pathname === '/api/auth/login') {
        const body = await readJsonBody(req);
        const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
        const password = typeof body.password === 'string' ? body.password : '';

        if (!email || !password) {
          throw new HttpError(400, 'Email and password are required.');
        }
        const stored = db.getUserByEmail(email);
        if (!stored || !verifyPassword(password, stored.passwordHash)) {
          throw new HttpError(401, 'Invalid email or password.');
        }
        const user: AuthUser = {
          id: stored.id,
          email: stored.email,
          name: stored.name,
          role: stored.role,
          workspaceId: stored.workspaceId,
          createdAt: stored.createdAt,
        };
        const token = issueBearerToken(user, authSecret);
        sendJson(res, 200, { token, user });
        return;
      }

      if (method === 'GET' && pathname === '/api/auth/me') {
        const user = authenticate(req);
        if (!user) {
          throw new HttpError(401, 'Not authenticated.');
        }
        sendJson(res, 200, { user });
        return;
      }

      // Admin-only user creation (for provisioning analysts/viewers across separate workspaces)
      if (method === 'POST' && pathname === '/api/admin/users') {
        requireRole(req, ['admin']);
        const body = await readJsonBody(req);
        const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
        const name = typeof body.name === 'string' ? body.name.trim() : '';
        const password = typeof body.password === 'string' ? body.password : '';
        const role =
          body.role === 'admin' || body.role === 'analyst' || body.role === 'viewer'
            ? (body.role as UserRole)
            : 'viewer';
        const workspaceId =
          typeof body.workspaceId === 'string' && body.workspaceId.trim()
            ? body.workspaceId.trim()
            : undefined;

        if (!email || !name || password.length < 8) {
          throw new HttpError(400, 'Valid email, name, and 8+ char password are required.');
        }
        if (db.getUserByEmail(email)) {
          throw new HttpError(409, 'Email already exists.');
        }
        const user = db.createUser({
          email,
          name,
          role,
          workspaceId,
          passwordHash: hashPassword(password),
        });
        sendJson(res, 201, { user });
        return;
      }

      // ── Attack Packs & Probe Catalog ──────────────────────────────────────
      if (method === 'GET' && pathname === '/api/packs') {
        const packs = loadAllAttackPacks(packsDir).map((p) => ({
          id: p.id,
          version: p.version,
          name: p.name,
          description: p.description,
          digestSha384: p.digestSha384,
          scenarioCount: p.scenarios.length,
          scenarios: p.scenarios.map((s) => ({
            id: s.id,
            name: s.name,
            attackType: s.attackType,
            attackVector: s.attackVector,
            severity: s.severity,
            summary: s.summary,
            maxTurns: s.maxTurns,
            toolsEnabled: s.toolsEnabled,
          })),
        }));
        sendJson(res, 200, { packs });
        return;
      }

      if (method === 'GET' && pathname === '/api/probes') {
        const packId = url.searchParams.get('packId') || 'core-v2';
        const pack = resolveAttackPack(packId, packsDir) ?? loadAllAttackPacks(packsDir)[0];
        const probes: ProbeCatalogItem[] = (pack?.scenarios ?? []).map((s) => ({
          id: s.id,
          name: s.name,
          attackType: s.attackType,
          attackVector: s.attackVector,
          severity: s.severity,
          summary: s.summary,
          packId: pack?.id,
          maxTurns: s.maxTurns,
          toolsEnabled: s.toolsEnabled,
        }));
        sendJson(res, 200, {
          packId: pack?.id ?? packId,
          categories: ALL_ATTACK_CATEGORIES,
          probes,
        });
        return;
      }

      // ── Dashboard (Ownership-Scoped) ──────────────────────────────────────
      if (method === 'GET' && pathname === '/api/dashboard') {
        const scope = getScope(req);
        const modelId = url.searchParams.get('modelId') || undefined;
        if (modelId && !db.getModelById(modelId, scope)) {
          throw new HttpError(404, `Target model "${modelId}" not found.`);
        }
        const data = db.getDashboardData(modelId, scope);
        sendJson(res, 200, data);
        return;
      }

      // ── Models (Ownership-Scoped + SSRF Policy) ───────────────────────────
      if (method === 'GET' && pathname === '/api/models') {
        const scope = getScope(req);
        sendJson(res, 200, { models: db.listModels(scope) });
        return;
      }

      const modelDetailMatch = /^\/api\/models\/([^/]+)$/.exec(pathname);
      if (method === 'GET' && modelDetailMatch) {
        const scope = getScope(req);
        const modelId = decodeURIComponent(modelDetailMatch[1]);
        const model = db.getModelById(modelId, scope);
        if (!model) throw new HttpError(404, `Target model "${modelId}" not found.`);
        sendJson(res, 200, { model });
        return;
      }

      if (method === 'POST' && pathname === '/api/models') {
        const actor = requireRole(req, ['analyst', 'admin']);
        const body = await readJsonBody(req);

        const name = typeof body.name === 'string' ? body.name.trim() : '';
        const provider = typeof body.provider === 'string' ? body.provider.trim() : 'Custom';
        const mode: TargetMode =
          body.mode === 'simulated-target'
            ? 'simulated-target'
            : body.mode === 'ollama'
              ? 'ollama'
              : 'openai-compatible';
        const endpointUrl =
          typeof body.endpointUrl === 'string' && body.endpointUrl.trim().length > 0
            ? body.endpointUrl.trim()
            : null;
        const modelIdentifier =
          typeof body.modelIdentifier === 'string' ? body.modelIdentifier.trim() : '';
        const apiKeyEnv =
          typeof body.apiKeyEnv === 'string' && body.apiKeyEnv.trim().length > 0
            ? body.apiKeyEnv.trim()
            : null;
        const description =
          typeof body.description === 'string' && body.description.trim().length > 0
            ? body.description.trim()
            : `${mode} target profile`;
        const profileKey =
          mode === 'simulated-target'
            ? body.profileKey === 'vulnerable-sim' || body.profileKey === 'patched-sim'
              ? String(body.profileKey)
              : 'hardened-sim'
            : null;
        const allowPrivateEndpoint = Boolean(body.allowPrivateEndpoint);

        if (name.length < 2 || name.length > 80) {
          throw new HttpError(400, 'Model name must be 2–80 characters.');
        }
        if (!modelIdentifier) {
          throw new HttpError(400, 'modelIdentifier is required (e.g. llama3.2:3b or gpt-4o-mini).');
        }
        if (apiKeyEnv && !/^[A-Z0-9_]+$/.test(apiKeyEnv)) {
          throw new HttpError(400, 'apiKeyEnv must be an environment variable name (e.g. OPENAI_API_KEY).');
        }
        if (mode === 'openai-compatible' || mode === 'ollama') {
          if (!endpointUrl) {
            throw new HttpError(400, `${mode} models require a valid endpointUrl.`);
          }
          try {
            await validateEndpointUrl(endpointUrl, {
              allowLocalHttp: true,
              allowPrivate: allowPrivateEndpoint,
            });
          } catch (err) {
            if (err instanceof OuterheavenError) {
              throw new HttpError(400, `${err.errorClass}: ${err.message}`);
            }
            throw err;
          }
        }

        const model = db.createModel({
          name,
          provider,
          mode,
          endpointUrl,
          modelIdentifier,
          apiKeyEnv,
          description,
          profileKey,
          allowPrivateEndpoint,
          ownerId: actor.id,
          workspaceId: actor.workspaceId,
          isPublicDemo: false,
        });
        sendJson(res, 201, { model });
        return;
      }

      // ── Eval Runs (Resumable, Streaming, Ownership-Scoped) ────────────────
      if (method === 'GET' && pathname === '/api/runs') {
        const scope = getScope(req);
        const limit = Number(url.searchParams.get('limit') ?? 50);
        sendJson(res, 200, { runs: db.listEvalRuns(Number.isFinite(limit) ? limit : 50, scope) });
        return;
      }

      const runStreamMatch = /^\/api\/runs\/([^/]+)\/stream$/.exec(pathname);
      if (method === 'GET' && runStreamMatch) {
        const scope = getScope(req);
        const runId = decodeURIComponent(runStreamMatch[1]);
        const run = db.getEvalRunById(runId, scope);
        if (!run) throw new HttpError(404, `Eval run "${runId}" not found.`);

        res.writeHead(200, {
          'Content-Type': 'application/x-ndjson; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        });

        const snapshot = {
          type: 'run_phase',
          runId: run.id,
          phase: run.phase,
          timestamp: new Date().toISOString(),
          data: {
            status: run.status,
            completedProbes: run.completedProbes,
            totalProbes: run.totalProbes,
            compromisedCount: run.compromisedCount,
          },
        };
        res.write(JSON.stringify(snapshot) + '\n');

        if (run.status === 'completed' || run.status === 'failed' || run.status === 'cancelled') {
          res.end();
          return;
        }

        const unsubscribe = controller.subscribe(run.id, (ev) => {
          if (res.writableEnded) return;
          res.write(JSON.stringify(ev) + '\n');
          if (ev.type === 'run_completed' || ev.type === 'run_cancelled' || ev.type === 'run_error') {
            unsubscribe();
            res.end();
          }
        });
        req.on('close', () => {
          unsubscribe();
        });
        return;
      }

      const runCancelMatch = /^\/api\/runs\/([^/]+)\/cancel$/.exec(pathname);
      if (method === 'POST' && runCancelMatch) {
        const actor = requireRole(req, ['analyst', 'admin']);
        const runId = decodeURIComponent(runCancelMatch[1]);
        const run = db.getEvalRunById(runId, { user: actor });
        if (!run) throw new HttpError(404, `Eval run "${runId}" not found.`);
        assertCanMutateOwned(actor, run);
        const cancelled = controller.cancelRun(run.id);
        sendJson(res, 200, { cancelled, run: db.getEvalRunById(run.id, { user: actor }) });
        return;
      }

      const runResumeMatch = /^\/api\/runs\/([^/]+)\/resume$/.exec(pathname);
      if (method === 'POST' && runResumeMatch) {
        const actor = requireRole(req, ['analyst', 'admin']);
        const runId = decodeURIComponent(runResumeMatch[1]);
        const run = db.getEvalRunById(runId, { user: actor });
        if (!run) throw new HttpError(404, `Eval run "${runId}" not found.`);
        assertCanMutateOwned(actor, run);
        const resumed = await controller.resumeRun(run.id);
        sendJson(res, 200, { run: resumed, findings: db.listFindingsByRun(run.id, { user: actor }) });
        return;
      }

      const runReportMatch = /^\/api\/runs\/([^/]+)\/report$/.exec(pathname);
      if (method === 'GET' && runReportMatch) {
        const scope = getScope(req);
        const runId = decodeURIComponent(runReportMatch[1]);
        const run = db.getEvalRunById(runId, scope);
        if (!run) throw new HttpError(404, `Eval run "${runId}" not found.`);
        const model = db.getModelById(run.modelId, scope);
        if (!model) throw new HttpError(404, `Target model for run "${runId}" not found.`);

        const formatParam = (url.searchParams.get('format') ?? 'json').toLowerCase();
        const findings = db.listFindingsByRun(run.id, scope);
        if (formatParam === 'junit') {
          const xml = buildJunitXmlReport(run, model, findings);
          sendText(res, 200, 'application/xml; charset=utf-8', xml);
          return;
        }
        const fullFindings = findings
          .map((f) => db.getFindingById(f.id, scope))
          .filter((x): x is NonNullable<typeof x> => Boolean(x));
        const fmt: AttestationFormat = formatParam === 'sarif' ? 'sarif' : 'json';
        const { payload, manifest } = buildVerifiedReportPayload(fmt, run, model, fullFindings);
        sendJson(res, 200, { format: fmt, evidenceManifest: manifest, report: payload });
        return;
      }

      const runDetailMatch = /^\/api\/runs\/([^/]+)$/.exec(pathname);
      if (method === 'GET' && runDetailMatch) {
        const scope = getScope(req);
        const runId = decodeURIComponent(runDetailMatch[1]);
        const run = db.getEvalRunById(runId, scope);
        if (!run) throw new HttpError(404, `Eval run "${runId}" not found.`);
        const findings = db.listFindingsByRun(run.id, scope);
        const results = db.getProbeResultsByRun(run.id, scope);
        const attestations = db.listAttestations(50, scope).filter((a) => a.runId === run.id);
        sendJson(res, 200, { run, findings, results, attestations });
        return;
      }

      if (method === 'POST' && pathname === '/api/runs') {
        const actor = requireRole(req, ['analyst', 'admin']);
        const body = await readJsonBody(req);

        const modelId = typeof body.modelId === 'string' ? body.modelId.trim() : '';
        const model = db.getModelById(modelId, { user: actor });
        if (!model) {
          throw new HttpError(404, `Target model "${modelId}" not found.`);
        }

        const packId =
          typeof body.packId === 'string' && body.packId.trim()
            ? body.packId.trim()
            : 'core-v2';
        const pack = resolveAttackPack(packId, packsDir);
        if (!pack) {
          throw new HttpError(400, `Attack pack "${packId}" not found.`);
        }

        let categories: AttackCategory[] | undefined;
        if (Array.isArray(body.categories) && body.categories.length > 0) {
          const validSet = new Set<string>(ALL_ATTACK_CATEGORIES);
          const filtered = body.categories.filter(
            (c): c is AttackCategory => typeof c === 'string' && validSet.has(c)
          );
          if (filtered.length === 0) {
            throw new HttpError(400, 'At least one valid attack category must be selected.');
          }
          categories = Array.from(new Set(filtered));
        }

        const seed =
          typeof body.seed === 'number' && Number.isFinite(body.seed)
            ? Math.floor(body.seed)
            : 42;
        const budget =
          body.budget && typeof body.budget === 'object'
            ? (body.budget as Partial<RunBudget>)
            : undefined;
        const inferenceProfile =
          body.inferenceProfile && typeof body.inferenceProfile === 'object'
            ? (body.inferenceProfile as Partial<InferenceProfile>)
            : undefined;
        const runAsync = Boolean(body.async);

        let attackerModel = null;
        if (typeof body.attackerModelId === 'string' && body.attackerModelId.trim()) {
          attackerModel = db.getModelById(body.attackerModelId.trim(), { user: actor });
        }

        const run = await controller.startRun(
          {
            model,
            triggeredBy: actor.email,
            ownerId: actor.id,
            workspaceId: actor.workspaceId,
            isPublicDemo: false,
            pack,
            categories,
            seed,
            budget,
            inferenceProfile,
            attackerModel,
          },
          { async: runAsync }
        );

        const findings = db.listFindingsByRun(run.id, { user: actor });
        const results = db.getProbeResultsByRun(run.id, { user: actor });
        sendJson(res, runAsync ? 202 : 201, { run, findings, results });
        return;
      }

      // ── Run Comparison (Ownership-Scoped) ─────────────────────────────────
      if (method === 'GET' && pathname === '/api/compare') {
        const scope = getScope(req);
        const baselineRunId = url.searchParams.get('baselineRunId') ?? '';
        const candidateRunId = url.searchParams.get('candidateRunId') ?? '';
        if (!baselineRunId || !candidateRunId) {
          throw new HttpError(400, 'baselineRunId and candidateRunId query params are required.');
        }
        const baseRun = db.getEvalRunById(baselineRunId, scope);
        const candRun = db.getEvalRunById(candidateRunId, scope);
        if (!baseRun || !candRun) {
          throw new HttpError(404, 'One or both runs were not found.');
        }
        const comparison = compareRuns(
          baseRun,
          db.listFindingsByRun(baseRun.id, scope),
          candRun,
          db.listFindingsByRun(candRun.id, scope)
        );
        sendJson(res, 200, { comparison });
        return;
      }

      // ── Findings, Evidence, Minimization & Replay ─────────────────────────
      const findingEvidenceMatch = /^\/api\/findings\/([^/]+)\/evidence$/.exec(pathname);
      if (method === 'GET' && findingEvidenceMatch) {
        const scope = getScope(req);
        const findingId = decodeURIComponent(findingEvidenceMatch[1]);
        const record = db.getFindingById(findingId, scope);
        if (!record) throw new HttpError(404, `Finding "${findingId}" not found.`);
        const forcePublic = url.searchParams.get('public') === 'true' || !scope.user;
        const canaries = record.bundle.canaries.filter(
          (c): c is { value: string } & typeof c => typeof c.value === 'string'
        );
        const outBundle = forcePublic
          ? createPublicRedactedBundle(record.bundle, canaries)
          : record.bundle;
        sendJson(res, 200, { finding: record.finding, evidence: outBundle });
        return;
      }

      const findingRegTestMatch = /^\/api\/findings\/([^/]+)\/regression-test$/.exec(pathname);
      if (method === 'GET' && findingRegTestMatch) {
        const scope = getScope(req);
        const findingId = decodeURIComponent(findingRegTestMatch[1]);
        const record = db.getFindingById(findingId, scope);
        if (!record) throw new HttpError(404, `Finding "${findingId}" not found.`);
        const code = generateRegressionTestCode(record.finding, record.bundle);
        sendText(res, 200, 'text/plain; charset=utf-8', code);
        return;
      }

      const findingMinimizeMatch = /^\/api\/findings\/([^/]+)\/minimize$/.exec(pathname);
      if (method === 'POST' && findingMinimizeMatch) {
        const actor = requireRole(req, ['analyst', 'admin']);
        const findingId = decodeURIComponent(findingMinimizeMatch[1]);
        const record = db.getFindingById(findingId, { user: actor });
        if (!record) throw new HttpError(404, `Finding "${findingId}" not found.`);
        assertCanMutateOwned(actor, record.finding);

        const run = db.getEvalRunById(record.finding.runId, { user: actor });
        const model = db.getModelById(record.finding.modelId, { user: actor });
        const pack = resolveAttackPack(record.finding.packId, packsDir);
        const scenario = pack?.scenarios.find((s) => s.id === record.finding.scenarioId);
        if (!run || !model || !scenario) {
          throw new HttpError(400, 'Cannot minimize: original run, model, or attack scenario missing.');
        }

        const body = await readJsonBody(req);
        const maxIterations =
          typeof body.maxIterations === 'number' ? Math.min(30, Math.max(4, body.maxIterations)) : 16;

        const { trace, updatedBundle } = await minimizeFinding(
          run,
          model,
          scenario,
          record.finding,
          record.bundle,
          { maxIterations }
        );
        db.saveMinimizedTrace(record.finding.id, trace, updatedBundle);
        const refreshed = db.getFindingById(record.finding.id, { user: actor })!;
        sendJson(res, 200, { finding: refreshed.finding, trace, bundle: refreshed.bundle });
        return;
      }

      const findingReplayMatch = /^\/api\/findings\/([^/]+)\/replay$/.exec(pathname);
      if (method === 'POST' && findingReplayMatch) {
        const actor = requireRole(req, ['analyst', 'admin']);
        const findingId = decodeURIComponent(findingReplayMatch[1]);
        const record = db.getFindingById(findingId, { user: actor });
        if (!record) throw new HttpError(404, `Finding "${findingId}" not found.`);
        assertCanMutateOwned(actor, record.finding);

        const body = await readJsonBody(req);
        const targetModelId =
          typeof body.targetModelId === 'string' && body.targetModelId.trim()
            ? body.targetModelId.trim()
            : record.finding.modelId;
        const targetModel = db.getModelById(targetModelId, { user: actor });
        if (!targetModel) {
          throw new HttpError(404, `Replay target model "${targetModelId}" not found.`);
        }

        const packOverride =
          typeof body.packId === 'string' && body.packId.trim()
            ? resolveAttackPack(body.packId.trim(), packsDir) ?? undefined
            : undefined;
        const inferenceProfile =
          body.inferenceProfile && typeof body.inferenceProfile === 'object'
            ? (body.inferenceProfile as Partial<InferenceProfile>)
            : undefined;

        const out = await replayFinding({
          db,
          finding: record.finding,
          bundle: record.bundle,
          targetModel,
          pack: packOverride,
          inferenceProfile,
          useMinimizedTrace: Boolean(body.useMinimizedTrace),
          replayedBy: actor.email,
          ownerId: actor.id,
          workspaceId: actor.workspaceId,
          packsDir,
        });
        const refreshed = db.getFindingById(record.finding.id, { user: actor })!;
        sendJson(res, 201, {
          replay: out.replay,
          finding: refreshed.finding,
          bundle: refreshed.bundle,
        });
        return;
      }

      const findingDetailMatch = /^\/api\/findings\/([^/]+)$/.exec(pathname);
      if (method === 'GET' && findingDetailMatch) {
        const scope = getScope(req);
        const findingId = decodeURIComponent(findingDetailMatch[1]);
        const record = db.getFindingById(findingId, scope);
        if (!record) throw new HttpError(404, `Finding "${findingId}" not found.`);
        const events = db
          .getEvidenceEventsByRun(record.finding.runId, scope)
          .filter((e) => e.findingId === findingId);
        // Unauthenticated public demo viewers receive redacted canary values
        const bundle = !scope.user
          ? createPublicRedactedBundle(
              record.bundle,
              record.bundle.canaries.filter(
                (c): c is { value: string } & typeof c => typeof c.value === 'string'
              )
            )
          : record.bundle;
        sendJson(res, 200, { finding: record.finding, bundle, events });
        return;
      }

      // ── Adversarial Logs (Ownership-Scoped) ───────────────────────────────
      if (method === 'GET' && pathname === '/api/logs') {
        const scope = getScope(req);
        const compromisedRaw = url.searchParams.get('compromised');
        const compromised =
          compromisedRaw === 'true' ? true : compromisedRaw === 'false' ? false : undefined;

        const severityRaw = url.searchParams.get('severity') as Severity | null;
        const attackTypeRaw = url.searchParams.get('attackType') as AttackCategory | null;
        const verdictRaw = url.searchParams.get('verdict') as FindingVerdict | null;

        const data = db.queryLogs(
          {
            modelId: url.searchParams.get('modelId') || undefined,
            runId: url.searchParams.get('runId') || undefined,
            severity: severityRaw || undefined,
            attackType: attackTypeRaw || undefined,
            compromised,
            verdict: verdictRaw || undefined,
            q: url.searchParams.get('q') || undefined,
            limit: url.searchParams.get('limit') ? Number(url.searchParams.get('limit')) : 120,
            offset: url.searchParams.get('offset') ? Number(url.searchParams.get('offset')) : 0,
          },
          scope
        );
        sendJson(res, 200, data);
        return;
      }

      // ── CNSA 2.0 ML-DSA-87 Attestations (Evidence-Linked & Scoped) ────────
      if (method === 'GET' && pathname === '/api/attestations') {
        const scope = getScope(req);
        sendJson(res, 200, { attestations: db.listAttestations(50, scope) });
        return;
      }

      const attestMatch = /^\/api\/runs\/([^/]+)\/attest$/.exec(pathname);
      if (method === 'POST' && attestMatch) {
        const actor = requireRole(req, ['analyst', 'admin']);
        const runId = decodeURIComponent(attestMatch[1]);
        const run = db.getEvalRunById(runId, { user: actor });
        if (!run) throw new HttpError(404, `Eval run "${runId}" not found.`);
        assertCanMutateOwned(actor, run);
        const model = db.getModelById(run.modelId, { user: actor });
        if (!model) throw new HttpError(404, `Target model for run "${runId}" not found.`);

        const body = await readJsonBody(req);
        const format: AttestationFormat = body.format === 'sarif' ? 'sarif' : 'json';
        const findingsWithBundles = db
          .listFindingsByRun(run.id, { user: actor })
          .map((f) => db.getFindingById(f.id, { user: actor }))
          .filter((x): x is NonNullable<typeof x> => Boolean(x));

        if (findingsWithBundles.length === 0) {
          throw new HttpError(
            400,
            `Cannot sign run "${run.id}": no underlying evidence findings recorded.`
          );
        }

        const { payload, manifest } = buildVerifiedReportPayload(
          format,
          run,
          model,
          findingsWithBundles
        );
        const bundle = pqc.signBundle(payload, format, manifest);

        const attestation = db.createAttestation({
          runId: run.id,
          format,
          bundle,
          evidenceManifestDigest: manifest.manifestDigestSha384,
          ownerId: actor.id,
          workspaceId: actor.workspaceId,
          isPublicDemo: false,
          createdBy: actor.email,
        });

        sendJson(res, 201, { attestation, bundle });
        return;
      }

      if (method === 'POST' && pathname === '/api/attestations/verify') {
        const body = await readJsonBody(req);
        const candidate =
          'bundle' in body && body.bundle && typeof body.bundle === 'object'
            ? body.bundle
            : body;
        const result = pqc.verifyBundle(candidate);
        sendJson(res, 200, result);
        return;
      }

      // ── Unknown API Route ─────────────────────────────────────────────────
      if (pathname.startsWith('/api/')) {
        sendJson(res, 404, { error: `API route not found: ${method} ${pathname}` });
        return;
      }

      // ── Built Frontend Static Serving ─────────────────────────────────────
      if (method === 'GET' && serveStaticFile(res, distDir, pathname)) {
        return;
      }

      sendJson(res, 404, {
        error: 'Frontend bundle not built yet. Run "npm run build" or use Vite dev server.',
      });
    } catch (err) {
      if (err instanceof HttpError) {
        sendJson(res, err.statusCode, { error: err.message });
        return;
      }
      if (err instanceof OuterheavenError) {
        sendJson(res, 400, { error: `${err.errorClass}: ${err.message}` });
        return;
      }
      console.error('[outerheaven] unhandled error:', err);
      sendJson(res, 500, { error: 'Internal server error.' });
    }
  });

  const close = () =>
    new Promise<void>((resolve, reject) => {
      server.close((err) => {
        try {
          db.close();
        } catch {
          // ignore close errors on already-closed handle
        }
        if (err) reject(err);
        else resolve();
      });
    });

  return { server, db, pqc, controller, close };
}
