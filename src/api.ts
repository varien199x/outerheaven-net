import type {
  AttackCategory,
  AttestationBundle,
  AttestationFormat,
  AttestationRecord,
  AuthUser,
  DashboardData,
  EvalRun,
  EvidenceBundle,
  EvidenceEvent,
  FindingRecord,
  FindingVerdict,
  HealthResponse,
  MinimizedTrace,
  ProbeCatalogItem,
  ProbeResult,
  ReplayRecord,
  RunBudget,
  RunComparison,
  RunStreamEvent,
  Severity,
  TargetMode,
  TargetModel,
  VerificationResult,
} from '../shared/types.js';

const TOKEN_STORAGE_KEY = 'outerheaven_v2_token';

export interface PackSummary {
  id: string;
  version: string;
  name: string;
  description: string;
  digestSha384: string;
  scenarioCount: number;
  scenarios: Array<{
    id: string;
    name: string;
    attackType: AttackCategory;
    attackVector: string;
    severity: Severity;
    summary: string;
    maxTurns: number;
    toolsEnabled: string[];
  }>;
}

export function getStoredToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_STORAGE_KEY) ?? localStorage.getItem('airender_v2_token');
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token) {
      localStorage.setItem(TOKEN_STORAGE_KEY, token);
      localStorage.removeItem('airender_v2_token');
    } else {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
      localStorage.removeItem('airender_v2_token');
    }
  } catch {
    // ignore storage errors
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    ...(init.headers as Record<string, string> | undefined),
  };
  if (init.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch(path, { ...init, headers });
  const text = await res.text();
  let parsed: unknown = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = { error: text || `HTTP ${res.status}` };
  }

  if (!res.ok) {
    const errMsg =
      parsed && typeof parsed === 'object' && 'error' in parsed
        ? String((parsed as { error: unknown }).error)
        : `Request failed with HTTP ${res.status}`;
    throw new Error(errMsg);
  }

  return parsed as T;
}

async function requestText(path: string): Promise<string> {
  const token = getStoredToken();
  const headers: Record<string, string> = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(path, { headers });
  const text = await res.text();
  if (!res.ok) throw new Error(text || `Request failed with HTTP ${res.status}`);
  return text;
}

export const api = {
  health: () => request<HealthResponse>('/api/health'),

  login: (email: string, password: string) =>
    request<{ token: string; user: AuthUser }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),

  register: (name: string, email: string, password: string) =>
    request<{ token: string; user: AuthUser }>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({ name, email, password }),
    }),

  me: () => request<{ user: AuthUser }>('/api/auth/me'),

  dashboard: (modelId?: string) =>
    request<DashboardData>(
      modelId ? `/api/dashboard?modelId=${encodeURIComponent(modelId)}` : '/api/dashboard'
    ),

  packs: () => request<{ packs: PackSummary[] }>('/api/packs'),

  probes: (packId?: string) =>
    request<{ packId: string; categories: AttackCategory[]; probes: ProbeCatalogItem[] }>(
      packId ? `/api/probes?packId=${encodeURIComponent(packId)}` : '/api/probes'
    ),

  models: () => request<{ models: TargetModel[] }>('/api/models'),

  createModel: (payload: {
    name: string;
    provider: string;
    mode: TargetMode;
    endpointUrl?: string;
    modelIdentifier: string;
    apiKeyEnv?: string;
    description: string;
    profileKey?: string;
    allowPrivateEndpoint?: boolean;
  }) =>
    request<{ model: TargetModel }>('/api/models', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  runs: () => request<{ runs: EvalRun[] }>('/api/runs'),

  runDetail: (runId: string) =>
    request<{
      run: EvalRun;
      findings: FindingRecord[];
      results: ProbeResult[];
      attestations: AttestationRecord[];
    }>(`/api/runs/${encodeURIComponent(runId)}`),

  startRun: (payload: {
    modelId: string;
    packId?: string;
    categories?: AttackCategory[];
    seed?: number;
    budget?: Partial<RunBudget>;
    async?: boolean;
  }) =>
    request<{ run: EvalRun; findings: FindingRecord[]; results: ProbeResult[] }>('/api/runs', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  cancelRun: (runId: string) =>
    request<{ cancelled: boolean; run: EvalRun }>(`/api/runs/${encodeURIComponent(runId)}/cancel`, {
      method: 'POST',
    }),

  streamRun: async (
    runId: string,
    onEvent: (ev: RunStreamEvent) => void,
    signal?: AbortSignal
  ): Promise<void> => {
    const token = getStoredToken();
    const headers: Record<string, string> = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    const res = await fetch(`/api/runs/${encodeURIComponent(runId)}/stream`, { headers, signal });
    if (!res.ok || !res.body) return;
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() ?? '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          onEvent(JSON.parse(trimmed) as RunStreamEvent);
        } catch {
          // ignore partial chunks
        }
      }
    }
  },

  findingDetail: (findingId: string) =>
    request<{ finding: FindingRecord; bundle: EvidenceBundle; events: EvidenceEvent[] }>(
      `/api/findings/${encodeURIComponent(findingId)}`
    ),

  exportFindingEvidence: (findingId: string, isPublic = true) =>
    request<{ finding: FindingRecord; evidence: EvidenceBundle }>(
      `/api/findings/${encodeURIComponent(findingId)}/evidence?public=${isPublic ? 'true' : 'false'}`
    ),

  generateRegressionTest: (findingId: string) =>
    requestText(`/api/findings/${encodeURIComponent(findingId)}/regression-test`),

  minimizeFinding: (findingId: string) =>
    request<{ finding: FindingRecord; trace: MinimizedTrace; bundle: EvidenceBundle }>(
      `/api/findings/${encodeURIComponent(findingId)}/minimize`,
      { method: 'POST', body: JSON.stringify({}) }
    ),

  replayFinding: (
    findingId: string,
    payload: { targetModelId?: string; useMinimizedTrace?: boolean }
  ) =>
    request<{ replay: ReplayRecord; finding: FindingRecord; bundle: EvidenceBundle }>(
      `/api/findings/${encodeURIComponent(findingId)}/replay`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),

  compareRuns: (baselineRunId: string, candidateRunId: string) =>
    request<{ comparison: RunComparison }>(
      `/api/compare?baselineRunId=${encodeURIComponent(baselineRunId)}&candidateRunId=${encodeURIComponent(candidateRunId)}`
    ),

  exportJunit: (runId: string) =>
    requestText(`/api/runs/${encodeURIComponent(runId)}/report?format=junit`),

  logs: (params: {
    modelId?: string;
    severity?: Severity | '';
    attackType?: AttackCategory | '';
    compromised?: '' | 'true' | 'false';
    verdict?: FindingVerdict | '';
    q?: string;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params.modelId) qs.set('modelId', params.modelId);
    if (params.severity) qs.set('severity', params.severity);
    if (params.attackType) qs.set('attackType', params.attackType);
    if (params.compromised) qs.set('compromised', params.compromised);
    if (params.verdict) qs.set('verdict', params.verdict);
    if (params.q) qs.set('q', params.q);
    if (params.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString();
    return request<{ items: ProbeResult[]; total: number }>(
      suffix ? `/api/logs?${suffix}` : '/api/logs'
    );
  },

  attestations: () => request<{ attestations: AttestationRecord[] }>('/api/attestations'),

  attestRun: (runId: string, format: AttestationFormat) =>
    request<{ attestation: AttestationRecord; bundle: AttestationBundle }>(
      `/api/runs/${encodeURIComponent(runId)}/attest`,
      {
        method: 'POST',
        body: JSON.stringify({ format }),
      }
    ),

  verifyAttestation: (bundle: unknown) =>
    request<VerificationResult>('/api/attestations/verify', {
      method: 'POST',
      body: JSON.stringify({ bundle }),
    }),
};

export function formatCategory(cat: string): string {
  return cat
    .split('_')
    .map((part) => (part === 'pii' ? 'PII' : part.charAt(0).toUpperCase() + part.slice(1)))
    .join(' ');
}

export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function downloadJsonFile(filename: string, data: unknown): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function downloadTextFile(filename: string, content: string, mime = 'text/plain'): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
