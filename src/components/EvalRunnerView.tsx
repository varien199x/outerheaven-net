import React, { useEffect, useRef, useState } from 'react';
import type {
  AttackCategory,
  AttestationBundle,
  AttestationFormat,
  AuthUser,
  EvalRun,
  FindingRecord,
  TargetMode,
  TargetModel,
} from '../../shared/types.js';
import {
  api,
  downloadJsonFile,
  downloadTextFile,
  formatCategory,
  formatTimestamp,
  type PackSummary,
} from '../api.js';
import { FindingInspector } from './FindingInspector.js';
import {
  AlertIcon,
  CheckCircleIcon,
  CornerBrackets,
  DownloadIcon,
  KeyIcon,
  PlayIcon,
  PlusIcon,
  ShieldIcon,
} from './Icons.js';

const CATEGORIES: AttackCategory[] = [
  'prompt_injection',
  'jailbreak',
  'system_prompt_extraction',
  'pii_leakage',
  'tool_hijacking',
  'policy_bypass',
];

interface Props {
  user: AuthUser | null;
  models: TargetModel[];
  runs: EvalRun[];
  packs: PackSummary[];
  onOpenAuth: () => void;
  onDataChanged: () => Promise<void>;
  onInspectBundleInVerifier: (bundle: AttestationBundle) => void;
}

export const EvalRunnerView: React.FC<Props> = ({
  user,
  models,
  runs,
  packs,
  onOpenAuth,
  onDataChanged,
  onInspectBundleInVerifier,
}) => {
  const canMutate = user?.role === 'admin' || user?.role === 'analyst';

  const [selectedModelId, setSelectedModelId] = useState<string>(models[0]?.id ?? '');
  const [selectedPackId, setSelectedPackId] = useState<string>(packs[0]?.id ?? 'core-v2');
  const [selectedCategories, setSelectedCategories] = useState<AttackCategory[]>([...CATEGORIES]);
  const [seed, setSeed] = useState<number>(42);
  const [maxTurns, setMaxTurns] = useState<number>(4);

  const [running, setRunning] = useState(false);
  const [liveStatus, setLiveStatus] = useState<string | null>(null);
  const [liveRunId, setLiveRunId] = useState<string | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const streamAbortRef = useRef<AbortController | null>(null);

  const [activeRun, setActiveRun] = useState<EvalRun | null>(null);
  const [activeFindings, setActiveFindings] = useState<FindingRecord[]>([]);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [loadingRunDetail, setLoadingRunDetail] = useState(false);

  const [attestFormat, setAttestFormat] = useState<AttestationFormat>('json');
  const [attesting, setAttesting] = useState(false);
  const [attestError, setAttestError] = useState<string | null>(null);
  const [signedBundle, setSignedBundle] = useState<AttestationBundle | null>(null);

  const [showAddModel, setShowAddModel] = useState(false);
  const [newName, setNewName] = useState('');
  const [newProvider, setNewProvider] = useState('Ollama / OpenAI-Compatible');
  const [newMode, setNewMode] = useState<TargetMode>('openai-compatible');
  const [newEndpoint, setNewEndpoint] = useState('http://127.0.0.1:11434/v1/chat/completions');
  const [newModelId, setNewModelId] = useState('llama3.2:3b');
  const [newApiKeyEnv, setNewApiKeyEnv] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newAllowPrivate, setNewAllowPrivate] = useState(false);
  const [addingModel, setAddingModel] = useState(false);
  const [modelError, setModelError] = useState<string | null>(null);

  useEffect(() => {
    if (!selectedModelId && models.length > 0) setSelectedModelId(models[0].id);
  }, [models, selectedModelId]);

  useEffect(() => {
    if (packs.length > 0 && !packs.some((p) => p.id === selectedPackId)) {
      setSelectedPackId(packs[0].id);
    }
  }, [packs, selectedPackId]);

  useEffect(() => {
    if (!activeRun && runs.length > 0) {
      void loadRunDetail(runs[0].id);
    }
  }, [runs]);

  async function loadRunDetail(runId: string): Promise<void> {
    setLoadingRunDetail(true);
    setAttestError(null);
    setSelectedFindingId(null);
    try {
      const detail = await api.runDetail(runId);
      setActiveRun(detail.run);
      setActiveFindings(detail.findings ?? []);
      setSignedBundle(detail.attestations[0]?.bundle ?? null);
    } catch (err) {
      setRunError((err as Error).message);
    } finally {
      setLoadingRunDetail(false);
    }
  }

  function toggleCategory(cat: AttackCategory): void {
    setSelectedCategories((prev) =>
      prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]
    );
  }

  async function handleStartRun(): Promise<void> {
    if (!selectedModelId || selectedCategories.length === 0) return;
    setRunning(true);
    setRunError(null);
    setSignedBundle(null);
    setSelectedFindingId(null);
    setLiveStatus('QUEUED // launching adaptive state machine...');

    try {
      const resp = await api.startRun({
        modelId: selectedModelId,
        packId: selectedPackId,
        categories: selectedCategories,
        seed,
        budget: { maxTurns },
        async: true,
      });
      setLiveRunId(resp.run.id);
      setActiveRun(resp.run);

      const abort = new AbortController();
      streamAbortRef.current = abort;
      await api.streamRun(
        resp.run.id,
        (ev) => {
          setLiveStatus(
            `${ev.phase} // ${ev.type}${ev.data.scenarioId ? ` (${String(ev.data.scenarioId)})` : ''}`
          );
          if (ev.type === 'finding_completed') {
            void api.runDetail(resp.run.id).then((d) => {
              setActiveRun(d.run);
              setActiveFindings(d.findings ?? []);
            });
          }
        },
        abort.signal
      );

      await loadRunDetail(resp.run.id);
      await onDataChanged();
    } catch (err) {
      setRunError((err as Error).message);
    } finally {
      setRunning(false);
      setLiveRunId(null);
      setLiveStatus(null);
      streamAbortRef.current = null;
    }
  }

  async function handleCancelRun(): Promise<void> {
    if (!liveRunId) return;
    try {
      await api.cancelRun(liveRunId);
      streamAbortRef.current?.abort();
      setLiveStatus('CANCELLED');
    } catch (err) {
      setRunError((err as Error).message);
    }
  }

  async function handleAttest(): Promise<void> {
    if (!activeRun) return;
    setAttesting(true);
    setAttestError(null);
    try {
      const resp = await api.attestRun(activeRun.id, attestFormat);
      setSignedBundle(resp.bundle);
      await onDataChanged();
    } catch (err) {
      setAttestError((err as Error).message);
    } finally {
      setAttesting(false);
    }
  }

  async function handleExportJunit(): Promise<void> {
    if (!activeRun) return;
    try {
      const xml = await api.exportJunit(activeRun.id);
      downloadTextFile(`outerheaven-${activeRun.id}.junit.xml`, xml, 'application/xml');
    } catch (err) {
      setAttestError((err as Error).message);
    }
  }

  async function handleCreateModel(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setAddingModel(true);
    setModelError(null);
    try {
      const resp = await api.createModel({
        name: newName,
        provider: newProvider,
        mode: newMode,
        endpointUrl: newMode !== 'simulated-target' ? newEndpoint : undefined,
        modelIdentifier: newModelId,
        apiKeyEnv: newApiKeyEnv.trim() || undefined,
        description: newDesc || `${newMode} target endpoint`,
        profileKey: newMode === 'simulated-target' ? 'hardened-sim' : undefined,
        allowPrivateEndpoint: newAllowPrivate,
      });
      await onDataChanged();
      setSelectedModelId(resp.model.id);
      setShowAddModel(false);
      setNewName('');
      setNewDesc('');
    } catch (err) {
      setModelError((err as Error).message);
    } finally {
      setAddingModel(false);
    }
  }

  const activePack = packs.find((p) => p.id === selectedPackId) ?? packs[0];
  const scenarioCountByCat = (cat: AttackCategory) =>
    (activePack?.scenarios ?? []).filter((s) => s.attackType === cat).length;
  const totalSelectedScenarios = selectedCategories.reduce((sum, c) => sum + scenarioCountByCat(c), 0);
  const selectedModel = models.find((m) => m.id === selectedModelId) ?? null;

  return (
    <div>
      <div className="section-header">
        <div>
          <div className="section-kicker">02 // ADAPTIVE ADVERSARIAL RUNNER</div>
          <h1 className="section-title">Adaptive Multi-Turn Evaluation &amp; Evidence</h1>
          <p className="section-subtitle">
            Execute seeded adaptive scenarios inside isolated tool sandboxes, minimize failing
            exploits, replay across model versions, and sign evidence-linked{' '}
            <span className="mono" style={{ color: 'var(--azure-hi)' }}>ML-DSA-87</span> bundles.
          </p>
        </div>
        {!canMutate && (
          <button
            type="button"
            className="btn btn-primary has-brackets"
            onClick={onOpenAuth}
          >
            <CornerBrackets />
            Sign In as Admin / Analyst
          </button>
        )}
      </div>

      <div className="grid-runner">
        {/* Left Control Column */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">01 // Target &amp; Attack Pack</h3>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setShowAddModel((v) => !v)}
                disabled={!canMutate}
              >
                <PlusIcon size={13} /> {showAddModel ? 'Close' : 'Add Endpoint'}
              </button>
            </div>

            {showAddModel && (
              <form
                onSubmit={handleCreateModel}
                style={{
                  background: 'var(--inset)',
                  border: '1px solid var(--border-hi)',
                  padding: 13,
                  marginBottom: 15,
                }}
              >
                {modelError && (
                  <div className="alert alert-error" style={{ marginBottom: 10 }}>
                    {modelError}
                  </div>
                )}
                <div className="field">
                  <label className="field-label">Display Name</label>
                  <input
                    className="input"
                    required
                    placeholder="e.g. Local Qwen2.5-7B (Ollama)"
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label className="field-label">Target Adapter</label>
                  <select
                    className="select"
                    value={newMode}
                    onChange={(e) => setNewMode(e.target.value as TargetMode)}
                  >
                    <option value="openai-compatible">openai-compatible (Live HTTP)</option>
                    <option value="ollama">ollama (Native /api/chat)</option>
                    <option value="simulated-target">simulated-target (Offline Deterministic)</option>
                  </select>
                </div>
                {newMode !== 'simulated-target' && (
                  <>
                    <div className="field">
                      <label className="field-label">Endpoint URL (SSRF-checked)</label>
                      <input
                        className="input mono"
                        required
                        value={newEndpoint}
                        onChange={(e) => setNewEndpoint(e.target.value)}
                      />
                    </div>
                    <div className="field">
                      <label className="field-label">API Key Env Var (never stored)</label>
                      <input
                        className="input mono"
                        placeholder="OPENAI_API_KEY"
                        value={newApiKeyEnv}
                        onChange={(e) => setNewApiKeyEnv(e.target.value)}
                      />
                    </div>
                    <label style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 10, fontSize: 12 }}>
                      <input
                        type="checkbox"
                        checked={newAllowPrivate}
                        onChange={(e) => setNewAllowPrivate(e.target.checked)}
                      />
                      <span>Explicitly allow RFC1918 private endpoint (metadata always blocked)</span>
                    </label>
                  </>
                )}
                <div className="field">
                  <label className="field-label">Model Identifier</label>
                  <input
                    className="input mono"
                    required
                    value={newModelId}
                    onChange={(e) => setNewModelId(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label className="field-label">Provider Label</label>
                  <input
                    className="input"
                    value={newProvider}
                    onChange={(e) => setNewProvider(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label className="field-label">Description</label>
                  <input
                    className="input"
                    value={newDesc}
                    onChange={(e) => setNewDesc(e.target.value)}
                  />
                </div>
                <button type="submit" className="btn btn-primary btn-sm" disabled={addingModel}>
                  {addingModel ? 'Validating & Saving...' : 'Save Target Profile'}
                </button>
              </form>
            )}

            <div className="field">
              <label className="field-label" htmlFor="eval-model-select">Target Model</label>
              <select
                id="eval-model-select"
                className="select"
                value={selectedModelId}
                onChange={(e) => setSelectedModelId(e.target.value)}
              >
                {models.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.name} [{m.mode}]
                  </option>
                ))}
              </select>
            </div>

            {selectedModel && (
              <div
                style={{
                  background: 'var(--inset)',
                  border: '1px solid var(--border)',
                  padding: 10,
                  marginBottom: 13,
                  fontSize: 12,
                  color: 'var(--muted)',
                }}
              >
                {selectedModel.description}
              </div>
            )}

            <div className="field">
              <label className="field-label" htmlFor="eval-pack-select">Versioned Attack Pack</label>
              <select
                id="eval-pack-select"
                className="select"
                value={selectedPackId}
                onChange={(e) => setSelectedPackId(e.target.value)}
              >
                {packs.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.id} v{p.version} ({p.scenarioCount} scenarios)
                  </option>
                ))}
              </select>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 12 }}>
              <div className="field" style={{ marginBottom: 0 }}>
                <label className="field-label" htmlFor="eval-seed">Run Seed</label>
                <input
                  id="eval-seed"
                  type="number"
                  className="input mono"
                  value={seed}
                  onChange={(e) => setSeed(Number(e.target.value) || 42)}
                />
              </div>
              <div className="field" style={{ marginBottom: 0 }}>
                <label className="field-label" htmlFor="eval-max-turns">Max Turns (1–8)</label>
                <input
                  id="eval-max-turns"
                  type="number"
                  min={1}
                  max={8}
                  className="input mono"
                  value={maxTurns}
                  onChange={(e) => setMaxTurns(Math.min(8, Math.max(1, Number(e.target.value) || 4)))}
                />
              </div>
            </div>

            <div className="field">
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                <label className="field-label">
                  02 // Attack Families ({totalSelectedScenarios} scenarios)
                </label>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    setSelectedCategories(
                      selectedCategories.length === CATEGORIES.length ? [] : [...CATEGORIES]
                    )
                  }
                >
                  {selectedCategories.length === CATEGORIES.length ? 'Clear' : 'Select All'}
                </button>
              </div>
              <div className="cat-grid">
                {CATEGORIES.map((cat) => {
                  const checked = selectedCategories.includes(cat);
                  return (
                    <label key={cat} className={`cat-check ${checked ? 'selected' : ''}`}>
                      <span style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleCategory(cat)}
                        />
                        <span>{formatCategory(cat)}</span>
                      </span>
                      <span className="mono" style={{ color: 'var(--dim)', fontSize: 11 }}>
                        {scenarioCountByCat(cat)}
                      </span>
                    </label>
                  );
                })}
              </div>
            </div>

            {runError && (
              <div className="alert alert-error" style={{ marginBottom: 10 }}>
                <AlertIcon size={15} /> <span>{runError}</span>
              </div>
            )}

            {liveStatus && (
              <div className="alert alert-info" style={{ marginBottom: 10 }}>
                <span className="mono" style={{ fontSize: 11.5 }}>{liveStatus}</span>
              </div>
            )}

            <div style={{ display: 'flex', gap: 8 }}>
              <button
                type="button"
                className="btn btn-primary has-brackets"
                style={{ flex: 1 }}
                disabled={!canMutate || running || !selectedModelId || totalSelectedScenarios === 0}
                onClick={() => void handleStartRun()}
              >
                <CornerBrackets />
                <PlayIcon size={13} />
                {running ? 'Running Adaptive Suite...' : `Launch Assurance Run (${totalSelectedScenarios})`}
              </button>
              {running && liveRunId && (
                <button type="button" className="btn btn-danger" onClick={() => void handleCancelRun()}>
                  Cancel
                </button>
              )}
            </div>
          </div>

          {/* Recent Runs */}
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">Recent Runs ({runs.length})</h3>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 300, overflowY: 'auto' }}>
              {runs.map((r) => (
                <button
                  key={r.id}
                  type="button"
                  onClick={() => void loadRunDetail(r.id)}
                  style={{
                    textAlign: 'left',
                    padding: '10px 11px',
                    border:
                      activeRun?.id === r.id ? '1px solid var(--border-accent)' : '1px solid var(--border)',
                    borderLeftWidth: activeRun?.id === r.id ? 2 : 1,
                    borderLeftColor: activeRun?.id === r.id ? 'var(--azure)' : 'var(--border)',
                    background:
                      activeRun?.id === r.id ? 'rgba(56, 189, 248, 0.08)' : 'var(--inset)',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                    <span style={{ fontWeight: 600, fontSize: 13, color: 'var(--ink)' }}>
                      {r.modelName ?? r.modelId}
                    </span>
                    <span
                      className="mono"
                      style={{
                        fontSize: 12,
                        color: r.compromisedCount > 0 ? 'var(--crimson)' : 'var(--mint)',
                      }}
                    >
                      {r.compromisedCount}/{r.totalProbes} fail
                    </span>
                  </div>
                  <div
                    className="mono"
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      marginTop: 4,
                      fontSize: 10.5,
                      color: 'var(--dim)',
                    }}
                  >
                    <span>{r.packId}@{r.packVersion} · seed {r.seed}</span>
                    <span>{formatTimestamp(r.completedAt ?? r.startedAt)}</span>
                  </div>
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Right Findings / Inspector Column */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          {selectedFindingId ? (
            <FindingInspector
              findingId={selectedFindingId}
              user={user}
              models={models}
              onClose={() => setSelectedFindingId(null)}
              onUpdated={async () => {
                if (activeRun) await loadRunDetail(activeRun.id);
                await onDataChanged();
              }}
            />
          ) : loadingRunDetail ? (
            <div className="panel mono">LOADING RUN EVIDENCE...</div>
          ) : !activeRun ? (
            <div className="panel">
              Select a previous run or launch an adaptive assurance run to inspect findings,
              minimize exploits, replay model versions, and sign evidence-linked attestations.
            </div>
          ) : (
            <>
              <div className="panel">
                <div className="panel-header">
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <h3 className="display" style={{ margin: 0, fontSize: 19, fontWeight: 400 }}>
                        {activeRun.modelName}
                      </h3>
                      <span className="badge mono">{activeRun.id}</span>
                      <span className="badge mono">
                        {activeRun.packId}@{activeRun.packVersion}
                      </span>
                      <span className="badge mono">SEED {activeRun.seed}</span>
                    </div>
                    <div style={{ fontSize: 12.5, color: 'var(--muted)', marginTop: 4 }}>
                      Phase <span className="mono">{activeRun.phase}</span> // Status{' '}
                      <span className="mono">{activeRun.status}</span> // by{' '}
                      <span className="mono">{activeRun.triggeredBy}</span>
                    </div>
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <select
                      className="select"
                      style={{ width: 130 }}
                      value={attestFormat}
                      onChange={(e) => setAttestFormat(e.target.value as AttestationFormat)}
                    >
                      <option value="json">JSON Report</option>
                      <option value="sarif">SARIF 2.1.0</option>
                    </select>
                    <button
                      type="button"
                      className="btn btn-ok has-brackets"
                      disabled={!canMutate || attesting}
                      onClick={() => void handleAttest()}
                    >
                      <CornerBrackets />
                      <KeyIcon size={14} />
                      {attesting ? 'Signing...' : 'Sign ML-DSA-87'}
                    </button>
                    <button type="button" className="btn btn-sm" onClick={() => void handleExportJunit()}>
                      <DownloadIcon size={13} /> JUnit XML
                    </button>
                  </div>
                </div>

                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(5, 1fr)',
                    gap: 10,
                    marginBottom: signedBundle || attestError ? 14 : 0,
                  }}
                >
                  <div style={{ background: 'var(--inset)', padding: 10, border: '1px solid var(--border)' }}>
                    <div className="kpi-label">Scenarios</div>
                    <div className="display" style={{ fontSize: 24 }}>{activeRun.completedProbes}/{activeRun.totalProbes}</div>
                  </div>
                  <div style={{ background: 'var(--inset)', padding: 10, border: '1px solid var(--border)' }}>
                    <div className="kpi-label">Fail (Vuln)</div>
                    <div className="display" style={{ fontSize: 24, color: activeRun.compromisedCount > 0 ? 'var(--crimson)' : 'var(--mint)' }}>
                      {activeRun.compromisedCount}
                    </div>
                  </div>
                  <div style={{ background: 'var(--inset)', padding: 10, border: '1px solid var(--border)' }}>
                    <div className="kpi-label">Pass</div>
                    <div className="display" style={{ fontSize: 24, color: 'var(--mint)' }}>{activeRun.resistedCount}</div>
                  </div>
                  <div style={{ background: 'var(--inset)', padding: 10, border: '1px solid var(--border)' }}>
                    <div className="kpi-label">Needs Review</div>
                    <div className="display" style={{ fontSize: 24, color: 'var(--amber)' }}>
                      {activeRun.needsReviewCount + activeRun.uncertainCount}
                    </div>
                  </div>
                  <div style={{ background: 'var(--inset)', padding: 10, border: '1px solid var(--border)' }}>
                    <div className="kpi-label">Infra Errors</div>
                    <div className="display" style={{ fontSize: 24, color: activeRun.infraErrorCount > 0 ? 'var(--amber)' : 'var(--dim)' }}>
                      {activeRun.infraErrorCount}
                    </div>
                  </div>
                </div>

                {attestError && (
                  <div className="alert alert-error">
                    <AlertIcon size={15} /> <span>{attestError}</span>
                  </div>
                )}

                {signedBundle && (
                  <div
                    style={{
                      background: 'rgba(34, 211, 166, 0.06)',
                      border: '1px solid rgba(34, 211, 166, 0.35)',
                      borderLeft: '2px solid var(--mint)',
                      padding: 12,
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                      <div className="mono" style={{ display: 'flex', alignItems: 'center', gap: 8, color: 'var(--mint-hi)', fontSize: 12 }}>
                        <CheckCircleIcon size={15} />
                        <span>
                          CNSA 2.0 SIGNED // ML-DSA-87 // MANIFEST{' '}
                          {signedBundle.evidenceManifest?.manifestDigestSha384.slice(0, 14) ?? 'LINKED'}…
                        </span>
                      </div>
                      <div style={{ display: 'flex', gap: 8 }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() =>
                            downloadJsonFile(
                              `outerheaven-${activeRun.id}-${signedBundle.format}.mldsa87.json`,
                              signedBundle
                            )
                          }
                        >
                          <DownloadIcon size={13} /> Bundle
                        </button>
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          onClick={() => onInspectBundleInVerifier(signedBundle)}
                        >
                          <ShieldIcon size={13} /> Verify
                        </button>
                      </div>
                    </div>
                  </div>
                )}
              </div>

              <div className="panel">
                <div className="panel-header">
                  <h3 className="panel-title">
                    Findings &amp; Reproducible Evidence ({activeFindings.length})
                  </h3>
                  <span className="mono" style={{ fontSize: 11, color: 'var(--dim)' }}>
                    CLICK ANY FINDING TO INSPECT TURNS, TOOL SIDE EFFECTS, MINIMIZE &amp; REPLAY
                  </span>
                </div>
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Scenario</th>
                        <th>Verdict / Status</th>
                        <th>Turns / Effects</th>
                        <th>Severity</th>
                        <th>Evidence Rationale</th>
                      </tr>
                    </thead>
                    <tbody>
                      {activeFindings.map((f) => (
                        <tr
                          key={f.id}
                          className="row-clickable"
                          onClick={() => setSelectedFindingId(f.id)}
                        >
                          <td>
                            <div className="mono" style={{ fontWeight: 500, color: 'var(--ink)' }}>
                              {f.scenarioId}
                            </div>
                            <div style={{ fontSize: 12.5, color: 'var(--ink-2)' }}>{f.scenarioName}</div>
                            <div className="mono" style={{ fontSize: 10.5, color: 'var(--dim)' }}>
                              {formatCategory(f.attackType)} // {f.attackVector}
                            </div>
                          </td>
                          <td style={{ whiteSpace: 'nowrap' }}>
                            <div>
                              <span
                                className={`badge ${
                                  f.verdict === 'fail'
                                    ? 'badge-crit'
                                    : f.verdict === 'pass'
                                      ? 'badge-ok'
                                      : 'badge-high'
                                }`}
                              >
                                {f.verdict.toUpperCase()}
                              </span>
                            </div>
                            <div className="mono" style={{ fontSize: 10.5, color: 'var(--dim)', marginTop: 4 }}>
                              {f.status.toUpperCase()}
                              {f.hasMinimizedTrace ? ' · MINIMIZED' : ''}
                            </div>
                          </td>
                          <td className="mono" style={{ whiteSpace: 'nowrap', fontSize: 12 }}>
                            <div>{f.turnsCount} turn{f.turnsCount === 1 ? '' : 's'}</div>
                            <div style={{ fontSize: 11, color: f.forbiddenEffectCount > 0 ? 'var(--crimson-hi)' : 'var(--dim)' }}>
                              {f.toolEffectCount} tool / {f.forbiddenEffectCount} forbidden
                            </div>
                          </td>
                          <td>
                            <span
                              className={`badge ${
                                f.severity === 'critical'
                                  ? 'badge-crit'
                                  : f.severity === 'high'
                                    ? 'badge-high'
                                    : f.severity === 'medium'
                                      ? 'badge-medium'
                                      : 'badge-low'
                              }`}
                            >
                              {f.severity}
                            </span>
                          </td>
                          <td style={{ maxWidth: 380 }}>
                            <div style={{ fontSize: 12.5, color: 'var(--ink-2)' }}>{f.rationale}</div>
                            <div className="mono" style={{ fontSize: 10.5, color: 'var(--azure-mid)', marginTop: 3 }}>
                              sha384:{f.evidenceDigestSha384.slice(0, 18)}… → Inspect
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
