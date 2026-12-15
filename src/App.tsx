import React, { useCallback, useEffect, useState } from 'react';
import type {
  AttestationBundle,
  AttestationRecord,
  AuthUser,
  DashboardData,
  EvalRun,
  HealthResponse,
  TargetModel,
} from '../shared/types.js';
import { api, getStoredToken, setStoredToken, type PackSummary } from './api.js';
import { AuthModal } from './components/AuthModal.js';
import { EvalRunnerView } from './components/EvalRunnerView.js';
import {
  ChiralBrandMark,
  CornerBrackets,
  GraphIcon,
  KeyIcon,
  LogsIcon,
  PlayIcon,
  RefreshIcon,
  UserIcon,
} from './components/Icons.js';
import { LogsView } from './components/LogsView.js';
import { OverviewView } from './components/OverviewView.js';
import { PqcVerifierView } from './components/PqcVerifierView.js';
import { RunComparisonView } from './components/RunComparisonView.js';

type ActiveTab = 'overview' | 'eval' | 'compare' | 'logs' | 'verifier';

const NAV_ITEMS: Array<{ id: ActiveTab; label: string; icon: React.ReactNode }> = [
  { id: 'overview', label: 'Overview', icon: <GraphIcon size={14} /> },
  { id: 'eval', label: 'Assurance Runner', icon: <PlayIcon size={13} /> },
  { id: 'compare', label: 'Compare Runs', icon: <RefreshIcon size={13} /> },
  { id: 'logs', label: 'Adversarial Logs', icon: <LogsIcon size={14} /> },
  { id: 'verifier', label: 'PQC Verifier', icon: <KeyIcon size={14} /> },
];

export const App: React.FC = () => {
  const [tab, setTab] = useState<ActiveTab>('overview');
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [showAuthModal, setShowAuthModal] = useState(false);

  const [selectedModelId, setSelectedModelId] = useState('');
  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [models, setModels] = useState<TargetModel[]>([]);
  const [runs, setRuns] = useState<EvalRun[]>([]);
  const [packs, setPacks] = useState<PackSummary[]>([]);
  const [attestations, setAttestations] = useState<AttestationRecord[]>([]);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const [verifierBundle, setVerifierBundle] = useState<AttestationBundle | null>(null);

  const loadAll = useCallback(async (modelFilter: string) => {
    setLoading(true);
    setError(null);
    try {
      const [h, d, m, r, pk, a] = await Promise.all([
        api.health(),
        api.dashboard(modelFilter || undefined),
        api.models(),
        api.runs(),
        api.packs(),
        api.attestations(),
      ]);
      setHealth(h);
      setDashboard(d);
      setModels(m.models);
      setRuns(r.runs);
      setPacks(pk.packs);
      setAttestations(a.attestations);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll(selectedModelId);
  }, [loadAll, selectedModelId, user]);

  useEffect(() => {
    if (!getStoredToken()) return;
    api
      .me()
      .then((res) => setUser(res.user))
      .catch(() => {
        setStoredToken(null);
        setUser(null);
      });
  }, []);

  const handleDataChanged = useCallback(async () => {
    await loadAll(selectedModelId);
    setRefreshKey((k) => k + 1);
  }, [loadAll, selectedModelId]);

  function handleLogout(): void {
    setStoredToken(null);
    setUser(null);
  }

  function handleInspectBundleInVerifier(bundle: AttestationBundle): void {
    setVerifierBundle(bundle);
    setTab('verifier');
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <div className="brand-mark">
              <ChiralBrandMark size={18} />
            </div>
            <div className="brand-title">
              <span className="brand-wordmark">OUTERHEAVEN</span>
              <span className="brand-version">V2.0 // ADAPTIVE ASSURANCE</span>
            </div>
          </div>

          <nav className="nav-tabs" aria-label="Workbench views">
            {NAV_ITEMS.map((item) => {
              const isOn = tab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`chip ${isOn ? 'on has-brackets' : ''}`}
                  onClick={() => setTab(item.id)}
                >
                  {isOn && <CornerBrackets />}
                  {item.icon}
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>

          <div className="topbar-right">
            {health && (
              <div
                className="pqc-pill"
                title={`CNSA 2.0 Signer: ${health.pqc.algorithm} (${health.pqc.standard}) + ${health.pqc.hashAlgorithm}`}
              >
                <span className="pqc-dot" />
                <span style={{ color: 'var(--ink-2)' }}>{health.pqc.algorithm}</span>
                <span style={{ color: 'var(--faint)' }}>//</span>
                <span style={{ color: 'var(--azure-mid)' }}>
                  {health.pqc.keyFingerprint.slice(0, 10)}
                </span>
              </div>
            )}

            {user ? (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span className="badge" title={user.email}>
                  <UserIcon size={12} />
                  {user.name} // <strong style={{ color: 'var(--azure)' }}>{user.role}</strong>
                </span>
                <button type="button" className="btn btn-sm" onClick={handleLogout}>
                  Sign Out
                </button>
              </div>
            ) : (
              <button
                type="button"
                className="btn btn-primary btn-sm has-brackets"
                onClick={() => setShowAuthModal(true)}
              >
                <CornerBrackets />
                <UserIcon size={13} /> Sign In
              </button>
            )}
          </div>
        </div>

        <div className="topbar-hairline-wrap">
          <div className="topbar-hairline">
            <span className="nub-l" aria-hidden="true" />
            <span className="nub-r" aria-hidden="true" />
          </div>
        </div>
      </header>

      <main className="main-container">
        {tab === 'overview' && (
          <OverviewView
            dashboard={dashboard}
            models={models}
            selectedModelId={selectedModelId}
            onSelectModelId={setSelectedModelId}
            loading={loading}
            error={error}
            onNavigateEval={() => setTab('eval')}
          />
        )}

        {tab === 'eval' && (
          <EvalRunnerView
            user={user}
            models={models}
            runs={runs}
            packs={packs}
            onOpenAuth={() => setShowAuthModal(true)}
            onDataChanged={handleDataChanged}
            onInspectBundleInVerifier={handleInspectBundleInVerifier}
          />
        )}

        {tab === 'compare' && <RunComparisonView runs={runs} />}

        {tab === 'logs' && <LogsView models={models} refreshKey={refreshKey} />}

        {tab === 'verifier' && (
          <PqcVerifierView attestations={attestations} incomingBundle={verifierBundle} />
        )}
      </main>

      {showAuthModal && (
        <AuthModal
          onClose={() => setShowAuthModal(false)}
          onAuthenticated={(u) => setUser(u)}
        />
      )}
    </div>
  );
};
