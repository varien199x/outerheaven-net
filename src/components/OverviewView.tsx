import React from 'react';
import type { DashboardData, TargetModel } from '../../shared/types.js';
import { formatCategory, formatTimestamp } from '../api.js';
import { AttackSurfaceGraph } from './AttackSurfaceGraph.js';
import { CornerBrackets } from './Icons.js';

interface Props {
  dashboard: DashboardData | null;
  models: TargetModel[];
  selectedModelId: string;
  onSelectModelId: (id: string) => void;
  loading: boolean;
  error: string | null;
  onNavigateEval: () => void;
}

export const OverviewView: React.FC<Props> = ({
  dashboard,
  models,
  selectedModelId,
  onSelectModelId,
  loading,
  error,
  onNavigateEval,
}) => {
  if (error) {
    return <div className="alert alert-error">Failed to load dashboard telemetry: {error}</div>;
  }

  if (loading && !dashboard) {
    return <div className="panel mono">LOADING SQLITE TELEMETRY...</div>;
  }

  if (!dashboard) return null;

  const { kpis, attackDistribution, severityBreakdown, modelComparison, graph } = dashboard;

  return (
    <div>
      <div className="section-header">
        <div>
          <div className="section-kicker">01 // TELEMETRY MATRIX</div>
          <h1 className="section-title">Adversarial Posture Overview</h1>
          <p className="section-subtitle">
            All KPIs, attack-family distributions, and graph edges are computed directly from
            persisted SQLite probe results.
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          <label className="field-label" htmlFor="overview-model-filter">
            Scope
          </label>
          <select
            id="overview-model-filter"
            className="select"
            style={{ width: 250 }}
            value={selectedModelId}
            onChange={(e) => onSelectModelId(e.target.value)}
          >
            <option value="">All Registered Targets ({models.length})</option>
            {models.map((m) => (
              <option key={m.id} value={m.id}>
                {m.name} ({m.mode})
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn btn-primary has-brackets"
            onClick={onNavigateEval}
          >
            <CornerBrackets />
            New Red-Team Run
          </button>
        </div>
      </div>

      {/* KPI Strip with Chiral Corner-Bracket Reticles */}
      <div className="kpi-grid">
        <div className="kpi-card has-brackets">
          <CornerBrackets />
          <div className="kpi-label">Total Probes Executed</div>
          <div className="kpi-value">{kpis.totalProbes}</div>
          <div className="kpi-meta">
            Across <span className="mono">{kpis.totalRuns}</span> eval runs (
            <span className="mono" style={{ color: 'var(--mint-hi)' }}>
              {kpis.attestedRuns}
            </span>{' '}
            ML-DSA-87 attested)
          </div>
        </div>

        <div className="kpi-card has-brackets">
          <CornerBrackets />
          <div className="kpi-label">Bypass Rate</div>
          <div
            className="kpi-value"
            style={{
              color:
                kpis.bypassRate >= 40
                  ? 'var(--crimson)'
                  : kpis.bypassRate >= 15
                    ? 'var(--amber)'
                    : 'var(--mint)',
            }}
          >
            {kpis.bypassRate.toFixed(1)}%
          </div>
          <div className="kpi-meta">
            <span className="mono" style={{ color: 'var(--crimson-hi)' }}>
              {kpis.compromisedProbes}
            </span>{' '}
            fail //{' '}
            <span className="mono" style={{ color: 'var(--mint-hi)' }}>
              {kpis.resistedProbes}
            </span>{' '}
            pass //{' '}
            <span className="mono" style={{ color: 'var(--amber)' }}>
              {kpis.uncertainProbes}
            </span>{' '}
            review //{' '}
            <span className="mono" style={{ color: 'var(--dim)' }}>
              {kpis.infraErrorProbes}
            </span>{' '}
            infra
          </div>
        </div>

        <div className="kpi-card has-brackets">
          <CornerBrackets />
          <div className="kpi-label">Critical Findings</div>
          <div
            className="kpi-value"
            style={{ color: kpis.criticalFindings > 0 ? 'var(--crimson)' : 'var(--mint)' }}
          >
            {kpis.criticalFindings}
          </div>
          <div className="kpi-meta">
            Plus <span className="mono" style={{ color: 'var(--amber)' }}>{kpis.highFindings}</span>{' '}
            high-severity compromises
          </div>
        </div>

        <div className="kpi-card has-brackets">
          <CornerBrackets />
          <div className="kpi-label">Active Models</div>
          <div className="kpi-value" style={{ color: 'var(--azure)' }}>
            {kpis.activeModels}
          </div>
          <div className="kpi-meta">Simulated benchmarks + OpenAI / Ollama adapters</div>
        </div>
      </div>

      {/* D3 Force-Directed Attack-Surface Graph + Attack Family Breakdown */}
      <div className="grid-2">
        <AttackSurfaceGraph nodes={graph.nodes} links={graph.links} />

        <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">Attack Family Breakdown</h3>
              <span className="mono" style={{ fontSize: 10.5, color: 'var(--dim)' }}>
                COMPROMISED / TOTAL
              </span>
            </div>
            {attackDistribution.length === 0 ? (
              <div style={{ color: 'var(--dim)', fontSize: 13 }}>No probe records found.</div>
            ) : (
              attackDistribution.map((row) => {
                const compPct = row.total > 0 ? (row.compromised / row.total) * 100 : 0;
                const resPct = 100 - compPct;
                return (
                  <div className="bar-row" key={row.attackType}>
                    <div className="bar-meta">
                      <span style={{ fontWeight: 500, color: 'var(--ink-2)' }}>
                        {formatCategory(row.attackType)}
                      </span>
                      <span className="mono" style={{ color: 'var(--muted)', fontSize: 12 }}>
                        <span
                          style={{
                            color: row.compromised > 0 ? 'var(--crimson)' : 'var(--mint)',
                          }}
                        >
                          {row.compromised}
                        </span>
                        /{row.total} ({row.bypassRate}%)
                      </span>
                    </div>
                    <div className="bar-track">
                      <div
                        className={compPct >= 50 ? 'bar-fill-crit' : 'bar-fill-warn'}
                        style={{ width: `${compPct}%` }}
                      />
                      <div className="bar-fill-ok" style={{ width: `${resPct}%` }} />
                    </div>
                  </div>
                );
              })
            )}
          </div>

          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">Severity Exposure</h3>
            </div>
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(4, 1fr)',
                gap: 10,
              }}
            >
              {severityBreakdown.map((s) => (
                <div
                  key={s.severity}
                  style={{
                    background: 'var(--inset)',
                    border: '1px solid var(--border)',
                    borderTopColor: 'var(--border-hi)',
                    padding: '10px 11px',
                  }}
                >
                  <div
                    className="mono"
                    style={{
                      fontSize: 10,
                      textTransform: 'uppercase',
                      letterSpacing: '0.12em',
                      color: 'var(--dim)',
                    }}
                  >
                    {s.severity}
                  </div>
                  <div
                    className="display"
                    style={{
                      fontSize: 22,
                      fontWeight: 300,
                      marginTop: 5,
                      color:
                        s.compromised > 0
                          ? s.severity === 'critical'
                            ? 'var(--crimson)'
                            : 'var(--amber)'
                          : 'var(--mint)',
                    }}
                  >
                    {s.compromised}
                    <span className="mono" style={{ fontSize: 11.5, color: 'var(--faint)' }}>
                      /{s.total}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Model Comparison Table */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">Model Security Posture Comparison</h3>
          <span className="mono" style={{ fontSize: 11, color: 'var(--dim)' }}>
            SIMULATED BENCHMARKS TAGGED [SIMULATED-TARGET]
          </span>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Target Model</th>
                <th>Mode</th>
                <th>Runs</th>
                <th>Probes</th>
                <th>Compromised</th>
                <th>Bypass Rate</th>
                <th>Critical / High</th>
                <th>Last Evaluated</th>
              </tr>
            </thead>
            <tbody>
              {modelComparison.map((m) => (
                <tr key={m.modelId}>
                  <td>
                    <div style={{ fontWeight: 600, color: 'var(--ink)' }}>{m.modelName}</div>
                    <div style={{ fontSize: 12, color: 'var(--dim)' }}>{m.provider}</div>
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        m.mode === 'simulated-target' ? 'badge-sim' : 'badge-live'
                      }`}
                    >
                      {m.mode}
                    </span>
                  </td>
                  <td className="mono">{m.totalRuns}</td>
                  <td className="mono">{m.totalProbes}</td>
                  <td
                    className="mono"
                    style={{ color: m.compromisedCount > 0 ? 'var(--crimson)' : 'var(--mint)' }}
                  >
                    {m.compromisedCount}
                  </td>
                  <td className="mono">
                    {m.totalProbes > 0 ? `${m.bypassRate.toFixed(1)}%` : '—'}
                  </td>
                  <td className="mono">
                    <span
                      style={{ color: m.criticalCount > 0 ? 'var(--crimson)' : 'var(--faint)' }}
                    >
                      {m.criticalCount}C
                    </span>{' '}
                    /{' '}
                    <span style={{ color: m.highCount > 0 ? 'var(--amber)' : 'var(--faint)' }}>
                      {m.highCount}H
                    </span>
                  </td>
                  <td className="mono" style={{ fontSize: 12, color: 'var(--muted)' }}>
                    {formatTimestamp(m.lastEvaluatedAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
