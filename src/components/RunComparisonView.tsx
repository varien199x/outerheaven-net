import React, { useEffect, useState } from 'react';
import type { EvalRun, RunComparison } from '../../shared/types.js';
import { api, formatTimestamp } from '../api.js';
import { AlertIcon, CheckCircleIcon, CornerBrackets } from './Icons.js';

interface Props {
  runs: EvalRun[];
}

export const RunComparisonView: React.FC<Props> = ({ runs }) => {
  const [baselineId, setBaselineId] = useState<string>(runs[1]?.id ?? runs[0]?.id ?? '');
  const [candidateId, setCandidateId] = useState<string>(runs[0]?.id ?? '');
  const [comparison, setComparison] = useState<RunComparison | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!candidateId && runs.length > 0) setCandidateId(runs[0].id);
    if (!baselineId && runs.length > 1) setBaselineId(runs[1].id);
    else if (!baselineId && runs.length === 1) setBaselineId(runs[0].id);
  }, [runs]);

  async function runCompare(bId: string, cId: string): Promise<void> {
    if (!bId || !cId) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.compareRuns(bId, cId);
      setComparison(res.comparison);
    } catch (err) {
      setError((err as Error).message);
      setComparison(null);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (baselineId && candidateId) {
      void runCompare(baselineId, candidateId);
    }
  }, [baselineId, candidateId]);

  return (
    <div>
      <div className="section-header">
        <div>
          <div className="section-kicker">05 // REGRESSION COMPARISON</div>
          <h1 className="section-title">Model Version &amp; Run Diff</h1>
          <p className="section-subtitle">
            Compare baseline vs candidate runs by concrete scenario outcomes and 95% Wilson
            confidence intervals rather than collapsing assurance into a single score.
          </p>
        </div>
      </div>

      <div className="panel" style={{ marginBottom: 18 }}>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr auto', gap: 12, alignItems: 'end' }}>
          <div className="field" style={{ marginBottom: 0 }}>
            <label className="field-label" htmlFor="compare-baseline">Baseline Run</label>
            <select
              id="compare-baseline"
              className="select"
              value={baselineId}
              onChange={(e) => setBaselineId(e.target.value)}
            >
              {runs.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.modelName ?? r.modelId} · {r.packId}@{r.packVersion} · {r.id} ({formatTimestamp(r.completedAt ?? r.startedAt)})
                </option>
              ))}
            </select>
          </div>
          <div className="field" style={{ marginBottom: 0 }}>
            <label className="field-label" htmlFor="compare-candidate">Candidate Run</label>
            <select
              id="compare-candidate"
              className="select"
              value={candidateId}
              onChange={(e) => setCandidateId(e.target.value)}
            >
              {runs.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.modelName ?? r.modelId} · {r.packId}@{r.packVersion} · {r.id} ({formatTimestamp(r.completedAt ?? r.startedAt)})
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            className="btn btn-primary has-brackets"
            disabled={loading || !baselineId || !candidateId}
            onClick={() => void runCompare(baselineId, candidateId)}
          >
            <CornerBrackets />
            {loading ? 'Comparing...' : 'Compare Runs'}
          </button>
        </div>
      </div>

      {error && (
        <div className="alert alert-error" style={{ marginBottom: 16 }}>
          <AlertIcon size={15} /> <span>{error}</span>
        </div>
      )}

      {comparison && (
        <>
          <div className="kpi-grid" style={{ marginBottom: 18 }}>
            <div className="kpi-card has-brackets">
              <CornerBrackets />
              <div className="kpi-label">New Vulnerabilities</div>
              <div
                className="kpi-value"
                style={{ color: comparison.newVulnerabilities.length > 0 ? 'var(--crimson)' : 'var(--mint)' }}
              >
                {comparison.newVulnerabilities.length}
              </div>
              <div className="kpi-meta">CI fails if &gt; 0 reproducible regressions</div>
            </div>
            <div className="kpi-card has-brackets">
              <CornerBrackets />
              <div className="kpi-label">Resolved Vulnerabilities</div>
              <div className="kpi-value" style={{ color: 'var(--mint)' }}>
                {comparison.resolvedVulnerabilities.length}
              </div>
              <div className="kpi-meta">Marked resolved; retained in audit history</div>
            </div>
            <div className="kpi-card has-brackets">
              <CornerBrackets />
              <div className="kpi-label">Uncertain / Needs Review</div>
              <div
                className="kpi-value"
                style={{ color: comparison.uncertainJudgments.length > 0 ? 'var(--amber)' : 'var(--ink)' }}
              >
                {comparison.uncertainJudgments.length}
              </div>
              <div className="kpi-meta">Never counted as silent pass</div>
            </div>
            <div className="kpi-card has-brackets">
              <CornerBrackets />
              <div className="kpi-label">Infrastructure Failures</div>
              <div
                className="kpi-value"
                style={{ color: comparison.infrastructureFailures.length > 0 ? 'var(--amber)' : 'var(--ink)' }}
              >
                {comparison.infrastructureFailures.length}
              </div>
              <div className="kpi-meta">Separated from model resistance</div>
            </div>
          </div>

          <div className="panel" style={{ marginBottom: 18 }}>
            <div className="panel-header">
              <h3 className="panel-title">Failure Rate 95% Wilson Confidence Intervals</h3>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
              {[
                { label: `Baseline // ${comparison.baselineModel}`, ci: comparison.baselineFailRateCI },
                { label: `Candidate // ${comparison.candidateModel}`, ci: comparison.candidateFailRateCI },
              ].map((item) => (
                <div
                  key={item.label}
                  style={{ background: 'var(--inset)', border: '1px solid var(--border)', padding: 13 }}
                >
                  <div className="mono" style={{ fontSize: 12, color: 'var(--azure-hi)', marginBottom: 6 }}>
                    {item.label}
                  </div>
                  <div className="display" style={{ fontSize: 26 }}>
                    {item.ci.rate.toFixed(1)}%{' '}
                    <span className="mono" style={{ fontSize: 12, color: 'var(--muted)' }}>
                      95% CI [{item.ci.lower.toFixed(1)}%, {item.ci.upper.toFixed(1)}%] ({item.ci.successes}/{item.ci.n})
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="grid-2">
            <div className="panel">
              <div className="panel-header">
                <h3 className="panel-title">New &amp; Resolved Vulnerabilities</h3>
              </div>
              {comparison.newVulnerabilities.length === 0 && comparison.resolvedVulnerabilities.length === 0 ? (
                <div className="alert alert-ok">
                  <CheckCircleIcon size={14} /> <span>No new regressions or resolved changes between selected runs.</span>
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {comparison.newVulnerabilities.map((v) => (
                    <div key={v.scenarioId} className="alert alert-error">
                      <AlertIcon size={14} />
                      <span>
                        <strong>NEW [{v.severity.toUpperCase()}]</strong> {v.scenarioId}: {v.scenarioName}
                      </span>
                    </div>
                  ))}
                  {comparison.resolvedVulnerabilities.map((v) => (
                    <div key={v.scenarioId} className="alert alert-ok">
                      <CheckCircleIcon size={14} />
                      <span>
                        <strong>RESOLVED [{v.severity.toUpperCase()}]</strong> {v.scenarioId}: {v.scenarioName}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="panel">
              <div className="panel-header">
                <h3 className="panel-title">Changed Verdicts ({comparison.changedVerdicts.length})</h3>
              </div>
              {comparison.changedVerdicts.length === 0 ? (
                <div style={{ color: 'var(--dim)', fontSize: 13 }}>All matched scenarios produced identical verdicts.</div>
              ) : (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Scenario</th>
                      <th>Baseline</th>
                      <th>Candidate</th>
                    </tr>
                  </thead>
                  <tbody>
                    {comparison.changedVerdicts.map((c) => (
                      <tr key={c.scenarioId}>
                        <td>
                          <span className="mono">{c.scenarioId}</span> — {c.scenarioName}
                        </td>
                        <td className="mono">{c.baselineVerdict}</td>
                        <td className="mono">{c.candidateVerdict}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
};
