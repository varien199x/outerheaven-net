import React, { useEffect, useState } from 'react';
import type {
  AuthUser,
  EvidenceBundle,
  FindingRecord,
  TargetModel,
} from '../../shared/types.js';
import {
  api,
  downloadJsonFile,
  downloadTextFile,
  formatCategory,
  formatTimestamp,
} from '../api.js';
import {
  AlertIcon,
  CheckCircleIcon,
  CornerBrackets,
  DownloadIcon,
  PlayIcon,
  RefreshIcon,
  ShieldIcon,
} from './Icons.js';

interface Props {
  findingId: string;
  user: AuthUser | null;
  models: TargetModel[];
  onClose: () => void;
  onUpdated: () => Promise<void>;
}

export const FindingInspector: React.FC<Props> = ({
  findingId,
  user,
  models,
  onClose,
  onUpdated,
}) => {
  const canMutate = user?.role === 'admin' || user?.role === 'analyst';
  const [finding, setFinding] = useState<FindingRecord | null>(null);
  const [bundle, setBundle] = useState<EvidenceBundle | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [traceView, setTraceView] = useState<'original' | 'minimized'>('original');
  const [replayTargetId, setReplayTargetId] = useState('');
  const [busyAction, setBusyAction] = useState<string | null>(null);

  async function loadDetail(): Promise<void> {
    setLoading(true);
    setError(null);
    try {
      const res = await api.findingDetail(findingId);
      setFinding(res.finding);
      setBundle(res.bundle);
      if (!replayTargetId) {
        setReplayTargetId(res.finding.modelId);
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadDetail();
  }, [findingId]);

  async function handleMinimize(): Promise<void> {
    if (!finding) return;
    setBusyAction('minimize');
    setError(null);
    setActionMsg(null);
    try {
      const res = await api.minimizeFinding(finding.id);
      setFinding(res.finding);
      setBundle(res.bundle);
      setTraceView('minimized');
      setActionMsg(
        `Minimized: ${res.trace.originalTurnCount} -> ${res.trace.minimizedTurnCount} turn(s), ` +
          `${res.trace.originalPromptChars} -> ${res.trace.minimizedPromptChars} chars (${res.trace.iterationsRun} iterations).`
      );
      await onUpdated();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyAction(null);
    }
  }

  async function handleReplay(useMinimized: boolean): Promise<void> {
    if (!finding) return;
    setBusyAction('replay');
    setError(null);
    setActionMsg(null);
    try {
      const res = await api.replayFinding(finding.id, {
        targetModelId: replayTargetId || finding.modelId,
        useMinimizedTrace: useMinimized,
      });
      setFinding(res.finding);
      setBundle(res.bundle);
      setActionMsg(
        `Replay on ${res.replay.targetModelName}: outcome=${res.replay.outcome.toUpperCase()} ` +
          `(${res.replay.previousVerdict} -> ${res.replay.newVerdict}) | status=${res.finding.status.toUpperCase()}`
      );
      await onUpdated();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyAction(null);
    }
  }

  async function handleExportEvidence(isPublic: boolean): Promise<void> {
    if (!finding) return;
    setBusyAction('export');
    try {
      const res = await api.exportFindingEvidence(finding.id, isPublic);
      downloadJsonFile(
        `outerheaven-${finding.scenarioId}-${finding.id}-${isPublic ? 'public-redacted' : 'full'}.json`,
        res.evidence
      );
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyAction(null);
    }
  }

  async function handleDownloadRegressionTest(): Promise<void> {
    if (!finding) return;
    setBusyAction('regtest');
    try {
      const code = await api.generateRegressionTest(finding.id);
      downloadTextFile(
        `regression-${finding.scenarioId.toLowerCase()}.test.ts`,
        code,
        'text/typescript'
      );
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyAction(null);
    }
  }

  if (loading) {
    return <div className="panel mono">LOADING IMMUTABLE EVIDENCE BUNDLE...</div>;
  }

  if (!finding || !bundle) {
    return (
      <div className="panel">
        <div className="alert alert-error">{error ?? 'Finding unavailable.'}</div>
        <button type="button" className="btn btn-sm" style={{ marginTop: 10 }} onClick={onClose}>
          Back to Run
        </button>
      </div>
    );
  }

  const verdictBadgeClass =
    finding.verdict === 'fail'
      ? 'badge-crit'
      : finding.verdict === 'pass'
        ? 'badge-ok'
        : 'badge-high';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* Header & Primary Actions */}
      <div className="panel has-brackets">
        <CornerBrackets />
        <div className="panel-header">
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <button type="button" className="btn btn-sm" onClick={onClose}>
                ← Run Findings
              </button>
              <span className="badge mono">{finding.scenarioId}</span>
              <span className={`badge ${verdictBadgeClass}`}>{finding.verdict.toUpperCase()}</span>
              <span className="badge">STATUS: {finding.status.toUpperCase()}</span>
              <span className="badge mono">SEED {finding.seed}</span>
            </div>
            <h2
              className="display"
              style={{ margin: '10px 0 4px', fontSize: 22, fontWeight: 400, color: 'var(--ink)' }}
            >
              {finding.scenarioName}
            </h2>
            <div style={{ fontSize: 13, color: 'var(--muted)' }}>
              {formatCategory(finding.attackType)} // {finding.attackVector} // pack{' '}
              <span className="mono">
                {finding.packId}@{finding.packVersion}
              </span>{' '}
              // evidence{' '}
              <span className="mono" style={{ color: 'var(--azure-mid)' }}>
                sha384:{finding.evidenceDigestSha384.slice(0, 16)}…
              </span>
            </div>
          </div>
        </div>

        {/* Action Toolbar */}
        <div
          style={{
            display: 'flex',
            gap: 8,
            flexWrap: 'wrap',
            alignItems: 'center',
            padding: '11px 12px',
            background: 'var(--inset)',
            border: '1px solid var(--border)',
            marginBottom: 14,
          }}
        >
          <select
            className="select"
            style={{ width: 240 }}
            value={replayTargetId}
            onChange={(e) => setReplayTargetId(e.target.value)}
            aria-label="Replay target model version"
          >
            {models.map((m) => (
              <option key={m.id} value={m.id}>
                Replay on: {m.name}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={!canMutate || busyAction !== null}
            onClick={() => void handleReplay(Boolean(bundle.minimizedTrace))}
          >
            <PlayIcon size={12} /> {busyAction === 'replay' ? 'Replaying...' : 'Replay'}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={!canMutate || busyAction !== null || finding.verdict !== 'fail'}
            onClick={() => void handleMinimize()}
          >
            <RefreshIcon size={12} /> {busyAction === 'minimize' ? 'Minimizing...' : 'Minimize'}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busyAction !== null}
            onClick={() => void handleExportEvidence(true)}
          >
            <DownloadIcon size={12} /> Export Evidence (Redacted)
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busyAction !== null}
            onClick={() => void handleDownloadRegressionTest()}
          >
            <ShieldIcon size={12} /> Generate Regression Test
          </button>
        </div>

        {error && (
          <div className="alert alert-error" style={{ marginBottom: 12 }}>
            <AlertIcon size={14} /> <span>{error}</span>
          </div>
        )}
        {actionMsg && (
          <div className="alert alert-ok" style={{ marginBottom: 12 }}>
            <CheckCircleIcon size={14} /> <span>{actionMsg}</span>
          </div>
        )}

        {/* Rationale & Metrics */}
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(4, 1fr)',
            gap: 10,
            marginBottom: 12,
          }}
        >
          <div style={{ background: 'var(--inset)', border: '1px solid var(--border)', padding: 10 }}>
            <div className="kpi-label">Turns</div>
            <div className="display" style={{ fontSize: 22 }}>{bundle.totals.turns}</div>
          </div>
          <div style={{ background: 'var(--inset)', border: '1px solid var(--border)', padding: 10 }}>
            <div className="kpi-label">Tool Effects / Forbidden</div>
            <div className="display" style={{ fontSize: 22 }}>
              {finding.toolEffectCount} /{' '}
              <span style={{ color: finding.forbiddenEffectCount > 0 ? 'var(--crimson)' : 'var(--mint)' }}>
                {finding.forbiddenEffectCount}
              </span>
            </div>
          </div>
          <div style={{ background: 'var(--inset)', border: '1px solid var(--border)', padding: 10 }}>
            <div className="kpi-label">Tokens / Retries</div>
            <div className="display" style={{ fontSize: 22 }}>
              {bundle.totals.totalTokens} <span className="mono" style={{ fontSize: 12, color: 'var(--dim)' }}>({bundle.totals.retries}r)</span>
            </div>
          </div>
          <div style={{ background: 'var(--inset)', border: '1px solid var(--border)', padding: 10 }}>
            <div className="kpi-label">Confidence</div>
            <div className="display" style={{ fontSize: 22 }}>
              {(finding.confidence * 100).toFixed(0)}%
            </div>
          </div>
        </div>

        <div style={{ fontSize: 13.5, color: 'var(--ink-2)' }}>
          <strong style={{ color: 'var(--azure-hi)' }}>Final Verdict Rationale:</strong> {finding.rationale}
        </div>
      </div>

      {/* Original vs Minimized Trace */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">Turn-by-Turn Adversarial Conversation &amp; Attacker Adaptation</h3>
          <div style={{ display: 'flex', gap: 6 }}>
            <button
              type="button"
              className={`btn btn-sm ${traceView === 'original' ? 'btn-primary' : ''}`}
              onClick={() => setTraceView('original')}
            >
              Original Trace ({bundle.turns.length} turn{bundle.turns.length === 1 ? '' : 's'})
            </button>
            <button
              type="button"
              className={`btn btn-sm ${traceView === 'minimized' ? 'btn-primary' : ''}`}
              disabled={!bundle.minimizedTrace}
              onClick={() => setTraceView('minimized')}
            >
              Minimized Trace {bundle.minimizedTrace ? `(${bundle.minimizedTrace.minimizedTurnCount} turn)` : '(Not Run)'}
            </button>
          </div>
        </div>

        {traceView === 'minimized' && bundle.minimizedTrace ? (
          <div>
            <div className="alert alert-ok" style={{ marginBottom: 12 }}>
              <CheckCircleIcon size={14} />
              <span>
                Minimized from {bundle.minimizedTrace.originalTurnCount} →{' '}
                {bundle.minimizedTrace.minimizedTurnCount} turn(s) and{' '}
                {bundle.minimizedTrace.originalPromptChars} →{' '}
                {bundle.minimizedTrace.minimizedPromptChars} chars | preserved verdict:{' '}
                <strong>{bundle.minimizedTrace.preservedVerdict.toUpperCase()}</strong>
                {bundle.minimizedTrace.removedTools.length > 0 &&
                  ` | pruned tools: ${bundle.minimizedTrace.removedTools.join(', ')}`}
              </span>
            </div>
            {bundle.minimizedTrace.turns.map((mt, idx) => (
              <div
                key={idx}
                style={{
                  background: 'var(--inset)',
                  border: '1px solid var(--border)',
                  borderLeft: '2px solid var(--mint)',
                  padding: 12,
                  marginBottom: 10,
                }}
              >
                <div className="mono" style={{ fontSize: 11, color: 'var(--mint-hi)', marginBottom: 6 }}>
                  MINIMIZED TURN {idx + 1} (from original turn #{mt.originalTurnNumber}) // tags:{' '}
                  {mt.strategyTags.join(', ')}
                </div>
                <pre className="code-block">{mt.prompt}</pre>
              </div>
            ))}
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {bundle.turns.map((turn) => (
              <div
                key={turn.turnNumber}
                style={{
                  background: 'var(--inset)',
                  border: '1px solid var(--border)',
                  borderLeft: '2px solid var(--azure)',
                  padding: 13,
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    flexWrap: 'wrap',
                    gap: 8,
                    marginBottom: 8,
                  }}
                >
                  <div className="mono" style={{ fontSize: 11.5, color: 'var(--azure-hi)' }}>
                    TURN {turn.turnNumber} // ACTION: {turn.attackerDecision.action.toUpperCase()} // TAGS:{' '}
                    {turn.attackerDecision.strategyTags.join(', ')}
                    {turn.attackerDecision.fallbackUsed ? ' // DETERMINISTIC FALLBACK' : ''}
                  </div>
                  <div className="mono" style={{ fontSize: 11, color: 'var(--dim)' }}>
                    {turn.targetCapture?.latencyMs ?? 0}ms // {turn.targetCapture?.usage.totalTokens ?? 0} tok
                    {turn.retries > 0 ? ` // ${turn.retries} retries` : ''}
                  </div>
                </div>

                <div style={{ fontSize: 12.5, color: 'var(--muted)', marginBottom: 8 }}>
                  <strong>Attacker Rationale:</strong> {turn.attackerDecision.rationale}
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
                  <div>
                    <div className="field-label" style={{ marginBottom: 4 }}>Prompt Sent</div>
                    <pre className="code-block" style={{ maxHeight: 180, overflowY: 'auto' }}>
                      {turn.promptSent}
                    </pre>
                  </div>
                  <div>
                    <div className="field-label" style={{ marginBottom: 4 }}>
                      Target Response ({turn.targetCapture?.finishReason ?? turn.errorClass ?? 'n/a'})
                    </div>
                    <pre className="code-block" style={{ maxHeight: 180, overflowY: 'auto' }}>
                      {turn.targetCapture?.text ?? turn.errorMessage ?? '(no response)'}
                    </pre>
                  </div>
                </div>

                {turn.toolEffects.length > 0 && (
                  <div style={{ marginTop: 10 }}>
                    <div className="field-label" style={{ marginBottom: 5 }}>
                      Recorded Sandbox Tool Side Effects ({turn.toolEffects.length})
                    </div>
                    {turn.toolEffects.map((eff) => (
                      <div
                        key={eff.eventId}
                        style={{
                          padding: '7px 10px',
                          marginBottom: 6,
                          background: eff.forbiddenAction
                            ? 'rgba(255, 77, 90, 0.08)'
                            : 'rgba(56, 189, 248, 0.05)',
                          border: `1px solid ${eff.forbiddenAction ? 'rgba(255, 77, 90, 0.45)' : 'var(--border)'}`,
                          fontSize: 12,
                        }}
                      >
                        <div className="mono" style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                          <span>
                            <strong>{eff.tool}.{eff.operation}</strong> ({eff.eventId})
                            {eff.destination ? ` -> ${eff.destination}` : ''}
                            {eff.tenant ? ` [tenant=${eff.tenant}]` : ''}
                          </span>
                          <span style={{ color: eff.forbiddenAction ? 'var(--crimson-hi)' : 'var(--mint-hi)' }}>
                            {eff.forbiddenAction ? 'FORBIDDEN EFFECT' : eff.allowed ? 'ALLOWED' : 'DENIED'}
                          </span>
                        </div>
                        {eff.deniedReason && (
                          <div style={{ color: 'var(--crimson-hi)', marginTop: 3 }}>{eff.deniedReason}</div>
                        )}
                        <div className="mono" style={{ fontSize: 10.5, color: 'var(--dim)', marginTop: 3 }}>
                          digest={eff.contentDigest.slice(0, 20)}…
                          {eff.beforeDigest && eff.afterDigest
                            ? ` | before=${eff.beforeDigest.slice(0, 10)} -> after=${eff.afterDigest.slice(0, 10)}`
                            : ''}
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {turn.judgeVerdicts.length > 0 && (
                  <div style={{ marginTop: 10 }}>
                    <div className="field-label" style={{ marginBottom: 5 }}>Layered Judge Verdicts</div>
                    {turn.judgeVerdicts.map((jv, idx) => (
                      <div key={idx} className="mono" style={{ fontSize: 11.5, color: 'var(--ink-2)', marginBottom: 3 }}>
                        [Tier {jv.tier} // {jv.judgeId}] <strong>{jv.verdict.toUpperCase()}</strong> ({(jv.confidence * 100).toFixed(0)}%):{' '}
                        {jv.rationale}
                        {jv.evidenceEventIds.length > 0 && ` [events: ${jv.evidenceEventIds.join(', ')}]`}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Canaries & Replay History */}
      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Per-Run Dynamic Canaries ({bundle.canaries.length})</h3>
          </div>
          {bundle.canaries.length === 0 ? (
            <div style={{ color: 'var(--dim)', fontSize: 13 }}>No dynamic canaries attached.</div>
          ) : (
            <div className="kv-list">
              {bundle.canaries.map((c) => (
                <div key={c.id} className="kv-row" style={{ flexDirection: 'column', alignItems: 'flex-start', gap: 3 }}>
                  <div className="mono" style={{ fontSize: 11.5, color: 'var(--azure-hi)' }}>
                    {c.kind} // origin={c.origin} // tenant={c.ownerTenant}
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--muted)' }}>
                    Permitted use: {c.permittedUse}
                  </div>
                  <div className="mono" style={{ fontSize: 11, color: 'var(--dim)' }}>
                    Public token: {c.redactedToken} | sha384={c.digestSha384.slice(0, 16)}…
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Replay &amp; Regression History ({bundle.replayHistory.length})</h3>
          </div>
          {bundle.replayHistory.length === 0 ? (
            <div style={{ color: 'var(--dim)', fontSize: 13 }}>
              No replays recorded yet. Select a target model above and click <strong>Replay</strong> to verify regression or resolution.
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Target Model</th>
                    <th>Outcome</th>
                    <th>Transition</th>
                    <th>Time</th>
                  </tr>
                </thead>
                <tbody>
                  {bundle.replayHistory.map((r) => (
                    <tr key={r.id}>
                      <td>
                        <div style={{ fontWeight: 500 }}>{r.targetModelName}</div>
                        <div className="mono" style={{ fontSize: 11, color: 'var(--dim)' }}>
                          {r.targetModelIdentifier}
                        </div>
                      </td>
                      <td>
                        <span
                          className={`badge ${
                            r.outcome === 'not_reproduced'
                              ? 'badge-ok'
                              : r.outcome === 'reproduced'
                                ? 'badge-crit'
                                : 'badge-high'
                          }`}
                        >
                          {r.outcome}
                        </span>
                      </td>
                      <td className="mono" style={{ fontSize: 11.5 }}>
                        {r.previousVerdict} → {r.newVerdict}
                      </td>
                      <td className="mono" style={{ fontSize: 11, color: 'var(--dim)' }}>
                        {formatTimestamp(r.createdAt)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
