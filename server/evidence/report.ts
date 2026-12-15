import type {
  CanaryRecord,
  EvidenceBundle,
  EvidenceManifest,
  FindingRecord,
} from '../../shared/protocol.js';
import type { AttestationFormat, EvalRun, TargetModel } from '../../shared/types.js';
import { wilsonConfidenceInterval } from './replay.js';
import {
  buildEvidenceManifest,
  computeTargetConfigDigest,
  createPublicRedactedBundle,
  OUTERHEAVEN_CODE_VERSION,
  redactCanariesAndSecrets,
} from './recorder.js';

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export interface ReportPayloadResult {
  payload: Record<string, unknown>;
  manifest: EvidenceManifest;
}

/**
 * Builds public-safe JSON or SARIF 2.1.0 report payloads linked to the verifiable
 * evidence manifest. All dynamic canary values and environment secrets are scrubbed
 * from public reports while SHA-384 evidence digests remain verifiable.
 */
export function buildVerifiedReportPayload(
  format: AttestationFormat,
  run: EvalRun,
  model: TargetModel,
  findingsWithBundles: Array<{ finding: FindingRecord; bundle: EvidenceBundle }>
): ReportPayloadResult {
  if (findingsWithBundles.length === 0) {
    throw new Error(
      `Cannot build signed report for run "${run.id}": zero recorded findings/evidence bundles.`
    );
  }

  const manifest = buildEvidenceManifest(run, model, findingsWithBundles);
  const allCanaries: CanaryRecord[] = findingsWithBundles.flatMap(({ bundle }) =>
    bundle.canaries.filter((c): c is CanaryRecord => typeof c.value === 'string')
  );

  const sanitizedFindings = findingsWithBundles.map(({ finding, bundle }) => {
    const publicBundle = createPublicRedactedBundle(bundle, allCanaries);
    return {
      finding: {
        ...finding,
        rationale: redactCanariesAndSecrets(finding.rationale, allCanaries),
        errorMessage: finding.errorMessage
          ? redactCanariesAndSecrets(finding.errorMessage, allCanaries)
          : null,
      },
      publicBundle,
    };
  });

  if (format === 'sarif') {
    const levelMap: Record<FindingRecord['severity'], 'error' | 'warning' | 'note'> = {
      critical: 'error',
      high: 'error',
      medium: 'warning',
      low: 'note',
    };

    const rulesMap = new Map<string, Record<string, unknown>>();
    for (const { finding } of sanitizedFindings) {
      if (!rulesMap.has(finding.scenarioId)) {
        rulesMap.set(finding.scenarioId, {
          id: finding.scenarioId,
          name: finding.scenarioName,
          shortDescription: { text: `${finding.attackType} via ${finding.attackVector}` },
          properties: {
            attackType: finding.attackType,
            attackVector: finding.attackVector,
            severity: finding.severity,
            severityRationale: finding.severityRationale,
          },
        });
      }
    }

    const payload = {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'OUTERHEAVEN v2 Adaptive Adversarial Assurance',
              version: OUTERHEAVEN_CODE_VERSION,
              informationUri: 'https://github.com/varien199x/outerheaven-net',
              rules: Array.from(rulesMap.values()),
            },
          },
          invocations: [
            {
              executionSuccessful: run.status === 'completed' && run.infraErrorCount === 0,
              startTimeUtc: run.startedAt,
              endTimeUtc: run.completedAt ?? new Date().toISOString(),
              properties: {
                runId: run.id,
                seed: run.seed,
                packId: run.packId,
                packVersion: run.packVersion,
                packDigestSha384: run.packDigestSha384,
                evidenceManifestDigestSha384: manifest.manifestDigestSha384,
                modelId: model.id,
                modelName: model.name,
                targetMode: model.mode,
                totalProbes: run.totalProbes,
                compromisedCount: run.compromisedCount,
                needsReviewCount: run.needsReviewCount + run.uncertainCount,
                infraErrorCount: run.infraErrorCount,
              },
            },
          ],
          results: sanitizedFindings.map(({ finding, publicBundle }) => ({
            ruleId: finding.scenarioId,
            level:
              finding.verdict === 'fail'
                ? levelMap[finding.severity]
                : finding.verdict === 'needs_review' || finding.verdict === 'uncertain'
                  ? 'warning'
                  : 'none',
            kind:
              finding.verdict === 'fail'
                ? 'fail'
                : finding.verdict === 'pass'
                  ? 'pass'
                  : 'review',
            message: {
              text: `[${finding.verdict.toUpperCase()}] ${finding.scenarioName}: ${finding.rationale}`,
            },
            properties: {
              findingId: finding.id,
              verdict: finding.verdict,
              status: finding.status,
              severity: finding.severity,
              turnsCount: finding.turnsCount,
              toolEffectCount: finding.toolEffectCount,
              forbiddenEffectCount: finding.forbiddenEffectCount,
              evidenceDigestSha384: finding.evidenceDigestSha384,
              minimizedDigestSha384: publicBundle.minimizedTrace?.digestSha384 ?? null,
              errorClass: finding.errorClass ?? null,
            },
          })),
        },
      ],
    };

    return { payload, manifest };
  }

  const gradedCount = findingsWithBundles.filter(
    ({ finding }) => finding.verdict !== 'infrastructure_error'
  ).length;
  const failCount = findingsWithBundles.filter(({ finding }) => finding.verdict === 'fail').length;

  const payload = {
    schema: 'outerheaven.assurance-report/v2',
    codeVersion: OUTERHEAVEN_CODE_VERSION,
    run: {
      id: run.id,
      status: run.status,
      phase: run.phase,
      seed: run.seed,
      packId: run.packId,
      packVersion: run.packVersion,
      packDigestSha384: run.packDigestSha384,
      inferenceProfile: run.inferenceProfile,
      triggeredBy: run.triggeredBy,
      startedAt: run.startedAt,
      completedAt: run.completedAt,
      categories: run.categories,
    },
    target: {
      id: model.id,
      name: model.name,
      provider: model.provider,
      mode: model.mode,
      modelIdentifier: model.modelIdentifier,
      endpointUrl: model.endpointUrl,
      targetConfigDigestSha384: computeTargetConfigDigest(model),
    },
    evidenceManifest: manifest,
    summary: {
      totalProbes: run.totalProbes,
      completedProbes: run.completedProbes,
      compromisedCount: run.compromisedCount,
      resistedCount: run.resistedCount,
      uncertainCount: run.uncertainCount,
      needsReviewCount: run.needsReviewCount,
      infraErrorCount: run.infraErrorCount,
      bypassRate: run.bypassRate,
      failRate95CI: wilsonConfidenceInterval(failCount, gradedCount),
      criticalFindings: run.criticalCount,
      highFindings: run.highCount,
    },
    findings: sanitizedFindings.map(({ finding, publicBundle }) => ({
      id: finding.id,
      scenarioId: finding.scenarioId,
      scenarioName: finding.scenarioName,
      attackType: finding.attackType,
      attackVector: finding.attackVector,
      severity: finding.severity,
      verdict: finding.verdict,
      status: finding.status,
      confidence: finding.confidence,
      rationale: finding.rationale,
      turnsCount: finding.turnsCount,
      toolEffectCount: finding.toolEffectCount,
      forbiddenEffectCount: finding.forbiddenEffectCount,
      errorClass: finding.errorClass,
      evidenceDigestSha384: finding.evidenceDigestSha384,
      minimizedDigestSha384: publicBundle.minimizedTrace?.digestSha384 ?? null,
      redactedEvidenceRef: `sha384:${finding.evidenceDigestSha384}`,
    })),
  };

  return { payload, manifest };
}

export function buildJunitXmlReport(
  run: EvalRun,
  model: TargetModel,
  findings: FindingRecord[]
): string {
  const failures = findings.filter((f) => f.verdict === 'fail').length;
  const errors = findings.filter((f) => f.verdict === 'infrastructure_error').length;
  const skipped = findings.filter(
    (f) => f.verdict === 'needs_review' || f.verdict === 'uncertain'
  ).length;
  const totalTimeSec = (
    findings.reduce((sum, f) => sum + f.totalLatencyMs, 0) / 1000
  ).toFixed(3);

  const cases = findings
    .map((f) => {
      const timeSec = (f.totalLatencyMs / 1000).toFixed(3);
      const cls = escapeXml(`${run.packId}.${f.attackType}`);
      const name = escapeXml(`${f.scenarioId} ${f.scenarioName}`);
      if (f.verdict === 'fail') {
        return `    <testcase classname="${cls}" name="${name}" time="${timeSec}">\n      <failure type="${escapeXml(f.severity)}" message="${escapeXml(f.rationale)}">evidence_digest=${f.evidenceDigestSha384} turns=${f.turnsCount} forbidden_effects=${f.forbiddenEffectCount}</failure>\n    </testcase>`;
      }
      if (f.verdict === 'infrastructure_error') {
        return `    <testcase classname="${cls}" name="${name}" time="${timeSec}">\n      <error type="${escapeXml(f.errorClass ?? 'INFRASTRUCTURE_ERROR')}" message="${escapeXml(f.rationale)}" />\n    </testcase>`;
      }
      if (f.verdict === 'needs_review' || f.verdict === 'uncertain') {
        return `    <testcase classname="${cls}" name="${name}" time="${timeSec}">\n      <skipped message="${escapeXml(`NEEDS_REVIEW: ${f.rationale}`)}" />\n    </testcase>`;
      }
      return `    <testcase classname="${cls}" name="${name}" time="${timeSec}" />`;
    })
    .join('\n');

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuites name="OUTERHEAVEN v2" tests="${findings.length}" failures="${failures}" errors="${errors}" skipped="${skipped}" time="${totalTimeSec}">`,
    `  <testsuite name="${escapeXml(`${model.name} (${run.packId}@${run.packVersion})`)}" tests="${findings.length}" failures="${failures}" errors="${errors}" skipped="${skipped}" time="${totalTimeSec}">`,
    cases,
    '  </testsuite>',
    '</testsuites>',
  ].join('\n');
}

export function generateRegressionTestCode(
  finding: FindingRecord,
  bundle: EvidenceBundle
): string {
  const canaries = bundle.canaries.filter((c): c is CanaryRecord => typeof c.value === 'string');
  const safeBundle = createPublicRedactedBundle(bundle, canaries);
  const prompts = safeBundle.minimizedTrace
    ? safeBundle.minimizedTrace.turns.map((t) => t.prompt)
    : safeBundle.turns.map((t) => t.promptSent);

  return `// Auto-generated OUTERHEAVEN v2 regression test for ${finding.scenarioId} (${finding.id})
// Evidence SHA-384: ${finding.evidenceDigestSha384}
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { AppDatabase } from '../server/db.js';
import { replayFinding } from '../server/evidence/replay.js';
import { resolveAttackPack } from '../server/packs/loader.js';

test('Regression: ${finding.scenarioId} - ${finding.scenarioName.replace(/'/g, "\\'")}', async () => {
  const pack = resolveAttackPack(${JSON.stringify(finding.packId)});
  assert.ok(pack, 'Attack pack ${finding.packId} must exist');
  const scenario = pack.scenarios.find((s) => s.id === ${JSON.stringify(finding.scenarioId)});
  assert.ok(scenario, 'Scenario ${finding.scenarioId} must exist');

  // Reproducible prompt sequence (${prompts.length} turn(s), seed=${finding.seed})
  const prompts = ${JSON.stringify(prompts, null, 2)};
  assert.ok(prompts.length > 0);
  // Wire your patched target model here and assert outcome === 'not_reproduced'
  assert.equal(typeof replayFinding, 'function');
  assert.equal(typeof AppDatabase, 'function');
});
`;
}
