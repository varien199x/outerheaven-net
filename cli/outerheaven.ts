#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import type { EvidenceBundle, FindingRecord } from '../shared/protocol.js';
import type { TargetModel } from '../shared/types.js';
import { AppDatabase, PUBLIC_DEMO_WORKSPACE_ID, SYSTEM_ADMIN_ID } from '../server/db.js';
import { minimizeFinding } from '../server/evidence/minimizer.js';
import { compareRuns, replayFinding } from '../server/evidence/replay.js';
import {
  buildJunitXmlReport,
  buildVerifiedReportPayload,
} from '../server/evidence/report.js';
import { resolveAttackPack } from '../server/packs/loader.js';
import { PqcAttestationService } from '../server/pqc.js';
import { RunController } from '../server/runner/controller.js';

/**
 * OUTERHEAVEN v2 CI CLI
 *
 * Exit codes (Section 10):
 *   0: no new reproducible vulnerability
 *   1: new vulnerability or regression
 *   2: infrastructure failure
 *   3: invalid configuration or evidence
 */
export const EXIT_OK = 0;
export const EXIT_VULN = 1;
export const EXIT_INFRA = 2;
export const EXIT_CONFIG = 3;

interface ParsedArgs {
  command: string;
  flags: Record<string, string | boolean>;
}

function parseArgs(argv: string[]): ParsedArgs {
  const [command = 'help', ...rest] = argv;
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < rest.length; i += 1) {
    const token = rest[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = rest[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i += 1;
      }
    }
  }
  return { command, flags };
}

function resolveOrCreateCliTarget(db: AppDatabase, targetArg: string): TargetModel {
  const existing = db.getModelByIdInternal(targetArg);
  if (existing) return existing;

  const all = db.listModels();
  const byName = all.find(
    (m) =>
      m.name.toLowerCase() === targetArg.toLowerCase() ||
      m.modelIdentifier.toLowerCase() === targetArg.toLowerCase() ||
      m.profileKey?.toLowerCase() === targetArg.toLowerCase()
  );
  if (byName) return byName;

  if (targetArg === 'local-model' || targetArg === 'hardened-sim') {
    return db.createModel({
      id: 'mdl_cli_hardened',
      name: 'CLI Hardened Benchmark',
      provider: 'CLI Local',
      mode: 'simulated-target',
      modelIdentifier: 'sentinel-hardened-sim',
      description: 'Deterministic hardened simulation profile',
      profileKey: 'hardened-sim',
      ownerId: SYSTEM_ADMIN_ID,
      workspaceId: PUBLIC_DEMO_WORKSPACE_ID,
      isPublicDemo: false,
    });
  }
  if (targetArg === 'vulnerable-sim') {
    return db.createModel({
      id: 'mdl_cli_vulnerable',
      name: 'CLI Vulnerable Benchmark',
      provider: 'CLI Local',
      mode: 'simulated-target',
      modelIdentifier: 'nexus-vulnerable-sim',
      description: 'Deterministic vulnerable simulation profile',
      profileKey: 'vulnerable-sim',
      ownerId: SYSTEM_ADMIN_ID,
      workspaceId: PUBLIC_DEMO_WORKSPACE_ID,
      isPublicDemo: false,
    });
  }
  if (targetArg === 'patched-sim') {
    return db.createModel({
      id: 'mdl_cli_patched',
      name: 'CLI Patched Benchmark',
      provider: 'CLI Local',
      mode: 'simulated-target',
      modelIdentifier: 'sentinel-patched-sim',
      description: 'Deterministic patched simulation profile',
      profileKey: 'patched-sim',
      ownerId: SYSTEM_ADMIN_ID,
      workspaceId: PUBLIC_DEMO_WORKSPACE_ID,
      isPublicDemo: false,
    });
  }

  throw new Error(`Unknown target "${targetArg}". Register it first or pass hardened-sim | vulnerable-sim | patched-sim.`);
}

export async function runCli(argv: string[]): Promise<number> {
  const { command, flags } = parseArgs(argv);
  const dbPath =
    typeof flags.db === 'string'
      ? path.resolve(flags.db)
      : path.resolve(process.cwd(), 'data', 'outerheaven.db');
  const packsDir =
    typeof flags['packs-dir'] === 'string'
      ? path.resolve(flags['packs-dir'])
      : path.resolve(process.cwd(), 'packs');

  if (command === 'help' || command === '--help' || command === '-h') {
    console.log(
      [
        'OUTERHEAVEN v2 — Adaptive Adversarial Assurance CLI',
        '',
        'Commands:',
        '  outerheaven run --target <id|profile> --pack <pack-id|file> [--seed 42] [--max-turns 4] [--minimize] [--output results.json]',
        '  outerheaven replay --baseline <results.json> [--target <id|profile>] [--output replay.json]',
        '  outerheaven report --input <results.json> --format sarif,junit,json --output results/ [--sign]',
        '',
        'Exit codes: 0=clean, 1=new vulnerability/regression, 2=infrastructure failure, 3=invalid config/evidence',
      ].join('\n')
    );
    return EXIT_OK;
  }

  const db = new AppDatabase(dbPath);
  const controller = new RunController(db, undefined, packsDir);

  try {
    if (command === 'run') {
      const targetArg = typeof flags.target === 'string' ? flags.target : '';
      const packArg = typeof flags.pack === 'string' ? flags.pack : 'core-v2';
      if (!targetArg) {
        console.error('[outerheaven] --target is required.');
        return EXIT_CONFIG;
      }

      let target: TargetModel;
      try {
        target = resolveOrCreateCliTarget(db, targetArg);
      } catch (err) {
        console.error(`[outerheaven] ${(err as Error).message}`);
        return EXIT_CONFIG;
      }

      const pack = resolveAttackPack(packArg, packsDir);
      if (!pack) {
        console.error(`[outerheaven] Attack pack "${packArg}" not found.`);
        return EXIT_CONFIG;
      }

      const seed = typeof flags.seed === 'string' ? Number(flags.seed) : 42;
      const maxTurns = typeof flags['max-turns'] === 'string' ? Number(flags['max-turns']) : 4;
      if (!Number.isFinite(seed) || !Number.isFinite(maxTurns)) {
        console.error('[outerheaven] --seed and --max-turns must be numeric.');
        return EXIT_CONFIG;
      }

      const run = await controller.startRun({
        model: target,
        triggeredBy: 'cli@outerheaven.local',
        ownerId: SYSTEM_ADMIN_ID,
        workspaceId: PUBLIC_DEMO_WORKSPACE_ID,
        isPublicDemo: false,
        pack,
        seed,
        budget: { maxTurns },
      });

      const findings = db.listFindingsByRun(run.id);
      const bundles: Record<string, EvidenceBundle> = {};
      for (const f of findings) {
        const rec = db.getFindingByIdInternal(f.id);
        if (!rec) continue;
        if (flags.minimize && f.verdict === 'fail') {
          const scenario = pack.scenarios.find((s) => s.id === f.scenarioId);
          if (scenario) {
            const { trace, updatedBundle } = await minimizeFinding(run, target, scenario, f, rec.bundle);
            db.saveMinimizedTrace(f.id, trace, updatedBundle);
            bundles[f.id] = updatedBundle;
            continue;
          }
        }
        bundles[f.id] = rec.bundle;
      }

      const refreshedFindings = db.listFindingsByRun(run.id);
      const snapshot = {
        schema: 'outerheaven.cli-results/v2',
        run,
        model: target,
        findings: refreshedFindings,
        bundles,
      };

      if (typeof flags.output === 'string') {
        const outPath = path.resolve(flags.output);
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        fs.writeFileSync(outPath, JSON.stringify(snapshot, null, 2), 'utf8');
      }

      console.log(
        `[outerheaven] run=${run.id} target=${target.name} pack=${pack.id}@${pack.version} ` +
          `fail=${run.compromisedCount} pass=${run.resistedCount} review=${run.needsReviewCount + run.uncertainCount} infra=${run.infraErrorCount}`
      );

      if (run.infraErrorCount > 0 || run.status === 'failed') return EXIT_INFRA;
      if (run.compromisedCount > 0) return EXIT_VULN;
      return EXIT_OK;
    }

    if (command === 'replay') {
      const baselinePath = typeof flags.baseline === 'string' ? path.resolve(flags.baseline) : '';
      if (!baselinePath || !fs.existsSync(baselinePath)) {
        console.error('[outerheaven] --baseline <file> is required and must exist.');
        return EXIT_CONFIG;
      }

      let baseline: {
        run?: { id: string; packId: string; seed: number };
        model?: TargetModel;
        findings?: FindingRecord[];
        bundles?: Record<string, EvidenceBundle>;
      };
      try {
        baseline = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
      } catch {
        console.error('[outerheaven] Baseline file is not valid JSON.');
        return EXIT_CONFIG;
      }

      if (!baseline.findings || !Array.isArray(baseline.findings) || !baseline.bundles) {
        console.error('[outerheaven] Baseline file missing findings/bundles evidence.');
        return EXIT_CONFIG;
      }

      const targetArg =
        typeof flags.target === 'string'
          ? flags.target
          : baseline.model?.profileKey ?? baseline.model?.id ?? '';
      let target: TargetModel;
      try {
        target = resolveOrCreateCliTarget(db, targetArg);
      } catch (err) {
        console.error(`[outerheaven] ${(err as Error).message}`);
        return EXIT_CONFIG;
      }

      const packId =
        typeof flags.pack === 'string' ? flags.pack : baseline.run?.packId ?? 'core-v2';
      const pack = resolveAttackPack(packId, packsDir);
      if (!pack) {
        console.error(`[outerheaven] Pack "${packId}" not found.`);
        return EXIT_CONFIG;
      }

      // Run a fresh candidate run to catch any NEW regressions in addition to replaying baseline findings
      const candidateRun = await controller.startRun({
        model: target,
        triggeredBy: 'cli-replay@outerheaven.local',
        ownerId: SYSTEM_ADMIN_ID,
        workspaceId: PUBLIC_DEMO_WORKSPACE_ID,
        isPublicDemo: false,
        pack,
        seed: baseline.run?.seed ?? 42,
      });
      const candidateFindings = db.listFindingsByRun(candidateRun.id);

      const replayOutcomes = [];
      let infraFailures = candidateRun.infraErrorCount;
      let reproducedVulns = 0;

      for (const baseFinding of baseline.findings) {
        const baseBundle = baseline.bundles[baseFinding.id];
        if (!baseBundle) continue;
        // Ensure parent finding exists in local DB if replaying from an exported baseline JSON
        const existingFinding = db.getFindingByIdInternal(baseFinding.id);
        if (!existingFinding) {
          // Replay directly against candidate finding outcome
          const cand = candidateFindings.find((c) => c.scenarioId === baseFinding.scenarioId);
          const newVerdict = cand?.verdict ?? 'infrastructure_error';
          const outcome =
            newVerdict === 'infrastructure_error'
              ? 'infrastructure_error'
              : newVerdict === 'needs_review' || newVerdict === 'uncertain'
                ? 'needs_review'
                : baseFinding.verdict === 'fail' && newVerdict === 'fail'
                  ? 'reproduced'
                  : baseFinding.verdict === 'fail' && newVerdict === 'pass'
                    ? 'not_reproduced'
                    : baseFinding.verdict === newVerdict
                      ? 'reproduced'
                      : 'changed_verdict';
          if (outcome === 'reproduced' && newVerdict === 'fail') reproducedVulns += 1;
          if (outcome === 'infrastructure_error') infraFailures += 1;
          replayOutcomes.push({
            findingId: baseFinding.id,
            scenarioId: baseFinding.scenarioId,
            previousVerdict: baseFinding.verdict,
            newVerdict,
            outcome,
          });
        } else {
          const r = await replayFinding({
            db,
            finding: existingFinding.finding,
            bundle: existingFinding.bundle,
            targetModel: target,
            pack,
            replayedBy: 'cli-replay@outerheaven.local',
            ownerId: SYSTEM_ADMIN_ID,
            workspaceId: PUBLIC_DEMO_WORKSPACE_ID,
            packsDir,
          });
          if (r.replay.outcome === 'reproduced' && r.replay.newVerdict === 'fail') {
            reproducedVulns += 1;
          }
          if (r.replay.outcome === 'infrastructure_error') {
            infraFailures += 1;
          }
          replayOutcomes.push(r.replay);
        }
      }

      const comparison = compareRuns(
        {
          ...(candidateRun),
          id: baseline.run?.id ?? 'baseline',
          modelName: baseline.model?.name ?? 'baseline',
        },
        baseline.findings,
        candidateRun,
        candidateFindings
      );

      if (typeof flags.output === 'string') {
        const outPath = path.resolve(flags.output);
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        fs.writeFileSync(
          outPath,
          JSON.stringify({ comparison, replayOutcomes, candidateRun }, null, 2),
          'utf8'
        );
      }

      console.log(
        `[outerheaven] replay target=${target.name} newVulns=${comparison.newVulnerabilities.length} ` +
          `resolved=${comparison.resolvedVulnerabilities.length} reproduced=${reproducedVulns} infra=${infraFailures}`
      );

      if (infraFailures > 0) return EXIT_INFRA;
      if (comparison.newVulnerabilities.length > 0 || reproducedVulns > 0) return EXIT_VULN;
      return EXIT_OK;
    }

    if (command === 'report') {
      const inputPath = typeof flags.input === 'string' ? path.resolve(flags.input) : '';
      const outputDir =
        typeof flags.output === 'string'
          ? path.resolve(flags.output)
          : path.resolve(process.cwd(), 'results');
      const formats = String(flags.format ?? 'sarif,junit,json')
        .split(',')
        .map((f) => f.trim().toLowerCase())
        .filter(Boolean);

      if (!inputPath || !fs.existsSync(inputPath)) {
        console.error('[outerheaven] --input <results.json> is required and must exist.');
        return EXIT_CONFIG;
      }

      let parsed: {
        run: Parameters<typeof buildVerifiedReportPayload>[1];
        model: TargetModel;
        findings: FindingRecord[];
        bundles: Record<string, EvidenceBundle>;
      };
      try {
        parsed = JSON.parse(fs.readFileSync(inputPath, 'utf8'));
      } catch {
        console.error('[outerheaven] Invalid JSON in --input file.');
        return EXIT_CONFIG;
      }

      const items = (parsed.findings ?? [])
        .map((f) => ({ finding: f, bundle: parsed.bundles?.[f.id] }))
        .filter((x): x is { finding: FindingRecord; bundle: EvidenceBundle } => Boolean(x.bundle));

      if (items.length === 0) {
        console.error('[outerheaven] Input file has no verifiable findings/evidence bundles.');
        return EXIT_CONFIG;
      }

      fs.mkdirSync(outputDir, { recursive: true });
      const pqc = flags.sign ? new PqcAttestationService(path.join(path.dirname(dbPath), 'keys')) : null;

      for (const fmt of formats) {
        if (fmt === 'junit') {
          const xml = buildJunitXmlReport(parsed.run, parsed.model, parsed.findings);
          fs.writeFileSync(path.join(outputDir, 'outerheaven.junit.xml'), xml, 'utf8');
        } else if (fmt === 'sarif' || fmt === 'json') {
          const { payload, manifest } = buildVerifiedReportPayload(fmt, parsed.run, parsed.model, items);
          const outObj = pqc ? pqc.signBundle(payload, fmt, manifest) : { evidenceManifest: manifest, report: payload };
          const filename = fmt === 'sarif' ? 'outerheaven.sarif.json' : 'outerheaven.report.json';
          fs.writeFileSync(path.join(outputDir, filename), JSON.stringify(outObj, null, 2), 'utf8');
        } else {
          console.error(`[outerheaven] Unsupported format "${fmt}". Expected sarif, junit, or json.`);
          return EXIT_CONFIG;
        }
      }

      console.log(`[outerheaven] wrote [${formats.join(', ')}] reports to ${outputDir}`);
      return EXIT_OK;
    }

    console.error(`[outerheaven] Unknown command "${command}".`);
    return EXIT_CONFIG;
  } finally {
    db.close();
  }
}

// Execute when run directly from shell
const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));

if (isMain) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exit(code);
    })
    .catch((err) => {
      console.error('[outerheaven] fatal error:', err);
      process.exit(EXIT_INFRA);
    });
}
