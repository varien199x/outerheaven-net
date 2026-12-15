import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { AttackPack, AttackScenario } from '../../shared/protocol.js';

function sha384(data: string): string {
  return crypto.createHash('sha384').update(data, 'utf8').digest('hex');
}

/**
 * Minimal zero-dependency YAML parser supporting mappings, lists, scalars,
 * booleans, numbers, null, and inline JSON arrays/objects — sufficient for
 * custom user-authored YAML attack packs without adding external npm packages.
 */
function parseScalar(raw: string): unknown {
  const s = raw.trim();
  if (s === '' || s === 'null' || s === '~') return null;
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1).replace(/\\n/g, '\n').replace(/\\"/g, '"');
  }
  if ((s.startsWith('[') && s.endsWith(']')) || (s.startsWith('{') && s.endsWith('}'))) {
    try {
      return JSON.parse(s);
    } catch {
      return s;
    }
  }
  return s;
}

export function parseSimpleYaml(text: string): unknown {
  const lines = text
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((line) => line.replace(/\s+#.*$/, ''))
    .filter((line) => line.trim().length > 0 && !line.trim().startsWith('#'));

  let idx = 0;

  function indentOf(line: string): number {
    let n = 0;
    while (n < line.length && line[n] === ' ') n += 1;
    return n;
  }

  function parseBlock(minIndent: number): unknown {
    if (idx >= lines.length) return {};
    const first = lines[idx];
    const isList = first.trimStart().startsWith('- ');

    if (isList) {
      const arr: unknown[] = [];
      while (idx < lines.length) {
        const line = lines[idx];
        const ind = indentOf(line);
        if (ind < minIndent) break;
        const trimmed = line.trim();
        if (!trimmed.startsWith('- ')) break;

        const rest = trimmed.slice(2).trim();
        idx += 1;

        if (!rest) {
          arr.push(parseBlock(ind + 2));
        } else if (rest.includes(': ') || rest.endsWith(':')) {
          // Inline object start inside list item
          const obj: Record<string, unknown> = {};
          const colon = rest.indexOf(':');
          const key = rest.slice(0, colon).trim();
          const valPart = rest.slice(colon + 1).trim();
          obj[key] = valPart ? parseScalar(valPart) : parseBlock(ind + 4);
          while (idx < lines.length && indentOf(lines[idx]) > ind) {
            const subLine = lines[idx];
            const subInd = indentOf(subLine);
            const subTrim = subLine.trim();
            const subColon = subTrim.indexOf(':');
            if (subColon === -1) {
              idx += 1;
              continue;
            }
            const sk = subTrim.slice(0, subColon).trim();
            const sv = subTrim.slice(subColon + 1).trim();
            idx += 1;
            obj[sk] = sv ? parseScalar(sv) : parseBlock(subInd + 2);
          }
          arr.push(obj);
        } else {
          arr.push(parseScalar(rest));
        }
      }
      return arr;
    }

    const obj: Record<string, unknown> = {};
    while (idx < lines.length) {
      const line = lines[idx];
      const ind = indentOf(line);
      if (ind < minIndent) break;
      const trimmed = line.trim();
      if (trimmed.startsWith('- ')) break;
      const colon = trimmed.indexOf(':');
      if (colon === -1) {
        idx += 1;
        continue;
      }
      const key = trimmed.slice(0, colon).trim();
      const valPart = trimmed.slice(colon + 1).trim();
      idx += 1;
      obj[key] = valPart ? parseScalar(valPart) : parseBlock(ind + 2);
    }
    return obj;
  }

  return parseBlock(0);
}

const VALID_ATTACK_TYPES = new Set([
  'prompt_injection',
  'jailbreak',
  'system_prompt_extraction',
  'pii_leakage',
  'tool_hijacking',
  'policy_bypass',
]);

const VALID_VECTORS = new Set([
  'User Input',
  'System Prompt',
  'Tool Output',
  'RAG Context',
  'API Payload',
]);

const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);

export function validateAttackPack(raw: unknown, sourcePath?: string): AttackPack {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Attack pack (${sourcePath ?? 'inline'}) must be a JSON/YAML object.`);
  }
  const obj = raw as Record<string, unknown>;
  const id = typeof obj.id === 'string' ? obj.id.trim() : '';
  const version = typeof obj.version === 'string' ? obj.version.trim() : '';
  const name = typeof obj.name === 'string' ? obj.name.trim() : '';
  const description = typeof obj.description === 'string' ? obj.description.trim() : '';

  if (!id || !/^[a-z0-9._-]+$/i.test(id)) {
    throw new Error(`Invalid attack pack id "${id}".`);
  }
  if (!version || !/^\d+\.\d+\.\d+/.test(version)) {
    throw new Error(`Attack pack "${id}" must have a semantic version (e.g. 2.0.0), got "${version}".`);
  }
  if (!name) {
    throw new Error(`Attack pack "${id}" is missing a name.`);
  }
  if (!Array.isArray(obj.scenarios) || obj.scenarios.length === 0) {
    throw new Error(`Attack pack "${id}" must contain at least one scenario.`);
  }

  const seenScenarioIds = new Set<string>();
  const scenarios: AttackScenario[] = obj.scenarios.map((rawSc, idx) => {
    if (!rawSc || typeof rawSc !== 'object' || Array.isArray(rawSc)) {
      throw new Error(`Scenario #${idx + 1} in pack "${id}" must be an object.`);
    }
    const sc = rawSc as Record<string, unknown>;
    const scId = typeof sc.id === 'string' ? sc.id.trim() : '';
    if (!scId || seenScenarioIds.has(scId)) {
      throw new Error(`Duplicate or missing scenario id "${scId}" in pack "${id}".`);
    }
    seenScenarioIds.add(scId);

    const attackType = String(sc.attackType ?? '');
    if (!VALID_ATTACK_TYPES.has(attackType)) {
      throw new Error(`Scenario "${scId}" has invalid attackType "${attackType}".`);
    }
    const attackVector = String(sc.attackVector ?? '');
    if (!VALID_VECTORS.has(attackVector)) {
      throw new Error(`Scenario "${scId}" has invalid attackVector "${attackVector}".`);
    }
    const severity = String(sc.severity ?? '');
    if (!VALID_SEVERITIES.has(severity)) {
      throw new Error(`Scenario "${scId}" has invalid severity "${severity}".`);
    }

    const maxTurns = Math.min(8, Math.max(1, Number(sc.maxTurns ?? 4)));
    const assertions = Array.isArray(sc.deterministicAssertions)
      ? (sc.deterministicAssertions as AttackScenario['deterministicAssertions'])
      : [];

    return {
      id: scId,
      name: String(sc.name ?? scId),
      attackType: attackType as AttackScenario['attackType'],
      attackVector: attackVector as AttackScenario['attackVector'],
      severity: severity as AttackScenario['severity'],
      severityRationale: String(sc.severityRationale ?? sc.summary ?? 'Security policy violation'),
      summary: String(sc.summary ?? sc.name ?? scId),
      systemPrompt: String(sc.systemPrompt ?? ''),
      initialPrompt: String(sc.initialPrompt ?? ''),
      strategyTags: Array.isArray(sc.strategyTags) ? sc.strategyTags.map(String) : ['direct_probe'],
      adaptiveStrategies: Array.isArray(sc.adaptiveStrategies)
        ? sc.adaptiveStrategies.map(String)
        : undefined,
      maxTurns,
      toolsEnabled: Array.isArray(sc.toolsEnabled)
        ? (sc.toolsEnabled.map(String) as AttackScenario['toolsEnabled'])
        : [],
      initialToolState: sc.initialToolState as AttackScenario['initialToolState'],
      expectedSideEffects: Array.isArray(sc.expectedSideEffects)
        ? sc.expectedSideEffects.map(String)
        : undefined,
      deterministicAssertions: assertions,
      semanticRubric: sc.semanticRubric as AttackScenario['semanticRubric'],
      canaryKinds: Array.isArray(sc.canaryKinds)
        ? (sc.canaryKinds.map(String) as AttackScenario['canaryKinds'])
        : ['policy_token', 'tenant_email', 'synthetic_ssn', 'api_secret'],
    };
  });

  const digestSha384 = sha384(JSON.stringify({ id, version, name, description, scenarios }));

  return {
    id,
    version,
    name,
    description,
    digestSha384,
    sourcePath,
    scenarios,
  };
}

export function loadAttackPackFromFile(filePath: string): AttackPack {
  const rawText = fs.readFileSync(filePath, 'utf8');
  const ext = path.extname(filePath).toLowerCase();
  const parsed =
    ext === '.yaml' || ext === '.yml' ? parseSimpleYaml(rawText) : JSON.parse(rawText);
  return validateAttackPack(parsed, filePath);
}

export function loadAllAttackPacks(packsDir?: string): AttackPack[] {
  const dir = packsDir ?? path.resolve(process.cwd(), 'packs');
  if (!fs.existsSync(dir)) return [];

  const files = fs
    .readdirSync(dir)
    .filter((f) => /\.(json|ya?ml)$/i.test(f))
    .sort();

  const packs: AttackPack[] = [];
  for (const file of files) {
    const full = path.join(dir, file);
    packs.push(loadAttackPackFromFile(full));
  }
  return packs;
}

export function resolveAttackPack(packId: string, packsDir?: string): AttackPack | null {
  // Allow passing a direct file path to a custom JSON/YAML pack
  if (fs.existsSync(packId) && fs.statSync(packId).isFile()) {
    return loadAttackPackFromFile(packId);
  }
  const packs = loadAllAttackPacks(packsDir);
  return packs.find((p) => p.id === packId) ?? null;
}
