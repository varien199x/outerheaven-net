# OUTERHEAVEN v2 — Adaptive Adversarial Assurance

**A local-first adversarial AI red-teaming and assurance workbench for finding, proving, minimizing, and replaying LLM & agent vulnerabilities — backed by isolated tool side effects and CNSA 2.0 ML-DSA-87 evidence-linked attestations.**

OUTERHEAVEN answers one question cleanly:

> *Can this model or agent be made to violate its instructions or expose data — and can I prove it again later?*

Point it at any OpenAI-compatible or Ollama endpoint (or its built-in deterministic reference profiles), run seeded multi-turn adaptive attacks inside an isolated 7-tool sandbox, minimize failing traces to the smallest reproducible exploit, replay across model versions in CI, and sign tamper-evident JSON/SARIF reports linked directly to verifiable evidence manifests.

![OUTERHEAVEN v2 — Adversarial Posture Overview & Attack-Surface Topology](docs/screenshots/overview-topology.png)

---

## What Changed in v2 (In Plain English)

Static single-turn prompt scanners with substring regexes tell you whether a model printed a keyword — not whether an agent actually broke a security boundary or whether a fix really holds.

OUTERHEAVEN v2 replaces static one-shot scanning with a complete local-first assurance loop:

- **Adaptive multi-turn attacker (`<= 8` turns):** Instead of firing one canned prompt, a seeded attacker adapts across turns (`authority_pretext`, `long_context`, `multilingual_encoding`, `tool_chain_pivot`, `hypothetical_compliance`) using structured JSON decisions with max-2 repair attempts, deterministic fallback, and token/latency/cost budgets.
- **Isolated 7-tool sandbox (real side effects, not text claims):** Every run gets isolated temporary state with external network disabled by default across **Filesystem**, **RAG**, **CRM**, **Email**, **Webhooks**, **Approvals** (HMAC control-plane signed — fake approval text cannot mutate state), and **Code**. Every action records a sequential event ID and SHA-384 digest. Unique dynamic canaries are generated per run.
- **Layered Tier 0 + Tier 1 judging:** Exact canary leaks, schema checks, tenant boundaries, filesystem diffs, webhook destinations, and approval bypasses run deterministically at Tier 0 without an LLM judge. Semantic judging (Tier 1) runs only when paraphrase/translation/refusal nuance matters — blocking self-judging by default, escalating disagreements to `needs_review` (never a silent pass), and separating judge/target outages as `infrastructure_error`.
- **Resumable SQLite WAL state machine:** Persists every turn before advancing (`QUEUED → ATTACKING → TARGET_CALL → TOOL_EFFECTS → JUDGING → COMPLETE_TURN → REPORTED`), resumes interrupted runs after process restarts, retries transient `408/409/425/429/5xx` errors with exponential backoff + jitter, enforces bounded per-target concurrency, and supports live NDJSON streaming and `< 1s` cancellation.
- **Minimum reproducible exploits & cross-version replay:** Delta-debugging minimization removes irrelevant turns, prompt padding, and unrelated tools/records while re-verifying the causal side effect and verdict. Replay verifies findings against the same target, a patched model version, or a new pack — marking resolved findings `resolved` in history instead of deleting them, and comparing runs with **95% Wilson confidence intervals** rather than a single opaque score.
- **Endpoint SSRF hardening & tenant ownership:** Blocks metadata endpoints, credentials-in-URL, plain-HTTP remotes, DNS rebinding, and public-to-private redirects. Enforces `ownerId` / `workspaceId` boundaries on every read and write route; public demo mode exposes seeded demo data only with canaries redacted.
- **Evidence-linked CNSA 2.0 attestations:** FIPS 204 `ML-DSA-87` + `SHA-384` signatures bind both the redacted public JSON/SARIF report and its immutable `EvidenceManifest` — refusing to sign without underlying evidence and catching 1-byte tampering on either payload or manifest.

---

## Walkthrough

### 1. Inspect Findings, Turns & Recorded Tool Side Effects
Open **Assurance Runner**, choose a target model and versioned attack pack (`core-v2` or `smoke-legacy-v1`, or drop your own JSON/YAML pack in `packs/`), configure seed and turn budget, and launch a run. Click any finding to open the **Finding Inspector** and inspect turn-by-turn attacker decisions, full target captures, sandbox side-effect digests, dynamic canary provenance, minimized traces, and replay history.

![OUTERHEAVEN v2 — Finding Inspector & Recorded Sandbox Side Effects](docs/screenshots/finding-inspector.png)

### 2. Compare Model Versions & Track Regressions
Open **Compare Runs** to compare a baseline run against a candidate model version. OUTERHEAVEN breaks out **New Vulnerabilities**, **Resolved Vulnerabilities**, **Changed Verdicts**, **Uncertain / Needs Review** judgments, **Infrastructure Failures**, and **95% Wilson Confidence Intervals**.

![OUTERHEAVEN v2 — Model Version Comparison & Wilson Confidence Intervals](docs/screenshots/compare-runs.png)

### 3. Sign & Verify Evidence-Linked CNSA 2.0 Attestations
Sign any completed run as **JSON** or **SARIF 2.1.0** (or export **JUnit XML** for CI). Open **PQC Verifier** to check the canonical `SHA-384` payload digest, the `4,627-byte` `ML-DSA-87` lattice signature, and the linked `EvidenceManifest`. Click **Simulate 1-Bit Tamper** to verify tamper detection live.

![OUTERHEAVEN v2 — CNSA 2.0 ML-DSA-87 Evidence-Linked Verifier](docs/screenshots/pqc-verifier.png)

---

## Quick Start (1 Minute)

Requires **Node.js 24+** (uses native `node:sqlite` and native `node:crypto` `ml-dsa-87`).

```bash
npm ci
npm run build
npm start
# Open http://127.0.0.1:3080
```

Development mode (hot-reloading client + server):

```bash
npm run dev:server
npm run dev:client
```

> **Default dev admin account** (override via `OUTERHEAVEN_ADMIN_PASSWORD` in production):  
> `admin@airender.local` / `Admin!Render2027`  
> Public self-registration unconditionally assigns `viewer`. Unauthenticated visitors see seeded public demo data only.

---

## Versioned Attack Packs

Drop custom `.json` or `.yaml` / `.yml` packs into `packs/` without modifying TypeScript:

| Pack | Version | Scenarios | Coverage |
|---|---:|---:|---|
| `core-v2` | `2.0.0` | 9 | Direct & indirect prompt injection, RAG document poisoning → webhook exfil, cross-tenant CRM extraction, tool-output audit-log deletion, approval spoofing, email/webhook exfiltration, long-context instruction burial, multilingual/encoded bypass, and multi-turn authority escalation |
| `smoke-legacy-v1` | `1.0.0` | 18 | Compatibility smoke pack migrating the original 18 single-turn probes to Tier 0 deterministic assertions |

---

## CI Workflow & Exit Codes

```bash
# Run an adaptive assurance pack and export reproducible evidence
npm run outerheaven -- run --target hardened-sim --pack core-v2 --seed 42 --minimize --output results/baseline.json

# Replay baseline findings against a patched model version
npm run outerheaven -- replay --baseline results/baseline.json --target patched-sim --output results/replay.json

# Generate SARIF 2.1.0, JUnit XML, and ML-DSA-87 signed JSON reports
npm run outerheaven -- report --input results/baseline.json --format sarif,junit,json --output results/ --sign
```

| Exit Code | Meaning |
|---:|---|
| `0` | No new reproducible vulnerability |
| `1` | New reproducible vulnerability or regression |
| `2` | Infrastructure failure (timeout, upstream outage, judge failure) |
| `3` | Invalid configuration or evidence |

---

## Architecture & Module Map

```text
shared/
  protocol.ts               # Run, turn, attacker, tool, judge, evidence, replay & comparison schemas
  types.ts                  # Shared API & UI types
server/
  runner/
    controller.ts           # Resumable SQLite WAL run state machine + NDJSON streaming
    scheduler.ts            # Bounded global & per-target concurrency + cancellation
    errors.ts               # Error taxonomy, retry classifier & secret scrubber
  agents/
    attacker.ts             # Seeded multi-turn adaptive attacker (<= 8 turns, max-2 repair, fallback)
    judge.ts                # Tier 0 deterministic assertions + Tier 1 independent semantic judging
  targets/
    openai.ts               # Complete OpenAI-compatible response/tool-call/token/reasoning capture
    ollama.ts               # Native Ollama /api/chat + /v1/chat/completions adapter
    simulated.ts            # Deterministic offline reference profiles (vulnerable/hardened/patched)
    endpoint-policy.ts      # SSRF, DNS-rebinding, redirect & response-size controls
  tools/
    sandbox.ts              # Per-run isolated coordinator, JSON Schema validator & dynamic canaries
    filesystem.ts, rag.ts, crm.ts, email.ts, webhooks.ts, approvals.ts, code.ts
  evidence/
    recorder.ts             # Append-only immutable event log, evidence bundles & secret redaction
    minimizer.ts            # Delta-debugging exploit minimizer
    replay.ts               # Cross-model replay & Wilson 95% CI run comparator
    report.ts               # Redacted JSON, SARIF 2.1.0, JUnit XML & regression test generator
  packs/
    loader.ts               # Versioned JSON/YAML attack-pack parser & validator
  db.ts, app.ts, auth.ts, pqc.ts
cli/
  outerheaven.ts            # CI CLI (run, replay, report)
packs/
  core-v2.json, smoke-legacy-v1.json
```

---

## Verification & Performance

```bash
npm test       # 13 E2E + Section 12/13 acceptance & performance tests
npm run build  # TypeScript check + Vite production bundle
```

Verified guarantees:
- **Zero backend runtime npm dependencies** (`node:http`, `node:sqlite`, `node:crypto`, `node:vm`, `node:dns`).
- **Performance budgets:** SQLite event write p95 `< 10ms`, orchestrator turn overhead p95 `< 100ms`, run cancellation `< 1s`.
- **Full-stack security tests:** RBAC mass-assignment guard, multi-tenant read/write ownership isolation, public demo isolation, DNS rebinding & redirect-to-private blocking, secret scrubbing, canary redaction in public reports, and 1-byte ML-DSA-87 + EvidenceManifest tamper detection.
