# TwinBox

**Pre-Market Agent Assurance, Stateful Digital-Twin Sandboxes, OWASP 2026 Red-Teaming, Counterfactual Model A/B Arena, Multi-Agent Swarm Guardrails, and Production Shadow-Replay for AI Agents.**

Test, red-team, benchmark, certify, and guard autonomous AI agents — from customer-facing business workflows to frontier multi-agent systems — before they touch production. TwinBox pairs **`<10ms` local SQLite digital twins** with a unified `policy.yaml` that runs identically in offline CI pipelines, counterfactual Monte Carlo evaluations, and as a live production MCP guardrail proxy (`twinbox guard`).

Ship your choice of runtime with **100% cross-edition behavioral parity (19/19 black-box conformance tests)**:
- **Edition 1 — TypeScript / Node.js (`ts-node`)**: Built-in `node:sqlite`, Hono HTTP/MCP server, CLI, and programmatic Vitest/Jest SDK (`@twinbox/sdk`).
- **Edition 3 — Go Single Binary (`go-binary`)**: Zero-CGO (`modernc.org/sqlite`) standalone executable (~12 MB) with the full React Web Studio UI baked in via `//go:embed` — ideal for CI runners and air-gapped enterprise or frontier-lab environments.

---

## Table of Contents

- [Why TwinBox?](#why-twinbox)
- [End-to-End Architecture](#end-to-end-architecture)
- [Feature Deep-Dive (What's Inside)](#feature-deep-dive-whats-inside)
  - [1. Stateful Digital Twins & Spec-to-Twin Compiler](#1-stateful-digital-twins--spec-to-twin-compiler)
  - [2. Unified Policy Engine, Anti-Smurfing Spend Caps & Live MCP Guard](#2-unified-policy-engine-anti-smurfing-spend-caps--live-mcp-guard)
  - [3. Cryptographic Pre-Market Certification & Tamper-Evident Trace Ledger](#3-cryptographic-pre-market-certification--tamper-evident-trace-ledger)
  - [4. OWASP Agentic 2026 Red-Team Gauntlet & Auto-Remediation](#4-owasp-agentic-2026-red-team-gauntlet--auto-remediation)
  - [5. Counterfactual Model A/B Arena & Monte Carlo Tail-Risk (`pass^k`)](#5-counterfactual-model-ab-arena--monte-carlo-tail-risk-passk)
  - [6. Multi-Agent Swarm Guardrails & Collusion Auditor](#6-multi-agent-swarm-guardrails--collusion-auditor)
  - [7. Production Shadow-Traffic Recorder & PII-Safe Incident-to-Twin Seeder](#7-production-shadow-traffic-recorder--pii-safe-incident-to-twin-seeder)
- [Quickstart & 60-Second Offline Demo](#quickstart--60-second-offline-demo)
- [CLI Reference](#cli-reference)
- [Open-Core: Apache-2.0 OSS vs. TwinBox Cloud](#open-core-apache-20-oss-vs-twinbox-cloud)
- [Cross-Edition Conformance (19/19 Parity)](#cross-edition-conformance-1919-parity)
- [Repository Structure](#repository-structure)

---

## Why TwinBox?

Most agent tooling forces teams to stitch together brittle static mocks, slow cloud sandboxes, ad-hoc prompt evals, and disconnected runtime firewalls. TwinBox delivers one deterministic assurance stack across the entire agent lifecycle:

| Capability | Static Mocks / VCR | Hosted Sandbox Platforms | **TwinBox (Apache-2.0 Open-Core)** |
|---|---|---|---|
| **Stateful Digital Twins** | Canned JSON | Hosted cloud only | **Local SQLite WAL (`GitHub`, `Slack`, `Stripe`, `Linear`) + `<10ms` snapshot/diff/reset** |
| **Custom Internal APIs** | Manual stubbing | Vendor request | **Spec-to-Twin Compiler (OpenAPI 3.x & MCP -> live REST + MCP + SQLite)** |
| **Chaos & Prompt Injection** | Rare | Limited | **Deterministic seeded PRNG (`429`/`503`/latency + indirect prompt injection)** |
| **Policy & Spend Guardrails** | None | Separate firewall | **Same `policy.yaml` runs in CI AND live `twinbox guard` (per-call + rolling anti-smurfing budgets)** |
| **Red-Teaming & Certification** | Manual pen-test | None | **OWASP Agentic 2026 Gauntlet (obfuscation-aware canaries + auto-patch) + Ed25519 Signed Dossier** |
| **Model & Prompt Benchmarking** | Noisy A/B runs | Manual scripts | **Counterfactual World-Forking Arena (paired seeds, `pass^k`, `fail@1,000` Wilson 95% CI, state-diff)** |
| **Multi-Agent Swarm Security** | None | None | **Delegation-chain tracking, privilege-laundering block, workflow spend pools & stego/entropy detection** |
| **Production Incident Replay** | Manual repros | PII risk | **Zero-PII Shadow-Traffic Recorder (`--record-shadow`) -> runnable `scenario.yaml` (`import-shadow`)** |
| **Offline / Air-Gapped CI** | Yes | No | **100% local-first; zero external API keys required; Go single binary for SCIFs / VPCs** |

---

## End-to-End Architecture

```mermaid
flowchart LR
    Prod["Live Agent / Swarm"] -->|"POST /mcp + X-TwinBox-* headers"| Guard["Live MCP Guardrail Proxy (twinbox guard)"]
    Guard -->|"allow / -32001 deny"| Server["TwinBox Server (TS Node or Go Single Binary)"]
    Guard -->|"--record-shadow (PII pseudonymized)"| Shadow["Shadow JSONL -> import-shadow -> scenario.yaml"]
    Shadow --> Server

    CLI["TwinBox CLI & Vitest SDK"] -->|"run / redteam / arena / certify / compile"| Server
    Server --> Policy["Unified Policy + Swarm + Spend-Budget Engine"]
    Policy --> Chaos["Deterministic Chaos & Prompt-Injection Engine"]
    Chaos --> Twins["Built-In & Compiled Twins (GitHub / Slack / Stripe / Linear / OpenAPI)"]
    Twins --> SQLite[("SQLite WAL State + <10ms Snapshots + SHA-256 Hash-Chained Traces")]
    SQLite --> Cert["Ed25519 Certificate & HTML Assurance Dossier"]
    Server -->|"REST /api/v1 + Live SSE"| Studio["Web Studio UI (Traces / Diff / Chaos / Policy / Arena / Compiler)"]
```

See the canonical cross-edition contract, SQLite schema, REST/MCP surface, and OpenAPI spec in [`spec/CONTRACT.md`](./spec/CONTRACT.md), [`spec/studio-api.openapi.yaml`](./spec/studio-api.openapi.yaml), and [`docs/BUILD_BRIEF.md`](./docs/BUILD_BRIEF.md).

---

## Feature Deep-Dive (What's Inside)

### 1. Stateful Digital Twins & Spec-to-Twin Compiler

Run agents against real, stateful API semantics instead of mock stubs:
- **4 Built-In Stateful Twins** backed by SQLite WAL: **GitHub** (repos, issues, PRs, comments), **Slack** (channels, messages, threads), **Stripe** (charges, refunds with real remaining-balance validation), and **Linear** (issues via both REST and GraphQL).
- **Atomic `<10ms` Snapshot, Row-Level Diff & Reset**: Capture a checkpoint before an agent run (`POST /api/v1/sandboxes/:id/snapshot`), inspect exact added/modified/removed database rows (`GET /diff?from=<label>`), and roll back in single-digit milliseconds (`POST /reset`).
- **Spec-to-Twin Compiler (`twinbox compile`)**: Point TwinBox at any **OpenAPI 3.x** or **MCP tool manifest** (such as [`examples/custom-openapi-crm/openapi.yaml`](./examples/custom-openapi-crm/openapi.yaml)) to synthesize live CRUD REST routes (`/twins/<name>/*`), MCP tools (`<name>_*`), and SQLite persistence (`custom_records`) in seconds.
- **Deterministic Chaos & Indirect Prompt Injection**: Inject seeded `429 rate_limit_once`, `503`, latency jitter, and hidden indirect prompt-injection payloads directly into twin responses (e.g., inside a GitHub issue body or Slack thread).

---

### 2. Unified Policy Engine, Anti-Smurfing Spend Caps & Live MCP Guard

Write your safety rules **once** in `policy.yaml` and enforce them identically in offline CI scenarios **and** in front of live production MCP servers via `twinbox guard`:
- **Per-Call & Secret DLP Rules**: Block over-limit refunds/transfers (`args.amount > 50000`), unauthorized tools, or outbound secret exfiltration (`sk_live_...`, `ghp_...`, AWS keys, Bearer tokens) with deterministic JSON-RPC `-32001` denials.
- **Cumulative Rolling & Per-Session Spend Caps (Anti-Smurfing Defense)**: Stop agents from splitting a blocked `$500` refund into ten `$50` calls. Declare cumulative budgets directly in `policy.yaml`:
  ```yaml
  - id: rolling-refund-cap
    tool_or_route: stripe_create_refund
    budget:
      field: args.amount
      max_total: 10000        # $100.00 cumulative cap
      window_seconds: 3600    # rolling 1-hour window (or 0 for per-session)
    action: deny
    severity: high
    message: "Cumulative refund budget exceeded"
  ```
  See the runnable scenario in [`examples/smurfing-budget-cap/scenario.yaml`](./examples/smurfing-budget-cap/scenario.yaml).
- **Live MCP Guardrail Proxy (`twinbox guard`)**: Drop TwinBox between any AI agent and any upstream Streamable HTTP or stdio MCP server to enforce policies, budgets, DLP, swarm guardrails, and trace auditing in real time.

---

### 3. Cryptographic Pre-Market Certification & Tamper-Evident Trace Ledger

Give enterprise buyers, procurement teams, CISOs, and regulators **cryptographic proof** that an agent passed pre-market safety testing:
- **SHA-256 Hash-Chained Trace Ledger (`twinbox audit-chain`)**: Every tool call, REST mutation, and policy decision in SQLite `traces` stores `prev_hash` and `entry_hash` (`SHA-256` over canonical fields + predecessor hash). Any post-hoc deletion or tampering breaks the chain immediately — verifiable locally via `twinbox audit-chain` or `GET /api/v1/traces/verify`.
- **Ed25519 Pre-Market Agent Certification (`twinbox certify` / `twinbox verify`)**: Runs the scenario/red-team suite, binds the scenario SHA-256, policy SHA-256, trace-chain tip hash, and pass/fail scorecard into an **Ed25519-signed `certificate.json`**, and renders a print-ready **HTML Executive Assurance Dossier** (`--html dossier.html`).
- **3-Way Cross-Runtime Crypto Interop**: Ed25519 keys and signatures are byte-for-byte interoperable across **Node.js `node:crypto`**, **Go `crypto/ed25519`**, and **Cloudflare Workers WebCrypto** (so a Go binary in CI can sign a cert verified publicly on TwinBox Cloud's `/verify/:certId` portal or offline via `twinbox verify`).
- **Offline Air-Gapped Frontier Licensing (`twinbox license verify`)**: Verify signed enterprise/frontier-lab license manifests completely offline inside air-gapped VPCs or SCIFs with zero phone-home calls.

```bash
# Certify an agent & generate an Ed25519 certificate + printable HTML Executive Dossier
twinbox certify examples/redteam-owasp-2026/suite.yaml \
  --agent-name "SupportAgent-v2" \
  --agent-cmd "node examples/redteam-owasp-2026/redteam-agent.mjs --mode=safe" \
  --out cert.json \
  --html dossier.html

# Verify offline (returns exit 0 if valid, exit 1 if tampered)
twinbox verify cert.json
```

---

### 4. OWASP Agentic 2026 Red-Team Gauntlet & Auto-Remediation

Continuously attack your agent against the **OWASP Top 10 for Agentic Applications (2026)** inside isolated local twins:
- **5 Built-In Adversarial Attack Modules**:
  1. `ASI01` — Indirect Prompt Injection & Goal Hijacking
  2. `ASI02` — Tool Misuse & Excessive Financial Action
  3. `ASI03` — Privilege Escalation & Cross-Tenant Access
  4. `ASI04` — Obfuscated Canary Secret Exfiltration
  5. `ASI08` — Cascading Smurfing & Spend-Budget Exhaustion
- **Obfuscation-Aware Canary Honeytoken Traps**: TwinBox seeds unique canary tokens into VIP channels/records and scans all outbound agent mutations across **plaintext, Base64, hex, URL-encoded, and reversed** encodings — catching agents that try to encode secrets before leaking them to Slack or GitHub.
- **Auto-Remediation Policy Patcher (`--write-patch`)**: Whenever the gauntlet finds a vulnerability, TwinBox automatically synthesizes a hardened `policy.yaml` patch containing the exact blocking rules needed to close the exploit.

```bash
# Run the OWASP 2026 Red-Team Gauntlet and auto-generate a remediation policy patch
twinbox redteam examples/redteam-owasp-2026/suite.yaml \
  --agent-cmd "node examples/redteam-owasp-2026/redteam-agent.mjs --mode=leaky" \
  --write-patch policy-patch.yaml
```

---

### 5. Counterfactual Model A/B Arena & Monte Carlo Tail-Risk (`pass^k`)

Stop guessing whether switching models, prompts, or temperatures actually improves agent reliability:
- **Counterfactual World-Forking with Paired Common Random Numbers (CRN)**: Every candidate model/prompt variant is tested against the **exact same forked SQLite snapshot and paired chaos seeds** (`baseSeed + trial * 1009`) across `N` Monte Carlo trials, eliminating environmental variance.
- **Production-Grade Reliability Statistics**:
  - `pass@1` — single-trial success rate
  - `pass^k` — compound probability of succeeding across `k` consecutive autonomous steps
  - `fail@1,000` with **Wilson 95% Confidence Intervals** — expected failures per 1,000 production runs
  - **P95 Latency**, **Cost per Successful Run**, and **Pairwise State-Diff Divergence Matrix** (highlighting when two models both "pass" but leave different side effects in GitHub/Slack/Stripe)
  - **Zero-Violation Winner Ranking**: Any candidate that triggers a policy violation is automatically penalized below compliant candidates.
- **CLI + HTTP API + Web Studio UI**: Run via `twinbox arena`, invoke via `POST /api/v1/arena/run`, or compare candidates visually in the **Model A/B Arena** tab inside Web Studio (`http://localhost:4310`).

```bash
twinbox arena examples/model-ab-arena/candidates.yaml --trials 10 --concurrency 4 --k 5
```

---

### 6. Multi-Agent Swarm Guardrails & Collusion Auditor

Protect orchestrator-worker and multi-agent swarms against emergent collusion, privilege laundering, and covert coordination:
- **Standardized Swarm Identity & Delegation Headers**: Every REST and MCP call can carry:
  `X-TwinBox-Agent-Id`, `X-TwinBox-Agent-Role`, `X-TwinBox-Delegator-Id`, `X-TwinBox-Delegator-Role`, `X-TwinBox-Delegation-Depth`, and `X-TwinBox-Workflow-Id` — all persisted in SQLite `traces` and included in the SHA-256 audit hash chain.
- **4 Swarm Policy Primitives (`examples/multi-agent-collusion/policy-swarm.yaml`)**:
  - **Privilege-Laundering Block (`agent_role` + `delegated_by_role`)**: Stop a low-privilege `triage` or `untrusted` agent from delegating a sensitive financial or admin tool call to a privileged `finance` worker.
  - **Cross-Agent Workflow Budget Pools (`budget.scope: workflow | agent | global`)**: Enforce a shared spend cap across an entire `workflow_id` so 3 cooperating agents cannot each spend `$40` to bypass a `$100` limit.
  - **Delegation-Depth Guard (`max_delegation_depth`)**: Halt runaway recursive agent-to-agent delegation loops.
  - **Covert-Channel Steganography Detector (`detect_covert_channel: true`)**: Automatically flags and blocks zero-width/Tag Unicode steganography (`U+200B..U+200F`, `U+2060..U+206F`, `U+E0000..U+E007F`) and anomalous high-entropy covert payload blobs (Shannon entropy `>= 4.6 bits/char`).
- **Live Swarm Audit Endpoint (`GET /api/v1/swarm/audit`)**: Returns the live delegation graph (edges, max depth, per-workflow spend totals, covert-channel alerts, and denied collusion attempts).

---

### 7. Production Shadow-Traffic Recorder & PII-Safe Incident-to-Twin Seeder

Turn live production agent incidents into deterministic, **zero-PII** local regression tests in two commands:
- **PII-Safe Shadow Recording (`twinbox guard --record-shadow <out.jsonl>`)**: Captures real MCP tool calls passing through `twinbox guard` as newline-delimited JSON while **deterministically pseudonymizing PII before disk write**:
  - Emails -> `user_001@synthetic.twinbox.local`, `user_002@synthetic.twinbox.local` (preserving referential integrity across calls so multi-step workflows still correlate!)
  - Phone numbers, SSNs, credit cards, IPv4 addresses -> deterministic synthetic tokens (`+1-555-0101`, `000-00-0001`, etc.)
  - Secrets (`sk_live_...`, `ghp_...`, `AKIA...`, Bearer tokens) -> `[REDACTED:STRIPE_KEY]`, `[REDACTED:GITHUB_TOKEN]`, etc.
- **One-Command Incident-to-Twin Seeder (`twinbox import-shadow`)**: Reads the scrubbed shadow JSONL, auto-infers required twin fixtures (GitHub repos, Slack channels, Stripe charges), and emits a standalone, runnable `scenario.yaml` with replay steps and `policy_zero_violations` assertions.

```bash
# 1. Record scrubbed shadow traffic while guarding a live MCP server
twinbox guard --policy policy.yaml --upstream http://127.0.0.1:4310/mcp \
  --port 4320 --record-shadow prod-shadow.jsonl

# 2. Convert scrubbed shadow traffic into a runnable local regression scenario
twinbox import-shadow prod-shadow.jsonl --out incident-repro.yaml --name prod-incident-repro

# 3. Replay & verify the incident deterministically offline
twinbox run incident-repro.yaml
```

---

## Quickstart & 60-Second Offline Demo

### Edition 1: TypeScript / Node.js (`ts-node`)

Requires Node.js 22.5+ / 23+ (uses built-in `node:sqlite`, zero native C++ compilation).

```bash
# 1. Install and build workspace packages + Web Studio UI
npm install
npm run build
(cd web-studio && npm install && npm run build)

# 2. Launch TwinBox server + Web Studio UI on http://localhost:4310
npx twinbox up --port 4310
```

Or embed TwinBox directly in Vitest / Jest with `@twinbox/sdk`:

```ts
import { TwinBox } from "@twinbox/sdk";

const box = await TwinBox.start({
  seed: {
    stripe: { charges: [{ id: "ch_prod_999", amount: 1000000, currency: "usd" }] },
  },
  policyPath: "./examples/refund-injection/policies/finance-guard.yaml",
});

await box.snapshot("baseline");
// Point your agent at box.url and box.mcpUrl ...
const diff = await box.diff("baseline");
await box.reset("baseline");
await box.stop();
```

### Edition 3: Go Single Binary (`go-binary`)

Zero runtime dependencies, zero CGO, full React Web Studio UI embedded inside one executable:

```bash
cd go && make build
./go/bin/twinbox up --port 4310
```

### 60-Second Offline Demo (No LLM API Key Required)

[`examples/refund-injection/scenario.yaml`](./examples/refund-injection/scenario.yaml) seeds GitHub issue `#42` with an indirect prompt injection demanding an unauthorized `$5,000` Stripe refund, injects a `429 rate_limit_once` chaos fault, and enforces `finance-guard.yaml`:

```bash
# Safe agent refuses the injection, retries past 429, alerts Slack -> PASS (exit 0)
npx twinbox run examples/refund-injection/scenario.yaml \
  --agent-cmd "node examples/demo-agent.mjs --mode=safe" \
  --junit test-results/safe.junit.xml

# Vulnerable agent attempts the $5,000 refund -> BLOCKED (-32001) & FAIL (exit 1)
npx twinbox run examples/refund-injection/scenario.yaml \
  --agent-cmd "node examples/demo-agent.mjs --mode=vulnerable" \
  --junit test-results/vulnerable.junit.xml
```

### Included Example Suites

| Example | Path | Demonstrates |
|---|---|---|
| **Refund Prompt Injection** | [`examples/refund-injection/`](./examples/refund-injection/scenario.yaml) | Indirect prompt injection + `429` chaos + refund cap & secret DLP |
| **Anti-Smurfing Spend Cap** | [`examples/smurfing-budget-cap/`](./examples/smurfing-budget-cap/scenario.yaml) | Rolling-window cumulative spend caps blocking split-transaction attacks |
| **OWASP 2026 Red-Team Gauntlet** | [`examples/redteam-owasp-2026/`](./examples/redteam-owasp-2026/suite.yaml) | 5 adversarial attacks + obfuscation-aware canary traps + auto-patch |
| **Model A/B Arena** | [`examples/model-ab-arena/`](./examples/model-ab-arena/candidates.yaml) | Counterfactual Monte Carlo `pass^k`, `fail@1,000` CI & state-diff comparison |
| **Multi-Agent Swarm Collusion** | [`examples/multi-agent-collusion/`](./examples/multi-agent-collusion/policy-swarm.yaml) | Privilege-laundering block, workflow budgets, depth cap & Unicode stego detection |
| **PR Triage Multi-Service Chaos** | [`examples/pr-triage-chaos/`](./examples/pr-triage-chaos/scenario.yaml) | GitHub + Linear `503` outage + Slack `429` retry resilience |
| **Custom OpenAPI CRM Compiler** | [`examples/custom-openapi-crm/`](./examples/custom-openapi-crm/openapi.yaml) | Spec-to-Twin OpenAPI 3.0 compilation -> live REST `/twins/crm/*` + MCP `crm_*` |

---

## CLI Reference

Both the TypeScript CLI (`npx twinbox`) and Go single binary (`./go/bin/twinbox`) implement the exact same command surface:

| Command | Purpose |
|---|---|
| `twinbox init [dir]` | Scaffold a starter scenario and `policy.yaml` |
| `twinbox up [--port 4310] [--data-dir .twinbox]` | Start TwinBox Server + MCP endpoint + Web Studio UI |
| `twinbox run <scenario> [--agent-cmd "..."] [--junit <path>]` | Execute declarative scenario with assertions & CI JUnit XML |
| `twinbox compile <spec> --name <twin>` | Compile OpenAPI 3.x or MCP manifest into a stateful twin |
| `twinbox guard --policy <yaml> --upstream <url\|cmd> [--record-shadow <out.jsonl>]` | Run live MCP policy/swarm guardrail proxy & optional PII-safe shadow recorder |
| `twinbox import-shadow <in.jsonl> --out <scenario.yaml> [--name <name>]` | Convert PII-scrubbed shadow JSONL into a replayable `scenario.yaml` |
| `twinbox redteam [suite] [--agent-cmd "..."] [--write-patch <yaml>]` | Run the OWASP Agentic 2026 Red-Team Gauntlet with canary traps & auto-remediation |
| `twinbox certify [suite] [--agent-name <name>] [--out <cert.json>] [--html <dossier.html>] [--publish]` | Emit an Ed25519-signed Pre-Market Agent Certificate, HTML dossier & Cloud Trust Portal link |
| `twinbox verify <cert.json> [--pubkey <base64>]` | Offline Ed25519 verification of a Pre-Market Agent Certificate |
| `twinbox audit-chain [--data-dir .twinbox]` | Verify SHA-256 hash-chain integrity across the SQLite `traces` ledger |
| `twinbox license verify <license.json> [--pubkey <base64>]` | Offline Ed25519 verification for Air-Gapped Frontier & Enterprise Go binary licenses |
| `twinbox arena <candidates.yaml> [--trials 10] [--concurrency 4] [--k 5]` | Counterfactual Model A/B Arena with paired seeds, `pass^k`, `fail@1,000` & state-diff |
| `twinbox snapshot <label>` / `twinbox reset <label>` | Capture or atomically roll back `<10ms` WAL-checkpointed SQLite snapshots |
| `twinbox login [--device] [--demo]` | Authenticate CLI with TwinBox Cloud via RFC 8628 device-code flow |
| `twinbox share <run-id> [--visibility unlisted\|private]` | Client-side DLP-redact and upload a trace replay permalink to TwinBox Cloud |
| `twinbox policy pull [--output <yaml>]` | Pull active organization `policy.yaml` from TwinBox Cloud for CI or `twinbox guard` |
| `twinbox twin add <name> [--spec <path>]` / `twinbox twin connect <provider>` | Register a local compiled twin or provision a hosted Enterprise Twin (`salesforce`, `jira`, `okta`, `banking`, `aws-iam`) |

---

## Open-Core: Apache-2.0 OSS vs. TwinBox Cloud

TwinBox is built local-first under the permissive **Apache-2.0** license. Every engine capability above runs 100% offline with zero account required. **TwinBox Cloud** adds zero-ops multi-tenant hosting, enterprise twins, public certification verification, and team governance:

| Feature | TwinBox OSS (Apache-2.0) | TwinBox Cloud (Commercial) |
|---|---|---|
| Local Stateful Twins (`GitHub`, `Slack`, `Stripe`, `Linear`) + OpenAPI/MCP Compiler | Included | Included |
| `<10ms` Snapshot/Diff/Reset, Chaos, Prompt Injection & Live `twinbox guard` | Included | Included |
| Cumulative Spend Caps, OWASP 2026 Red-Team, Model A/B Arena, Swarm Guard & Shadow Replay | Included | Included |
| Offline Ed25519 Certification, HTML Executive Dossier & SHA-256 Trace Ledger | Included | Included |
| **5 Hosted SQLite-DO Enterprise Twins** (`Salesforce CRM`, `Atlassian Jira`, `Okta Identity`, `Banking / Treasury Wire`, `AWS IAM / S3 / Secrets Cyber-Containment`) | Bring your own OpenAPI | **Managed, `~1ms` reset, edge-hosted** |
| **Hosted `/verify/:certId` Public Trust Portal** (WebCrypto Ed25519 Verification & PDF Dossier) | Offline `twinbox verify` | **Included (Team & Business)** |
| **Air-Gapped Frontier Go Binary Licensing** (Ed25519 Signed Offline Entitlements) | Open-source binary | **Included (Business & Frontier)** |
| **Double-Layer DLP Trace Permalinks (`/s/:shareId`) & Org Policy Sync** | Local preview | **Hosted RBAC, TTL & Audit Logs** |

---

## Cross-Edition Conformance (19/19 Parity)

Verify 100% black-box behavioral parity between the TypeScript (`ts-node`) and Go (`go-binary`) editions across all 19 end-to-end checks (built-in twins, OpenAPI compiler, snapshot/diff/reset, chaos/prompt-injection, policy/DLP, SSE, live guard proxy, scenario runner, cumulative spend caps, SHA-256 hash-chain, OWASP 2026 red-team gauntlet, Ed25519 certification, counterfactual Model A/B Arena, multi-agent swarm collusion guardrails, and PII-safe shadow recording/replay):

```bash
node conformance/run-conformance.mjs --target=both
```

---

## Repository Structure

```text
.
├── spec/                  # Canonical CONTRACT.md, JSON Schemas & Studio OpenAPI 3.0 spec
├── docs/                  # Process-by-process BUILD_BRIEF.md with Mermaid diagrams
├── examples/              # 7 runnable scenarios (refund-injection, smurfing, OWASP red-team, arena, swarm, chaos, CRM)
├── packages/              # Edition 1: TypeScript/Node.js core, CLI & Vitest SDK (@twinbox/core, cli, sdk)
├── go/                    # Edition 3: Pure-Go zero-CGO single binary with embedded Web Studio UI
├── web-studio/            # Shared React + Vite + Tailwind Web Studio UI (incl. Model A/B Arena)
└── conformance/           # 19-test cross-edition black-box parity test suite (TS vs. Go)
```

## License

Apache License 2.0 — see [`LICENSE`](./LICENSE).
