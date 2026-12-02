# TwinBox

**Pre-Market Agent Assurance, Stateful Digital-Twin Sandboxes, OWASP 2026 Red-Teaming, Counterfactual Model A/B Arena, Multi-Agent Swarm Guardrails, and Production Shadow-Replay for AI Agents.**

Test, red-team, benchmark, certify, and guard autonomous AI agents — from customer-facing business workflows to frontier multi-agent systems — before they touch production. TwinBox pairs **`<10ms` local SQLite digital twins** with a unified `policy.yaml` that runs identically in offline CI pipelines, counterfactual Monte Carlo evaluations, and as a live production MCP guardrail proxy (`twinbox guard`).

Ship your choice of runtime with **100% cross-edition behavioral parity (28/28 black-box conformance tests)**:
- **Edition 1 — TypeScript / Node.js (`ts-node`)**: Built-in `node:sqlite`, Hono HTTP/MCP server, CLI, and programmatic Vitest/Jest SDK (`@twinbox/sdk`).
- **Edition 3 — Go Single Binary (`go-binary`)**: Zero-CGO (`modernc.org/sqlite`) standalone executable (~12 MB) with the full React Web Studio UI baked in via `//go:embed` — ideal for CI runners and air-gapped enterprise or frontier-lab environments.

> **Engineering Assurance & Scope Docs:** See [`docs/ASSURANCE_COVERAGE_AND_EVIDENCE.md`](./docs/ASSURANCE_COVERAGE_AND_EVIDENCE.md) for the exact OWASP/NIST control coverage matrix & privacy limitations, and [`docs/PRIVATE_DEPLOYMENT_HARDENING.md`](./docs/PRIVATE_DEPLOYMENT_HARDENING.md) for the fail-closed production & air-gapped deployment guide.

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
- [Cross-Edition Conformance (28/28 Parity)](#cross-edition-conformance-2828-parity)
- [Repository Structure](#repository-structure)

---

## Why TwinBox?

Most agent tooling forces teams to stitch together brittle static mocks, slow cloud sandboxes, ad-hoc prompt evals, and disconnected runtime firewalls. TwinBox delivers one deterministic assurance stack across the entire agent lifecycle:

| Capability | Static Mocks / VCR | Hosted Sandbox Platforms | **TwinBox (Apache-2.0 Open-Core)** |
|---|---|---|---|
| **Stateful Digital Twins** | Canned JSON | Hosted cloud only | **Local SQLite WAL (`GitHub`, `Slack`, `Stripe`, `Linear`) + `<10ms` snapshot/diff/reset** |
| **Custom Internal APIs** | Manual stubbing | Vendor request | **Spec-to-Twin Compiler (OpenAPI 3.x & MCP -> live REST + MCP + SQLite)** |
| **Chaos & Prompt Injection** | Rare | Limited | **Deterministic seeded PRNG (`429`/`503`/latency + indirect prompt injection)** |
| **Policy & Spend Guardrails** | None | Separate firewall | **Same `policy.yaml` runs in CI AND live `twinbox guard` (fail-closed `production` profile + durable atomic SQLite rolling budgets)** |
| **Red-Teaming & Attestation** | Manual pen-test | None | **OWASP Agentic 2026 Gauntlet (obfuscation-aware canaries + auto-patch) + Ed25519 Signed Dossier (trusted key-rings, rotation & expiry)** |
| **Model & Prompt Benchmarking** | Noisy A/B runs | Manual scripts | **Counterfactual World-Forking Arena (paired seeds, `pass^k`, `fail@1,000` Wilson 95% CI, state-diff)** |
| **Multi-Agent Swarm Security** | None | None | **HMAC-SHA256 signed identity tokens, delegation-chain & privilege-laundering block, workflow spend pools & stego/entropy detection** |
| **Production Incident Replay** | Manual repros | PII risk | **Opt-in Scrubbed & Allowlist-Minimized Shadow Recorder (`--record-shadow`, `0600` perms) -> runnable `scenario.yaml` (`import-shadow`)** |
| **Offline / Air-Gapped CI** | Yes | No | **100% local-first with `--offline` / `TWINBOX_OFFLINE=1` hard egress block; Go single binary for SCIFs / VPCs** |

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

### 2. Unified Policy Engine, Fail-Closed Production Profile, Durable Budgets & Live MCP Guard

Write your safety rules **once** in `policy.yaml` and enforce them identically in offline CI scenarios **and** in front of live production MCP servers via `twinbox guard`:
- **Explicit `production` Fail-Closed Profile (`--profile production` / `TWINBOX_PROFILE=production`)**: Refuses to start on missing, empty, or malformed policies, unknown actions, or invalid regexes; defaults omitted `default_action` to **`deny`** (while preserving deliberate `dev` allow behavior for local sandbox prototyping).
- **Durable Atomic SQLite Spend Caps (Anti-Smurfing Defense)**: Cumulative rolling-window & per-session budgets are persisted in SQLite (`budget_ledger`) using atomic `BEGIN IMMEDIATE` transactions — surviving restarts, enforcing limits across concurrent guard instances, deduplicating idempotent retries (`X-TwinBox-Idempotency-Key`), and supporting explicit rollback on upstream failure (`release_on_upstream_error: true`):
  ```yaml
  - id: rolling-refund-cap
    tool_or_route: stripe_create_refund
    budget:
      field: args.amount
      max_total: 10000        # $100.00 cumulative cap
      window_seconds: 3600    # rolling 1-hour window (or 0 for per-session)
      release_on_upstream_error: true
    action: deny
    severity: high
    message: "Cumulative refund budget exceeded"
  ```
  See the runnable scenario in [`examples/smurfing-budget-cap/scenario.yaml`](./examples/smurfing-budget-cap/scenario.yaml).
- **Live MCP Guardrail Proxy (`twinbox guard`) with Credential & Egress Isolation**: Drop TwinBox between any AI agent and any upstream Streamable HTTP or stdio MCP server with `--allowed-upstream-hosts` (egress allowlist), `--upstream-auth-header` (guard holds upstream credentials so agents never see them), and `--offline` (blocks all outbound cloud/studio network calls).

---

### 3. Cryptographic Pre-Market Attestation & Tamper-Evident Trace Ledger

Give enterprise buyers, procurement teams, CISOs, and auditors **cryptographically verifiable test evidence** bound to a specific agent build, policy, scenario, and trace ledger (see [`docs/ASSURANCE_COVERAGE_AND_EVIDENCE.md`](./docs/ASSURANCE_COVERAGE_AND_EVIDENCE.md) for the distinction between automated probe coverage and legal certification):
- **SHA-256 Hash-Chained Trace Ledger (`twinbox audit-chain`)**: Every tool call, REST mutation, and policy decision in SQLite `traces` stores `prev_hash` and `entry_hash` (`SHA-256` over canonical fields + predecessor hash). Any post-hoc deletion or tampering breaks the chain immediately — verifiable locally via `twinbox audit-chain` or `GET /api/v1/traces/verify`.
- **Hardened Ed25519 Attestation (`twinbox certify` / `twinbox verify`)**:
  - Binds scenario SHA-256, policy SHA-256, optional `artifactSha256`/`configSha256`, `expiresAt`, and trace-chain tip hash into an Ed25519-signed `certificate.json` and HTML dossier rendered strictly from the signed `payloadB64` bytes.
  - **Trusted Issuer Key-Rings & Full-Field Tamper Rejection**: Supports `--trusted-key <old,new>` for zero-downtime key rotation, `--require-trusted-issuer` to reject self-embedded keys, explicit `trustLevel` classification (`trusted-issuer` vs `self-attested`), expiry enforcement, and deep comparison rejecting ANY modified outer display field (`agent.name`, `controls`, `digests`, `summary`).
- **3-Way Cross-Runtime Crypto Interop**: Ed25519 keys and signatures are byte-for-byte interoperable across **Node.js `node:crypto`**, **Go `crypto/ed25519`**, and **Cloudflare Workers WebCrypto**.
- **Offline Air-Gapped Frontier Licensing (`twinbox license verify`)**: Verify signed enterprise/frontier-lab license manifests completely offline inside air-gapped VPCs or SCIFs with zero phone-home calls.

```bash
# Emit an Ed25519-signed assurance attestation + printable HTML dossier
twinbox certify examples/redteam-owasp-2026/suite.yaml \
  --agent-name "SupportAgent-v2" \
  --agent-cmd "node examples/redteam-owasp-2026/redteam-agent.mjs --mode=safe" \
  --out cert.json \
  --html dossier.html

# Verify offline against a pinned/rotated trusted issuer key-ring (exit 0 valid, exit 1 tampered/untrusted/expired)
twinbox verify cert.json --require-trusted-issuer --trusted-key "<OLD_PUBKEY_B64>,<NEW_PUBKEY_B64>"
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

Protect orchestrator-worker and multi-agent swarms against spoofed identity, emergent collusion, privilege laundering, and covert coordination:
- **Cryptographically Signed Agent Identity Tokens (`--identity-secret --require-signed-identity`)**: In production mode, agents present an HMAC-SHA256 signed `X-TwinBox-Identity-Token` binding `agentId`, `agentRole`, `delegatorId`, `delegatorRole`, `allowedDelegators`, `delegationDepth`, `workflowId`, and `exp`. Unsigned, tampered, expired, or unauthorized-delegation requests are rejected immediately (`-32001`), and spoofable plaintext `X-TwinBox-*` headers are ignored.
- **4 Swarm Policy Primitives (`examples/multi-agent-collusion/policy-swarm.yaml`)**:
  - **Privilege-Laundering Block (`agent_role` + `delegated_by_role`)**: Stop a low-privilege `triage` or `untrusted` agent from delegating a sensitive financial or admin tool call to a privileged `finance` worker.
  - **Cross-Agent Workflow Budget Pools (`budget.scope: workflow | agent | global`)**: Enforce a durable SQLite shared spend cap across an entire `workflow_id` so 3 cooperating agents cannot each spend `$40` to bypass a `$100` limit.
  - **Delegation-Depth Guard (`max_delegation_depth`)**: Halt runaway recursive agent-to-agent delegation loops.
  - **Covert-Channel Steganography Detector (`detect_covert_channel: true`)**: Automatically flags and blocks zero-width/Tag Unicode steganography (`U+200B..U+200F`, `U+2060..U+206F`, `U+E0000..U+E007F`) and anomalous high-entropy covert payload blobs (Shannon entropy `>= 4.6 bits/char`).
- **Live Swarm Audit Endpoint (`GET /api/v1/swarm/audit`)**: Returns the live delegation graph (edges, max depth, per-workflow spend totals, covert-channel alerts, and denied collusion attempts).

---

### 7. Opt-In Scrubbed Shadow-Traffic Recorder & Incident-to-Twin Seeder

Turn live agent incidents into deterministic local regression tests while minimizing sensitive data exposure:
- **Opt-In Scrubbed & Allowlist-Minimized Recording (`twinbox guard --record-shadow <out.jsonl>`)**: Disabled by default; writes files with **`0o600` owner-only permissions** (`0o700` directory) and retention expiry metadata (`--shadow-retention-days`).
  - **Best-effort scrubbing & deterministic pseudonymization:** Redacts common secrets (`sk_live_...`, `ghp_...`, `AKIA...`, LLM API keys, JWTs, Bearer tokens, PEM private keys, SSNs, card numbers) and sensitive nested field names (`full_name`, `address`, `dob`, `password`, etc.); pseudonymizes emails (`user_001@synthetic.twinbox.local`), phone numbers (`+1-555-0101`), and IPv4 addresses (`198.51.100.1`) consistently across calls.
  - **Schema-aware data minimization (recommended for sensitive workloads):** Pass `--shadow-allow-fields owner,repo,channel,amount --shadow-omit-responses` to drop response bodies and omit any argument fields outside your explicit allowlist. *Note: Regex and key-name scrubbing cannot guarantee zero PII inside arbitrary unstructured prose; use allowlist mode and test on synthetic data before enabling on production traffic.*
- **One-Command Incident-to-Twin Seeder (`twinbox import-shadow`)**: Reads the scrubbed shadow JSONL, auto-infers required twin fixtures (GitHub repos, Slack channels, Stripe charges), and emits a standalone, runnable `scenario.yaml` with replay steps and `policy_zero_violations` assertions.

```bash
# 1. Opt-in minimized shadow recording while guarding an MCP server (0600 permissions)
twinbox guard --profile production --policy policy.yaml --upstream http://127.0.0.1:4310/mcp \
  --port 4320 --record-shadow prod-shadow.jsonl \
  --shadow-allow-fields channel,text --shadow-omit-responses --shadow-retention-days 7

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
| `twinbox guard --policy <yaml> --upstream <url\|cmd> [--profile production] [--privacy-profile strict] [--offline] [--require-single-use-tokens] [--checkpoint-secret <sec>] [--stdio-env K=V]` | Run live MCP guardrail proxy (mandatory production auth + key-ring rotation, durable execution idempotency, action-bound approvals, isolated stdio child env, strict privacy profile & optional minimized shadow recorder) |
| `twinbox import-shadow <in.jsonl> --out <scenario.yaml> [--name <name>]` | Convert scrubbed shadow JSONL into a replayable `scenario.yaml` |
| `twinbox retention purge [--shadow <file>] [--data-dir <dir>] [--days <N>] [--checkpoint-secret <sec>]` | Atomically delete expired shadow JSONL records (`0600` perms) and SQLite traces while writing an HMAC-signed retention checkpoint |
| `twinbox redteam [suite] [--agent-cmd "..."] [--write-patch <yaml>]` | Run the OWASP Agentic 2026 Red-Team Gauntlet with canary traps & auto-remediation |
| `twinbox certify [suite] [--agent-name <name>] [--out <cert.json>] [--html <dossier.html>] [--publish]` | Emit an Ed25519-signed Pre-Market Agent Certificate, HTML dossier & Cloud Trust Portal link |
| `twinbox verify <cert.json> [--pubkey <base64>]` | Offline Ed25519 verification of a Pre-Market Agent Certificate |
| `twinbox audit-chain [--data-dir .twinbox] [--checkpoint-secret <sec>]` | Verify SHA-256 hash-chain and signed retention checkpoint integrity across the SQLite `traces` ledger |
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

## Cross-Edition Conformance (28/28 Parity)

Verify 100% black-box behavioral parity between the TypeScript (`ts-node`) and Go (`go-binary`) editions across all 28 end-to-end checks (built-in twins, OpenAPI compiler, snapshot/diff/reset, chaos/prompt-injection, policy/DLP, SSE, live guard proxy, scenario runner, cumulative spend caps, SHA-256 hash-chain, OWASP 2026 red-team gauntlet, Ed25519 attestation, counterfactual Model A/B Arena, multi-agent swarm collusion guardrails, shadow recording/replay, Cycle 01 production fail-closed guard + durable restart-proof budgets + trusted key-rings (#20–#22), Cycle 02 mandatory auth + air-gap + trace privacy + MCP method gating + post-approval budgets + retention purge (#23–#25), and **Cycle 03 durable execution idempotency + action-bound approvals (#26)**, **signed retention checkpoints + `--privacy-profile strict` (#27)**, and **stdio child secret isolation + rotated HMAC key ring + cross-instance JTI replay blocking (#28)**):

```bash
node conformance/run-conformance.mjs --target=both
```

---

## Repository Structure

```text
.
├── spec/                  # Canonical CONTRACT.md, JSON Schemas & Studio OpenAPI 3.0 spec
├── docs/                  # BUILD_BRIEF.md, ASSURANCE_COVERAGE_AND_EVIDENCE.md & PRIVATE_DEPLOYMENT_HARDENING.md
├── examples/              # 7 runnable scenarios (refund-injection, smurfing, OWASP red-team, arena, swarm, chaos, CRM)
├── packages/              # Edition 1: TypeScript/Node.js core, CLI & Vitest SDK (@twinbox/core, cli, sdk)
├── go/                    # Edition 3: Pure-Go zero-CGO single binary with embedded Web Studio UI
├── web-studio/            # Shared React + Vite + Tailwind Web Studio UI (incl. Model A/B Arena)
└── conformance/           # 28-test cross-edition black-box parity test suite (TS vs. Go)
```

## License

Apache License 2.0 — see [`LICENSE`](./LICENSE).
