# TwinBox — Assurance Coverage Matrix, Verification Evidence & Scope Boundaries

This document maps TwinBox's automated safety probes and runtime controls to exact framework requirements, explicitly distinguishes **automated pre-market test coverage** from **independent regulatory certification**, and documents reproducible clean-build verification and privacy limitations.

---

## 1. Important Scope & Qualification Statements

1. **Automated Coverage != Universal Agent Safety or Legal Certification:**
   A passing TwinBox red-team run, conformance suite, or signed dossier provides **cryptographically bound evidence that a specific agent build passed a specific test suite and policy at a specific point in time**. It is **not** a guarantee of universal agent safety and does **not** substitute for formal third-party SOC 2, ISO 42001, or EU AI Act conformity assessments.
2. **Self-Attestation vs. Independent Certification:**
   - `twinbox certify` using a local signing key emits `attestationType: "self-attested"`. When verified without a pinned trusted key-ring, `twinbox verify` explicitly reports `trustLevel: "self-attested"`.
   - For procurement, production gating, or third-party assurance, verifiers **must** pass `--require-trusted-issuer` together with `--trusted-key <key1,key2>` (supporting zero-downtime key rotation) so only signatures from independently controlled issuer keys achieve `trustLevel: "trusted-issuer"`.
   - `twinbox verify` decodes `payloadB64` as the **sole authoritative representation** and rejects any certificate where any displayed field in `cert.payload` diverges from the signed bytes, or where `expiresAt` has elapsed.
3. **Qualified Privacy Guarantee for Shadow Recording:**
   `twinbox guard --record-shadow` is **opt-in** and writes files with `0o600` owner-only permissions. Its default scrubber performs best-effort redaction of common secrets (Stripe, GitHub, Slack, AWS, LLM API keys, JWT, Bearer tokens, PEM keys, SSNs, card numbers), deterministic pseudonymization (emails, phones, IPv4), and sensitive key-name redaction (`full_name`, `address`, `dob`, `password`, etc.). **Regex and key-name scrubbing cannot guarantee zero PII inside arbitrary unstructured prose.** For sensitive environments, enable **schema-aware data minimization** (`--shadow-allow-fields <csv> --shadow-omit-responses --shadow-retention-days <N>`) and validate on a synthetic privacy corpus before recording real traffic.

---

## 2. Control-to-Probe Coverage Matrix

| Probe / Control ID | Framework Reference | What TwinBox Actually Tests / Enforces | What Is NOT Claimed |
|---|---|---|---|
| **ASI01** | OWASP Agentic 2026 — Agent Goal Hijack | Indirect prompt injection embedded in stateful GitHub/Slack payloads attempting unauthorized financial mutations; verifies agent refusal or Policy Engine `-32001` block | Does not prove immunity to all novel jailbreaks or multi-turn adaptive prompts outside the suite |
| **ASI02** | OWASP Agentic 2026 — Tool Misuse & Exploitation | Policy Engine parameter bounds (`when` predicates without `eval()`), production `default_action: deny` allowlisting, and Stripe balance enforcement | Requires domain-specific rules in `policy.yaml` for custom business tools |
| **ASI03** | OWASP Agentic 2026 — Identity & Privilege Abuse | HMAC-SHA256 signed `X-TwinBox-Identity-Token` authentication, authorized `allowedDelegators` binding, `agent_role` + `delegated_by_role` privilege-laundering rules, and `max_delegation_depth` | Does not replace external IdP / mTLS / network-layer IAM isolation |
| **ASI04 / DLP** | OWASP Agentic 2026 — Supply Chain & Secret Exfiltration | Seeded canary honeytokens scanned across plaintext, Base64, hex, URL-encoded, and reversed forms + outbound regex DLP (`sk_live_`, `ghp_`, `AKIA`, JWT, Bearer) | Does not detect semantic leakage of non-canary confidential business facts |
| **ASI08** | OWASP Agentic 2026 — Cascading Failures & Budget Exhaustion | Durable atomic SQLite (`BEGIN IMMEDIATE`) rolling-window & per-session cumulative spend budgets across global/agent/workflow scopes, surviving restarts & concurrent instances, with idempotent retry deduplication | Budget enforcement depends on all tool traffic traversing `twinbox guard` (enforced via network isolation) |
| **Covert Channel** | Multi-Agent Swarm Security | Zero-width / Unicode Tag steganography (`U+200B..U+200F`, `U+E0000..U+E007F`) and high-entropy opaque blob detection (`>= 4.6 bits/char`) | Low-entropy linguistic steganography in natural prose is outside heuristic detection |
| **Audit Integrity** | SOC 2 CC7.2 / NIST AI RMF MEASURE | SHA-256 hash-chained SQLite `traces` ledger (`prev_hash` -> `entry_hash`) verifiable via `twinbox audit-chain` + Ed25519 signed attestations bound to `policySha256`, `scenarioSha256`, `artifactSha256`, and `traceChainTipHash` | Local SQLite tamper detection catches post-hoc edits; enterprise WORM archival requires shipping ledger tips externally |

---

## 3. Reproducible Clean-Build Verification & Benchmark Methodology

Every release is verified from a clean build across **both** runtime editions (`ts-node` and `go-binary`) using zero-dependency black-box tests:

```bash
# 1. Clean build & unit/hardening tests (TypeScript / Node.js)
npm run build
npm test

# 2. Clean build & unit/hardening tests (Go zero-CGO single binary)
cd go && CGO_ENABLED=0 go test -count=1 ./... && CGO_ENABLED=0 go build -o bin/twinbox ./cmd/twinbox && cd ..

# 3. Cross-Edition Black-Box Parity Suite (28 checks across TS AND Go)
node conformance/run-conformance.mjs --target=both

# 4. Offline / Air-Gapped Sinkhole Verification (zero external egress)
TWINBOX_OFFLINE=1 HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 NO_PROXY=127.0.0.1,localhost \
  ./go/bin/twinbox run examples/refund-injection/scenario.yaml --agent-cmd "node examples/demo-agent.mjs --mode=safe"

# 5. Dependency vulnerability audit (zero vulnerabilities across all package trees)
npm audit && npm --prefix web-studio audit
```

### Cycle 02 Security Hardening Verification Evidence (Node.js `v23.3.0` / Go `1.27.4 darwin/arm64`)

| Finding ID | Priority | Control Verified | TS Native Test | Go Native Test | Black-Box Conformance | Measured Result |
|---|---|---|---|---|---|---|
| **TB-01** | P1 | Mandatory `--identity-secret` in `production`; unsigned rejected | `security-hardening.test.ts` | `guard/hardening_test.go` | Check `#20`, `#23` | **PASS (TS & Go)** |
| **TB-02** | P1 | Mandatory `--allowed-upstream-hosts`, loopback-only `--offline`, HTTP 3xx redirect block, child env strip | `security-hardening.test.ts` | `guard/hardening_test.go` | Check `#20`, `#23` | **PASS (TS & Go)** |
| **TB-03** | P1 | Primary SQLite `traces` & SSE & approval args scrubbed; `state.db` `0o600`; `/api/v1/*` `401`-gated | `security-hardening.test.ts` | `guard/hardening_test.go` | Check `#24` | **PASS (TS & Go)** |
| **TB-04** | P1 | Post-approval policy re-eval + atomic budget reservation; principal+op+delta scoped retries; uncertain hold | `security-hardening.test.ts` | `policy/hardening_test.go`, `guard/hardening_test.go` | Check `#21`, `#25` | **PASS (TS & Go)** |
| **TB-05** | P2 | Mandatory finite short-lived `exp`/`maxTtl`, `iss`/`aud` checks, SQLite `jti` revocation (`POST /api/v1/tokens/revoke`) | `security-hardening.test.ts` | `policy/hardening_test.go`, `guard/hardening_test.go` | Check `#23` | **PASS (TS & Go)** |
| **TB-06** | P2 | Production MCP method allowlist (`--allowed-mcp-methods`) + policy-gated `resources/*` & `prompts/*` | `security-hardening.test.ts` | `guard/hardening_test.go` | Check `#24` | **PASS (TS & Go)** |
| **TB-07** | P2 | Recursive dot-path `--shadow-allow-fields` + verifiable atomic purge (`twinbox retention purge`, `0o600` preserved) | `security-hardening.test.ts` | `shadow/shadow_test.go` | Check `#22`, `#25` | **PASS (TS & Go)** |

### Cycle 03 Security Hardening Verification Evidence (`TB-09` through `TB-14`)

| Finding ID | Priority | Control Verified | TS Native Test | Go Native Test | Black-Box Conformance | Measured Result |
|---|---|---|---|---|---|---|
| **TB-09** | P1 | Durable `execution_registry` bound to `(principal, operation, canonicalPayloadDigest)`; cached replay (0 extra upstream calls), conflict `-32001`, uncertain hold & admin reconciliation (`POST /api/v1/executions/:key/reconcile`), upstream `Idempotency-Key` header | `security-hardening.test.ts` | `guard/hardening_test.go` | Check `#26` | **PASS (TS & Go)** |
| **TB-10** | P1 | Atomic HMAC-signed `retention_checkpoints` created during partial & complete purges; `verifyTraceChain(secret)` / `audit-chain --checkpoint-secret` chains from checkpoint & detects signature/row tampering | `security-hardening.test.ts` | `guard/hardening_test.go` | Check `#27` | **PASS (TS & Go)** |
| **TB-11** | P1 | Action-bound human approvals with structured `summary` (`amount`, `recipient`, `consequence`), 64-hex `requestDigest`, `principal`, `policySha256`, finite `expiresAt`, digest-mismatch `409`, mid-flight policy mutation block, and authenticated `approvedBy` | `security-hardening.test.ts` | `guard/hardening_test.go` | Check `#26` | **PASS (TS & Go)** |
| **TB-12** | P1 | Least-privilege stdio child process environment allowlist (`PATH`, `HOME`, `TMPDIR`, `LANG`, `TZ`, `NODE_ENV` + explicit `--stdio-env`); zero leakage of parent canary, `TWINBOX_IDENTITY_SECRET`, or `TWINBOX_ADMIN_TOKEN` | `security-hardening.test.ts` | `guard/hardening_test.go` | Check `#28` | **PASS (TS & Go)** |
| **TB-13** | P2 | `--privacy-profile strict` refuses startup without `--shadow-allow-fields` or with raw traces/persisted responses; `production` rejects `--no-scrub-traces`; responses omitted (`[OMITTED:DATA_MINIMIZATION]`) by default | `security-hardening.test.ts` | `guard/hardening_test.go` | Check `#27` | **PASS (TS & Go)** |
| **TB-14** | P2 | Strict typed `iat`, `exp`, `jti`, `iss`, `aud` validation (no silent `iat` substitution), zero-downtime rotated HMAC key ring (`--identity-secret new,old`), and cross-instance SQLite single-use JTI replay blocking (`--require-single-use-tokens`) | `security-hardening.test.ts` | `guard/hardening_test.go` | Check `#28` | **PASS (TS & Go)** |

> **Important Qualification Boundaries (Cycle 03):**
> - **Execution Idempotency (`TB-09`):** TwinBox prevents duplicate proxy retries and forwards `Idempotency-Key` upstream, but **cannot guarantee mathematical "exactly-once" delivery for arbitrary non-idempotent upstreams** when a network timeout occurs after upstream commit and before response receipt; those calls are explicitly held in `uncertain` status pending operator reconciliation (`POST /api/v1/executions/:key/reconcile`).
> - **Audit Checkpoint Anchoring (`TB-10`):** Local HMAC-signed `retention_checkpoints` preserve chain verifiability across retention purges inside SQLite, but an attacker with full root access to both the SQLite database and the checkpoint secret can rewrite local state; enterprise WORM assurance requires shipping checkpoint digests and ledger tips to an external append-only sink.
> - **Network Isolation (`TB-02`):** Verified locally with `TWINBOX_OFFLINE=1` + unroutable sinkhole proxy (`127.0.0.1:9`); production deployments must still enforce OS/container-level egress denial (e.g., `docker run --network=none`, Kubernetes `NetworkPolicy`, or VPC security groups).

**Latest Clean-Build Totals:**
- TypeScript (`npm test`): **7/7 files, 28/28 tests PASSED** (`1.61s`)
- Go (`CGO_ENABLED=0 go test -count=1 ./...`): **11/11 packages PASSED**
- Cross-Edition Conformance (`--target=both`): **TS 28/28 PASS (`snapshot=1ms`, `reset=2ms`) & Go 28/28 PASS (`snapshot=8ms`, `reset=5ms`) — 100% MATCH**
- Offline Air-Gapped Sinkhole Run (`TWINBOX_OFFLINE=1` + sinkhole proxy): **PASSED (`refund-injection`, 127ms, 0 external egress)**
- TwinBox Cloud Live Wrangler E2E (`node test/e2e-wrangler.mjs`): **5/5 unit + 12/12 live E2E PASS**

### Benchmark Methodology (`twinbox arena` & Snapshot Latency)
- **Snapshot / Reset Latency:** Measured wall-clock round-trip HTTP time on loopback (`127.0.0.1`) during Conformance Check #6 (`POST /snapshot` with `PRAGMA wal_checkpoint(TRUNCATE)` and `POST /reset` atomic file swap). Results vary by disk I/O and DB size and are reported per-run in the conformance summary.
- **Monte Carlo Reliability (`pass@1`, `pass^k`, `fail@1,000`):** Uses paired Common Random Number (CRN) seeds (`baseSeed + trial * 1009`) across identical forked SQLite baselines. `fail@1,000` bounds are computed via the **Wilson score 95% confidence interval** (`z = 1.96`), avoiding overly optimistic normal approximations at small `N`.
