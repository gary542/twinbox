# TwinBox — Private & Air-Gapped Deployment Hardening Guide

This guide documents how to deploy TwinBox cleanly in regulated, private-VPC, or air-gapped environments, separating **offline** and **connected** operational profiles.

---

## 1. Deployment Profiles: Offline vs. Connected

| Setting | Development (`dev`) | Private / Air-Gapped (`production` + `--offline`) | Connected Enterprise (`production` + Cloud) |
|---|---|---|---|
| **Policy Default** | `allow` (local sandbox DX) | **`deny` (fail-closed; refuses startup on missing/malformed policy)** | **`deny` (fail-closed)** |
| **Agent Identity (`TB-01`, `TB-05`, `TB-14`)** | Optional plaintext `X-TwinBox-*` headers | **MANDATORY HMAC-SHA256 `X-TwinBox-Identity-Token` with zero-downtime key-ring rotation (`--identity-secret new,old`); strict typed `iat`, `exp`, `jti`, `iss`, `aud` validation (no `iat` substitution), SQLite `jti` revocation, and cross-instance `--require-single-use-tokens` replay blocking** | Same mandatory signed lifecycle |
| **Outbound Cloud / Egress & Child Isolation (`TB-02`, `TB-12`)** | Opt-in via `twinbox login` | **Air-gapped (`--offline` / `TWINBOX_OFFLINE=1`): loopback or stdio upstreams ONLY; HTTP 3xx redirects blocked; stdio child processes receive a minimal allowlist env (`PATH`, `HOME`, `TMPDIR`, `LANG`, `TZ`, `NODE_ENV` + explicit `--stdio-env`), NEVER inheriting parent secrets** | Mandatory `--allowed-upstream-hosts` + blocked 3xx redirects + isolated stdio env |
| **MCP Protocol Surface (`TB-06`)** | All methods forwarded | **Explicit method allowlist (`--allowed-mcp-methods`, default `initialize,notifications/initialized,ping,tools/list,tools/call`); `resources/*` & `prompts/*` gated by `policy.yaml` (`mcp:<method>`)** | Same strict method & resource allowlist |
| **Strict Privacy & Primary Trace Protection (`TB-03`, `TB-13`)** | Raw local traces | **Primary SQLite `traces`, SSE events & approval args scrubbed (cannot disable in `production`/`strict`); `--privacy-profile strict` requires `--shadow-allow-fields` and drops response bodies (`[OMITTED:DATA_MINIMIZATION]`) by default; `state.db` `0o600`; `/api/v1/*` `401`-gated** | Same strict privacy + operator auth |
| **Execution Idempotency & Action-Bound Approvals (`TB-04`, `TB-09`, `TB-11`)** | Basic approval queue | **Durable `execution_registry` bound to `(principal, op, canonicalPayloadDigest)` replays cached outcomes, blocks conflicting key reuse, holds `uncertain` drops until `POST /api/v1/executions/:key/reconcile`, and forwards `Idempotency-Key` upstream; approvals carry decision `summary`, 64-hex `requestDigest`, `policySha256`, finite `expiresAt`, and authenticated `approvedBy` + post-approval atomic budget reservation** | Same execution & approval integrity |
| **Retention & Checkpointed Audit Integrity (`TB-07`, `TB-10`)** | Optional shadow logging | **Atomic HMAC-signed `retention_checkpoints` (`--checkpoint-secret`) preserve `twinbox audit-chain` verification across partial & complete trace purges; recursive dot-path `--shadow-allow-fields` + `0o600` atomic shadow purge** | Same checkpointed retention & purge |

---

## 2. Recommended Hardened Production Invocation

```bash
export TWINBOX_PROFILE=production
export TWINBOX_PRIVACY_PROFILE=strict
export TWINBOX_OFFLINE=1
# Comma-separated key ring supports zero-downtime HMAC signing key rotation (TB-14)
export TWINBOX_IDENTITY_SECRET="<NEW_32B_SECRET>,<OLD_32B_SECRET>"
export TWINBOX_ADMIN_TOKEN="<32+ byte operator secret from KMS/Vault>"
export TWINBOX_CHECKPOINT_SECRET="<32+ byte HMAC key for audit retention checkpoints>"
export TWINBOX_UPSTREAM_AUTH_HEADER="Authorization: Bearer <upstream-mcp-secret>"

./go/bin/twinbox guard \
  --profile production \
  --privacy-profile strict \
  --offline \
  --require-single-use-tokens \
  --policy /etc/twinbox/policy.yaml \
  --upstream http://127.0.0.1:4310/mcp \
  --allowed-upstream-hosts 127.0.0.1 \
  --allowed-mcp-methods initialize,notifications/initialized,ping,tools/list,tools/call \
  --identity-issuer twinbox-auth \
  --identity-audience twinbox-guard \
  --identity-max-ttl 900 \
  --shadow-allow-fields owner,repo,channel,amount \
  --shadow-retention-days 7 \
  --data-dir /var/lib/twinbox \
  --port 4320
```

### Migration Guidance (Upgrading to Cycle 03 `production` / `strict` Configs)
- **Mandatory typed token claims in `--profile production` (`TB-14`):** Identity tokens must now include typed positive integer `iat` (no silent substitution), `exp`, `jti`, `iss`, and `aud`. Pass `--require-single-use-tokens` to enforce cross-instance single-use JTI replay protection in SQLite, and pass comma-separated `--identity-secret newKey,oldKey` during key rotation windows.
- **Strict privacy profile (`TB-13`):** Passing `--privacy-profile strict` refuses startup unless `--shadow-allow-fields` is explicitly configured, prohibits disabling trace scrubbing (`--no-scrub-traces` is rejected in both `production` and `strict`), and omits response bodies by default.
- **Explicit stdio child environment (`TB-12`):** Stdio upstream child processes no longer inherit parent environment variables beyond minimal runtime keys (`PATH`, `HOME`, `TMPDIR`, `LANG`, `TZ`, `NODE_ENV`). Pass any upstream-required non-secret env vars explicitly via repeatable `--stdio-env KEY=VAL`.
- **Signed audit retention checkpoints (`TB-10`):** Pass `--checkpoint-secret` (or `TWINBOX_CHECKPOINT_SECRET`) to `twinbox guard`, `twinbox retention purge`, and `twinbox audit-chain` so trace retention purges remain cryptographically verifiable. Anchor checkpoint digests externally (e.g., WORM storage or SIEM) for defense against root host compromise.
- **Execution reconciliation (`TB-09`):** When an upstream transport failure occurs mid-flight with an `X-TwinBox-Idempotency-Key`, TwinBox holds the key in `uncertain` status rather than blindly retrying; once an operator verifies upstream state, reconcile via `POST /api/v1/executions/:key/reconcile` (`{"status":"failed"}` or `{"status":"completed","response":...}`).
- **Action-bound approvals (`TB-11`):** Include `requestDigest` (and optionally `X-TwinBox-Approver` with `--admin-token`, or authenticate with a signed `admin`/`operator` identity token) when calling `POST /api/v1/approvals/:id/resolve` to guarantee the approved payload matches what was reviewed.

### Residual Risks & External Controls Required
- **OS-Level Network Isolation:** Proxy controls alone cannot stop a compromised agent container from bypassing `twinbox guard` or spawning its own network connections; enforce kernel-level network namespaces / Kubernetes `NetworkPolicy` / VPC egress deny rules.
- **Backup & External Log Deletion:** `twinbox retention purge` removes expired rows from local SQLite `traces` and shadow JSONL files, but operators must independently apply retention policies to external snapshots, VM backups, or SIEM sinks.
- **Independent Review:** Perform an independent security review / penetration test before deploying with regulated or sensitive customer data.

---

## 3. Network Isolation (Critical Trust Boundary)

**Proxy enforcement alone does not establish network isolation.** If an agent container can resolve or route directly to the upstream MCP server or public internet, a compromised agent can bypass `twinbox guard`.

To enforce proxy-only egress in production:
1. Place the AI agent in a **restricted network namespace / Kubernetes NetworkPolicy / VPC security group** whose **only** permitted egress destination is `twinbox-guard:4320`.
2. Deny all other outbound TCP/UDP/DNS egress from the agent workload (`0.0.0.0/0` blocked).
3. Mount `TWINBOX_UPSTREAM_AUTH_HEADER` (e.g., Stripe/GitHub/internal API credentials) **only** into the `twinbox guard` process — never into the agent container's environment or filesystem.
4. Configure `--allowed-upstream-hosts` on `twinbox guard` so the proxy itself cannot be pointed at arbitrary hosts.

---

## 4. Offline Verification Proof (Zero Network Egress)

Verify that the Go single binary operates with **zero network access** (zero telemetry, zero phone-home):

```bash
# 1. Confirm single binary has zero dynamic libc/network runtime dependencies beyond OS syscalls
file ./go/bin/twinbox

# 2. Run with TWINBOX_OFFLINE=1 in a network-isolated container (e.g. docker run --network=none)
TWINBOX_OFFLINE=1 ./go/bin/twinbox run examples/refund-injection/scenario.yaml \
  --agent-cmd "node examples/demo-agent.mjs --mode=safe"

# 3. Verify that any accidental cloud call fails closed immediately
TWINBOX_OFFLINE=1 ./go/bin/twinbox policy pull   # Expected: exits non-zero ("offline/air-gapped mode")

# 4. Verify Ed25519 certificate & air-gapped license strictly against a pinned trusted issuer key-ring
TWINBOX_OFFLINE=1 ./go/bin/twinbox verify agent.twinbox-cert.json \
  --require-trusted-issuer \
  --trusted-key "<OLD_ISSUER_PUBKEY_B64>,<NEW_ISSUER_PUBKEY_B64>"
```

---

## 5. File Permissions, Backups, Signed Updates & Rollback

- **File Permissions:** Signing keys (`0o600`), shadow recording directories (`0o700`), and shadow JSONL logs (`0o600`) are created owner-only. Ensure `/var/lib/twinbox` is owned by the dedicated `twinbox` service UID with `0o700`.
- **SQLite Backup & Recovery:** Because TwinBox uses SQLite WAL mode (`state.db` + `-wal`/`-shm`), take backups using `twinbox snapshot <label>` (which runs `PRAGMA wal_checkpoint(TRUNCATE)` before atomic copy) or SQLite's online `.backup` API — never raw `cp` while a write transaction is active.
- **Rollback:** Restore any verified checkpoint atomically with `twinbox reset <label>`, then confirm ledger continuity with `twinbox audit-chain`.
- **Signed Updates & Key Rotation:** Verify SHA-256 checksums (and Ed25519 release signatures) of any new `twinbox` binary before swapping; rotate certificate/license issuer keys cleanly by passing comma-separated `--trusted-key old,new` during the overlap window before retiring `old`.
- **Synthetic-Data First:** Validate custom `policy.yaml` rules and `--shadow-allow-fields` schemas exclusively against synthetic data before enabling recording on production workloads.
