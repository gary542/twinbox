# TwinBox — Private & Air-Gapped Deployment Hardening Guide

This guide documents how to deploy TwinBox cleanly in regulated, private-VPC, or air-gapped environments, separating **offline** and **connected** operational profiles.

---

## 1. Deployment Profiles: Offline vs. Connected

| Setting | Development (`dev`) | Private / Air-Gapped (`production` + `--offline`) | Connected Enterprise (`production` + Cloud) |
|---|---|---|---|
| **Policy Default** | `allow` (local sandbox DX) | **`deny` (fail-closed; refuses startup on missing/malformed policy)** | **`deny` (fail-closed)** |
| **Agent Identity (`TB-01`, `TB-05`)** | Optional plaintext `X-TwinBox-*` headers | **MANDATORY HMAC-SHA256 `X-TwinBox-Identity-Token` (`--identity-secret >= 16 chars`); requires finite short-lived `exp` (`--identity-max-ttl`, default `3600s`), optional `iss`/`aud`, and SQLite `jti` revocation** | Same mandatory signed lifecycle |
| **Outbound Cloud / Egress (`TB-02`)** | Opt-in via `twinbox login` | **Air-gapped (`--offline` / `TWINBOX_OFFLINE=1`): loopback (`127.0.0.1`/`::1`/`localhost`) or stdio upstreams ONLY; HTTP 3xx redirects blocked; proxy env vars stripped from stdio child processes** | Mandatory `--allowed-upstream-hosts` + blocked 3xx redirects |
| **MCP Protocol Surface (`TB-06`)** | All methods forwarded | **Explicit method allowlist (`--allowed-mcp-methods`, default `initialize,notifications/initialized,ping,tools/list,tools/call`); `resources/*` & `prompts/*` gated by `policy.yaml` (`mcp:<method>`)** | Same strict method & resource allowlist |
| **Primary Trace & Admin Privacy (`TB-03`)** | Raw local traces | **Primary SQLite `traces`, SSE events & approval args scrubbed automatically before persistence; `state.db` `0o600`; `/api/v1/*` requires `--admin-token` or signed `admin`/`operator` role (`401` otherwise)** | Same scrubbed traces + operator auth |
| **Financial Approval Integrity (`TB-04`)** | Basic approval queue | **Post-approval policy re-evaluation + atomic SQLite `BEGIN IMMEDIATE` budget reservation; principal+op+delta scoped idempotency keys; uncertain upstream errors held as `'uncertain'`** | Same post-approval budget integrity |
| **Retention & Allowlists (`TB-07`)** | Optional shadow logging | **Recursive dot-path `--shadow-allow-fields` (e.g. `channel,customer.tier`), `--shadow-omit-responses`, `0o600` perms, startup sweep + `twinbox retention purge` / `POST /api/v1/retention/purge`** | Same recursive allowlist & purge |

---

## 2. Recommended Hardened Production Invocation

```bash
export TWINBOX_PROFILE=production
export TWINBOX_OFFLINE=1
export TWINBOX_IDENTITY_SECRET="<32+ byte random secret from KMS/Vault>"
export TWINBOX_ADMIN_TOKEN="<32+ byte operator secret from KMS/Vault>"
export TWINBOX_UPSTREAM_AUTH_HEADER="Authorization: Bearer <upstream-mcp-secret>"

./go/bin/twinbox guard \
  --profile production \
  --offline \
  --policy /etc/twinbox/policy.yaml \
  --upstream http://127.0.0.1:4310/mcp \
  --allowed-upstream-hosts 127.0.0.1 \
  --allowed-mcp-methods initialize,notifications/initialized,ping,tools/list,tools/call \
  --identity-issuer twinbox-auth \
  --identity-audience twinbox-guard \
  --identity-max-ttl 900 \
  --shadow-allow-fields owner,repo,channel,amount \
  --shadow-omit-responses \
  --shadow-retention-days 7 \
  --data-dir /var/lib/twinbox \
  --port 4320
```

### Migration Guidance (Upgrading from Pre-Cycle-02 `production` Configs)
- **Mandatory flags in `--profile production`:** Startup now **fails closed** unless BOTH `--identity-secret` (`>= 16` chars, or `TWINBOX_IDENTITY_SECRET`) AND `--allowed-upstream-hosts` (for HTTP upstreams) are supplied.
- **Short-lived tokens required:** Identity tokens presented in `production` must include a finite `exp` (`exp - iat <= --identity-max-ttl`) and `jti`.
- **Admin endpoint authentication:** Set `--admin-token` (`TWINBOX_ADMIN_TOKEN`) or present a signed identity token with `agentRole: "admin" | "operator"` when querying `/api/v1/traces`, `/api/v1/approvals`, `/api/v1/tokens/revoke`, or `/api/v1/retention/purge`.
- **Recursive `--shadow-allow-fields`:** Nested object fields now require explicit dot-paths (e.g. `customer.tier`) or a wildcard (`customer.*`); listing only a parent container name omits unlisted children.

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
