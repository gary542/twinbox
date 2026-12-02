# TwinBox — Private & Air-Gapped Deployment Hardening Guide

This guide documents how to deploy TwinBox cleanly in regulated, private-VPC, or air-gapped environments, separating **offline** and **connected** operational profiles.

---

## 1. Deployment Profiles: Offline vs. Connected

| Setting | Development (`dev`) | Private / Air-Gapped (`production` + `--offline`) | Connected Enterprise (`production` + Cloud) |
|---|---|---|---|
| **Policy Default** | `allow` (local sandbox DX) | **`deny` (fail-closed; refuses startup on missing/malformed policy)** | **`deny` (fail-closed)** |
| **Agent Identity** | Optional plaintext `X-TwinBox-*` headers | **Required HMAC-SHA256 `X-TwinBox-Identity-Token` (`--identity-secret --require-signed-identity`)** | Required signed identity token |
| **Outbound Cloud / Telemetry** | Opt-in via `twinbox login` | **Hard-blocked (`--offline` / `TWINBOX_OFFLINE=1`) — zero outbound cloud calls or studio pings** | Authenticated HTTPS to TwinBox Cloud |
| **Upstream Egress** | Any configured `--upstream` | **Pinned host allowlist (`--allowed-upstream-hosts`) + container/VPC egress firewall** | Pinned host allowlist |
| **Upstream Credentials** | Caller or guard | **Held exclusively by guard (`--upstream-auth-header` / `TWINBOX_UPSTREAM_AUTH_HEADER`); never exposed to agents** | Held exclusively by guard |
| **Spend Budgets** | Durable SQLite WAL (`budget_ledger`) | **Durable atomic SQLite `BEGIN IMMEDIATE` across restarts & concurrent instances** | Durable atomic SQLite + audit export |
| **Shadow Recording** | Disabled by default (opt-in) | **Opt-in only with `--shadow-allow-fields` + `--shadow-omit-responses` (`0o600` perms, TTL metadata)** | Opt-in minimized |

---

## 2. Recommended Hardened Production Invocation

```bash
export TWINBOX_PROFILE=production
export TWINBOX_OFFLINE=1
export TWINBOX_IDENTITY_SECRET="<32+ byte random secret from KMS/Vault>"
export TWINBOX_UPSTREAM_AUTH_HEADER="Authorization: Bearer <upstream-mcp-secret>"

./go/bin/twinbox guard \
  --profile production \
  --offline \
  --policy /etc/twinbox/policy.yaml \
  --upstream https://mcp.internal.corp/mcp \
  --allowed-upstream-hosts mcp.internal.corp \
  --require-signed-identity \
  --data-dir /var/lib/twinbox \
  --port 4320
```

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
