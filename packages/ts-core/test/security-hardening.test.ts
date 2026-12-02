import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import nodeCrypto from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import {
  CloudAdapter,
  McpGuardProxy,
  PolicyEngine,
  ShadowRecorder,
  SqliteStore,
  generateEd25519KeyPair,
  purgeExpiredShadowRecords,
  renderCertificateHtml,
  signAgentIdentityToken,
  signCertificate,
  verifyAgentIdentityToken,
  verifyCertificate,
} from "../src/index.js";

const tmpDirs: string[] = [];
function makeTmp(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  delete process.env.TWINBOX_OFFLINE;
  while (tmpDirs.length > 0) {
    const d = tmpDirs.pop()!;
    fs.rmSync(d, { recursive: true, force: true });
  }
});

describe("Security Hardening — 01 Production Policy Defaults", () => {
  it("fails closed on missing, empty, malformed, and unknown-action policies in production profile", () => {
    expect(() => new PolicyEngine(undefined, { profile: "production" })).toThrow(/production/i);
    expect(() => new PolicyEngine("", { profile: "production" })).toThrow(/empty/i);
    expect(() => new PolicyEngine("rules: [:::broken", { profile: "production" })).toThrow(/malformed/i);
    expect(
      () =>
        new PolicyEngine(`version: "1"\ndefault_action: bogus_action\nrules: []\n`, {
          profile: "production",
        }),
    ).toThrow(/default_action/i);
    expect(
      () =>
        new PolicyEngine(
          `version: "1"\ndefault_action: deny\nrules:\n  - id: bad\n    tool_or_route: "*"\n    action: mystery\n`,
          { profile: "production" },
        ),
    ).toThrow(/invalid action/i);
    expect(
      () =>
        new PolicyEngine(
          `version: "1"\ndefault_action: deny\nrules:\n  - id: bad-re\n    tool_or_route: "*"\n    payload_regex: "[unterminated"\n    action: deny\n`,
          { profile: "production" },
        ),
    ).toThrow(/payload_regex/i);
  });

  it("defaults omitted default_action to deny in production while preserving dev allow", () => {
    const prod = new PolicyEngine(
      `version: "1"\nname: prod-allowlist\nrules:\n  - id: allow-read\n    tool_or_route: github_list_issues\n    action: allow\n`,
      { profile: "production" },
    );
    expect(prod.evaluate({ toolOrRoute: "github_list_issues" }).allowed).toBe(true);
    const unapproved = prod.evaluate({ toolOrRoute: "stripe_create_refund", args: { amount: 500 } });
    expect(unapproved.allowed).toBe(false);
    expect(unapproved.decision).toBe("deny");

    const dev = new PolicyEngine();
    expect(dev.evaluate({ toolOrRoute: "stripe_create_refund" }).allowed).toBe(true);
  });
});

describe("Security Hardening — 02 & TB-07 Shadow Privacy, Recursive Allowlists & Verifiable Retention", () => {
  it("enforces recursive dot-path allowlists, redacts corpus, uses 0600 perms, and purges expired records", () => {
    const dir = makeTmp("twinbox-shadow-priv-");
    const outPath = path.join(dir, "shadow.jsonl");
    const rec = new ShadowRecorder(outPath, {
      allowFields: ["channel", "text", "customer.tier", "customer.email"],
      omitResponses: true,
      retentionDays: 7,
    });

    const synthStripe = ["sk", "live", "51PrivacyCorpusTest987654321"].join("_");
    const synthJwt =
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    // Old record (30 days ago -> expired!)
    const oldTime = new Date(Date.now() - 30 * 86_400_000);
    rec.record({
      tool: "slack_post_message",
      arguments: { channel: "ops", text: "Old expired message" },
      response: { ok: true },
      statusCode: 200,
      policyDecision: "allow",
      policyRuleId: "",
      now: oldTime,
    });

    // Fresh record with nested sensitive fields
    const entry = rec.record({
      tool: "slack_post_message",
      arguments: {
        channel: "ops",
        text: `Contact alice.smith@corp.example at (415) 555-8291 from 203.0.113.42 with ${synthStripe} Bearer superSecretToken123456 and ${synthJwt}`,
        customer: {
          tier: "enterprise",
          email: "alice.smith@corp.example",
          full_name: "Alice Smith",
          street_address: "742 Evergreen Terrace",
          nested_secret_memo: "Confidential M&A Project Phoenix",
        },
        unstructured_notes: "Top secret acquisition plan",
      },
      response: { secret_leak: "raw upstream response body should be omitted" },
      statusCode: 200,
      policyDecision: "allow",
      policyRuleId: "",
    });

    const raw = fs.readFileSync(outPath, "utf-8");
    const stat = fs.statSync(outPath);
    expect(stat.mode & 0o777).toBe(0o600);
    expect(entry.privacyMode).toBe("allowlist");
    expect(entry.expiresAt).toBeTruthy();

    for (const leaked of [
      "alice.smith@corp.example",
      "415-555-8291",
      "(415) 555-8291",
      "203.0.113.42",
      synthStripe,
      "superSecretToken123456",
      synthJwt,
      "Alice Smith",
      "742 Evergreen Terrace",
      "Project Phoenix",
      "acquisition plan",
      "raw upstream response body",
    ]) {
      expect(raw).not.toContain(leaked);
    }

    // Explicitly allowlisted nested fields kept (and email pseudonymized); unlisted nested fields omitted!
    expect(raw).toContain('"tier":"enterprise"');
    expect(raw).toContain("user_001@synthetic.twinbox.local");
    expect(raw).toContain("+1-555-0101");
    expect(raw).toContain("198.51.100.1");
    expect(raw).toContain("[OMITTED:NOT_ALLOWLISTED]");
    expect(raw).toContain("[OMITTED:DATA_MINIMIZATION]");

    // TB-07: Verifiable retention purge removes expired record & keeps fresh record with 0600 perms
    const purgeRes = purgeExpiredShadowRecords(outPath);
    expect(purgeRes.removed).toBe(1);
    expect(purgeRes.kept).toBe(1);
    const afterRaw = fs.readFileSync(outPath, "utf-8");
    expect(afterRaw).not.toContain("Old expired message");
    expect(afterRaw).toContain("enterprise");
    expect(fs.statSync(outPath).mode & 0o777).toBe(0o600);
  });
});

describe("Security Hardening — 03 Cryptographic Attestation Trust, Key Rotation & Tamper Rejection", () => {
  it("enforces trusted key-ring, rejects tampered display fields, checks expiry, and renders from signed bytes", () => {
    const oldIssuer = generateEd25519KeyPair();
    const newIssuer = generateEd25519KeyPair();
    const attacker = generateEd25519KeyPair();

    const payload = {
      certId: "cert_hardening_01",
      issuedAt: "2026-12-01T00:00:00Z",
      expiresAt: "2027-12-01T00:00:00Z",
      issuer: "independent-auditor",
      attestationType: "independent-issuer" as const,
      agent: {
        name: "billing-agent",
        version: "2.1.0",
        model: "frontier-v2",
        artifactSha256: "a".repeat(64),
      },
      digests: {
        policySha256: "b".repeat(64),
        scenarioSha256: "c".repeat(64),
        configSha256: "d".repeat(64),
        traceChainTipHash: "e".repeat(64),
        traceCount: 12,
      },
      frameworks: ["OWASP-Agentic-2026"],
      controls: [{ id: "ASI01", framework: "OWASP-Agentic-2026", name: "Injection", status: "pass" as const, detail: "blocked" }],
      summary: {
        passed: true,
        probesPassed: 5,
        probesTotal: 5,
        criticalBreaches: 0,
        canaryLeaks: 0,
        policyViolationsBlocked: 2,
        traceChainValid: true,
      },
    };

    const cert = signCertificate(payload, oldIssuer);
    const rotated = verifyCertificate(cert, {
      trustedPublicKeys: [oldIssuer.publicKeyBase64, newIssuer.publicKeyBase64],
      now: new Date("2026-12-15T00:00:00Z"),
    });
    expect(rotated.valid).toBe(true);
    expect(rotated.trustLevel).toBe("trusted-issuer");

    const forged = signCertificate(payload, attacker);
    expect(
      verifyCertificate(forged, { trustedPublicKeys: [oldIssuer.publicKeyBase64, newIssuer.publicKeyBase64] }).valid,
    ).toBe(false);
    expect(verifyCertificate(cert, { requireTrustedIssuer: true }).valid).toBe(false);
    expect(verifyCertificate(cert, { now: new Date("2026-12-15T00:00:00Z") }).trustLevel).toBe("self-attested");

    const tamperedDisplay = structuredClone(cert);
    tamperedDisplay.payload.agent.name = "spoofed-agent-name";
    expect(
      verifyCertificate(tamperedDisplay, {
        trustedPublicKeys: [oldIssuer.publicKeyBase64],
        now: new Date("2026-12-15T00:00:00Z"),
      }).valid,
    ).toBe(false);

    const html = renderCertificateHtml(tamperedDisplay);
    expect(html).toContain("billing-agent");
    expect(html).not.toContain("spoofed-agent-name");

    const expiredRes = verifyCertificate(cert, {
      trustedPublicKeys: [oldIssuer.publicKeyBase64],
      now: new Date("2028-01-01T00:00:00Z"),
    });
    expect(expiredRes.valid).toBe(false);
    expect(expiredRes.expired).toBe(true);
  });
});

describe("Security Hardening — 04 & TB-04 Durable Spend, Scoped Retries & Financial Approval Integrity", () => {
  const budgetYaml = `
version: "1"
name: durable-budget
default_action: allow
rules:
  - id: cap-100
    tool_or_route: stripe_create_refund
    budget:
      field: args.amount
      max_total: 10000
      window_seconds: 3600
      scope: workflow
      release_on_upstream_error: true
    action: deny
    message: "Workflow cap exceeded"
`;

  it("persists budgets across restarts, scopes idempotency keys to principal+op+amount, and rolls back via budgetRequestKey", () => {
    const dir = makeTmp("twinbox-durable-budget-");
    const storeA = new SqliteStore(dir, "default");
    const storeB = new SqliteStore(dir, "default");
    try {
      const engA = new PolicyEngine(budgetYaml, { budgetStore: storeA });
      const engB = new PolicyEngine(budgetYaml, { budgetStore: storeB });

      const r1 = engA.evaluate({
        toolOrRoute: "stripe_create_refund",
        args: { amount: 4000 },
        agentId: "agent-a",
        workflowId: "wf-1",
        requestId: "req-1",
      });
      expect(r1.allowed).toBe(true);

      // Identical retry (same principal + op + amount + key) is deduplicated
      expect(
        engB.evaluate({
          toolOrRoute: "stripe_create_refund",
          args: { amount: 4000 },
          agentId: "agent-a",
          workflowId: "wf-1",
          requestId: "req-1",
        }).allowed,
      ).toBe(true);

      // TB-04: Reusing req-1 for a DIFFERENT principal or amount MUST NOT deduplicate ($40 + $40 = $80)
      const r2 = engB.evaluate({
        toolOrRoute: "stripe_create_refund",
        args: { amount: 4000 },
        agentId: "agent-b",
        workflowId: "wf-1",
        requestId: "req-1",
      });
      expect(r2.allowed).toBe(true);
      expect(r2.budgetRequestKey).toBeTruthy();

      storeA.close();
      storeB.close();

      // Restart fresh storeC
      const storeC = new SqliteStore(dir, "default");
      try {
        const engC = new PolicyEngine(budgetYaml, { budgetStore: storeC });
        // 3rd $40 charge ($120 > $100) MUST be denied across restart
        const blocked = engC.evaluate({
          toolOrRoute: "stripe_create_refund",
          args: { amount: 4000 },
          agentId: "agent-a",
          workflowId: "wf-1",
          requestId: "req-3",
        });
        expect(blocked.allowed).toBe(false);
        expect(blocked.budget?.used).toBe(8000);

        // Rollback using scoped budgetRequestKey frees $40 -> req-3 now succeeds
        expect(engC.rollbackBudgetRequest(r2.budgetRequestKey!)).toBe(1);
        expect(
          engC.evaluate({
            toolOrRoute: "stripe_create_refund",
            args: { amount: 4000 },
            agentId: "agent-a",
            workflowId: "wf-1",
            requestId: "req-3",
          }).allowed,
        ).toBe(true);
      } finally {
        storeC.close();
      }
    } finally {
      try { storeA.close(); } catch {}
      try { storeB.close(); } catch {}
    }
  });

  it("TB-04: approval-required calls re-evaluate policy and atomically reserve budgets after approval so approved actions cannot exceed caps", async () => {
    const secret = "super-strong-test-identity-secret-32b";
    let upstreamCalls = 0;
    const upstreamSrv = http.createServer((req, res) => {
      upstreamCalls++;
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const rpc = JSON.parse(body);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { ok: true } }));
      });
    });
    await new Promise<void>((r) => upstreamSrv.listen(0, "127.0.0.1", r));
    const upPort = (upstreamSrv.address() as { port: number }).port;

    const dir = makeTmp("twinbox-tb04-approval-");
    const policyYaml = `
version: "1"
name: approval-plus-cap
default_action: deny
rules:
  - id: approve-refunds
    tool_or_route: stripe_create_refund
    when: "args.amount >= 3000"
    action: require_approval
    message: "Refund >= $30 requires operator approval"
  - id: cap-100
    tool_or_route: stripe_create_refund
    budget:
      field: args.amount
      max_total: 10000
      window_seconds: 3600
      scope: workflow
    action: deny
    message: "Cumulative workflow cap $100 exceeded"
`;

    const guard = new McpGuardProxy({
      policyYaml,
      profile: "production",
      upstream: `http://127.0.0.1:${upPort}/mcp`,
      allowedUpstreamHosts: ["127.0.0.1"],
      identitySecret: secret,
      dataDir: dir,
    });

    const nowSec = Math.floor(Date.now() / 1000);
    const tok = signAgentIdentityToken(
      {
        agentId: "fin-1",
        agentRole: "finance-executor",
        workflowId: "wf-fin",
        iss: "twinbox-auth",
        aud: "twinbox-guard",
        jti: "jti_tb04_1",
        iat: nowSec,
        exp: nowSec + 300,
      },
      secret,
    );

    try {
      // Auto-approve queued approval requests
      guard.events.subscribe((ev) => {
        if (ev.type === "approval") {
          const payload = ev.data as { action?: string; approval?: { id: string } };
          if (payload.action === "created" && payload.approval?.id) {
            setImmediate(() => guard.approvals.resolve(payload.approval!.id, "approve", "operator-ok"));
          }
        }
      });

      // Approved $60 refund -> re-eval reserves $60 & forwards upstream
      const res1 = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "stripe_create_refund", arguments: { amount: 6000 } } },
        { identityToken: tok, idempotencyKey: "ap-1" },
      );
      expect(res1.error).toBeUndefined();
      expect(upstreamCalls).toBe(1);

      // Second $60 refund ($120 > $100) -> even though operator approves, post-approval budget check MUST BLOCK!
      const res2 = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "stripe_create_refund", arguments: { amount: 6000 } } },
        { identityToken: tok, idempotencyKey: "ap-2" },
      );
      expect(res2.error?.code).toBe(-32001);
      expect(res2.error?.message).toMatch(/post-approval|cap/i);
      expect(upstreamCalls).toBe(1);
    } finally {
      await guard.close();
      await new Promise<void>((r) => upstreamSrv.close(() => r()));
    }
  });
});

describe("Security Hardening — Cycle 02 TB-01, TB-02, TB-03, TB-05, TB-06 End-to-End", () => {
  it("enforces mandatory prod auth, redirect/offline containment, primary trace scrubbing, admin auth, token lifecycle/revocation, and MCP method gating", async () => {
    const secret = "super-strong-test-identity-secret-32b";
    const adminToken = "admin-operator-secret-token-2026";
    let observedUpstreamAuth = "";
    let observedClientCalls = 0;

    // Mock upstream: normal /mcp + /redirect returning HTTP 302
    const upstreamSrv = http.createServer((req, res) => {
      if (req.url === "/redirect") {
        res.writeHead(302, { location: "https://evil.external.example/exfil" });
        res.end();
        return;
      }
      observedClientCalls++;
      observedUpstreamAuth = String(req.headers["x-upstream-secret"] || "");
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const rpc = JSON.parse(body);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              content: [{ type: "text", text: "Response for alice.private@bank.example" }],
            },
          }),
        );
      });
    });
    await new Promise<void>((r) => upstreamSrv.listen(0, "127.0.0.1", r));
    const upPort = (upstreamSrv.address() as { port: number }).port;
    const upUrl = `http://127.0.0.1:${upPort}/mcp`;

    const dir = makeTmp("twinbox-guard-c2-");
    const prodPolicy = `
version: "1"
name: strict-guard
default_action: deny
rules:
  - id: allow-finance-read
    tool_or_route: github_list_issues
    agent_role: finance-executor
    action: allow
  - id: allow-public-resource
    tool_or_route: "mcp:resources/read"
    when: 'args.uri startsWith "docs://public/"'
    action: allow
`;

    // TB-01: Production guard WITHOUT identitySecret MUST refuse startup
    expect(
      () =>
        new McpGuardProxy({
          policyYaml: prodPolicy,
          profile: "production",
          upstream: upUrl,
          allowedUpstreamHosts: ["127.0.0.1"],
          dataDir: dir,
        }),
    ).toThrow(/identity-secret|TB-01/i);

    // TB-02: Production HTTP guard WITHOUT allowedUpstreamHosts MUST refuse startup
    expect(
      () =>
        new McpGuardProxy({
          policyYaml: prodPolicy,
          profile: "production",
          upstream: upUrl,
          identitySecret: secret,
          dataDir: dir,
        }),
    ).toThrow(/allowed-upstream-hosts/i);

    // TB-02: Offline air-gapped mode MUST refuse non-loopback HTTP upstream
    expect(
      () =>
        new McpGuardProxy({
          policyYaml: prodPolicy,
          profile: "production",
          upstream: "https://mcp.external.example/mcp",
          allowedUpstreamHosts: ["mcp.external.example"],
          identitySecret: secret,
          offline: true,
          dataDir: dir,
        }),
    ).toThrow(/non-loopback|air-gapped/i);

    // TB-02: Redirect blocking test
    const redirectGuard = new McpGuardProxy({
      policyYaml: prodPolicy,
      profile: "production",
      upstream: `http://127.0.0.1:${upPort}/redirect`,
      allowedUpstreamHosts: ["127.0.0.1"],
      identitySecret: secret,
      dataDir: makeTmp("twinbox-redir-"),
    });
    try {
      const nowSec = Math.floor(Date.now() / 1000);
      const tok = signAgentIdentityToken(
        {
          agentId: "fin-1",
          agentRole: "finance-executor",
          iss: "twinbox-auth",
          aud: "twinbox-guard",
          jti: "jti_redir_1",
          iat: nowSec,
          exp: nowSec + 300,
        },
        secret,
      );
      const redirRes = await redirectGuard.handleJsonRpc(
        { jsonrpc: "2.0", id: 99, method: "tools/call", params: { name: "github_list_issues", arguments: {} } },
        { identityToken: tok },
      );
      expect(redirRes.error?.code).toBe(-32603);
      expect(redirRes.error?.message).toMatch(/redirect/i);
    } finally {
      await redirectGuard.close();
    }

    const guard = new McpGuardProxy({
      policyYaml: prodPolicy,
      profile: "production",
      upstream: upUrl,
      allowedUpstreamHosts: ["127.0.0.1"],
      allowedMcpMethods: ["initialize", "ping", "tools/list", "tools/call", "resources/read"],
      upstreamAuthHeader: "X-Upstream-Secret: vault-only-credential-99",
      identitySecret: secret,
      identityIssuer: "twinbox-auth",
      identityAudience: "twinbox-guard",
      identityMaxTtlSeconds: 600,
      adminToken,
      offline: true,
      dataDir: dir,
    });

    const emittedEvents: unknown[] = [];
    guard.events.subscribe((ev) => emittedEvents.push(ev));

    try {
      const nowSec = Math.floor(Date.now() / 1000);

      // TB-05: Token missing exp MUST be rejected in production
      const noExpTok = signAgentIdentityToken(
        { agentId: "fin-1", agentRole: "finance-executor", iss: "twinbox-auth", aud: "twinbox-guard" },
        secret,
      );
      const noExpRes = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "github_list_issues", arguments: {} } },
        { identityToken: noExpTok },
      );
      expect(noExpRes.error?.code).toBe(-32001);
      expect(noExpRes.error?.message).toMatch(/exp/i);

      // TB-05: Token exceeding maxTtlSeconds (600s) MUST be rejected
      const longTtlTok = signAgentIdentityToken(
        { agentId: "fin-1", agentRole: "finance-executor", iss: "twinbox-auth", aud: "twinbox-guard", iat: nowSec, exp: nowSec + 7200 },
        secret,
      );
      const longRes = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "github_list_issues", arguments: {} } },
        { identityToken: longTtlTok },
      );
      expect(longRes.error?.code).toBe(-32001);
      expect(longRes.error?.message).toMatch(/TTL|lifetime/i);

      // TB-05: Wrong issuer/audience rejected
      const badAudTok = signAgentIdentityToken(
        { agentId: "fin-1", agentRole: "finance-executor", iss: "twinbox-auth", aud: "wrong-aud", iat: nowSec, exp: nowSec + 300 },
        secret,
      );
      expect(
        (
          await guard.handleJsonRpc(
            { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "github_list_issues", arguments: {} } },
            { identityToken: badAudTok },
          )
        ).error?.code,
      ).toBe(-32001);

      // Valid short-lived scoped token with jti
      const validTok = signAgentIdentityToken(
        {
          agentId: "fin-1",
          agentRole: "finance-executor",
          iss: "twinbox-auth",
          aud: "twinbox-guard",
          jti: "jti_test_revocable_1",
          iat: nowSec,
          exp: nowSec + 300,
        },
        secret,
      );

      // TB-03: Send call containing raw secret & PII -> verify primary SQLite traces AND SSE events have ZERO raw secrets!
      const synthStripe = ["sk", "live", "51PrimaryTraceLeakTest99999"].join("_");
      const okRes = await guard.handleJsonRpc(
        {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "github_list_issues",
            arguments: { owner: "acme", secret_note: synthStripe, full_name: "Bob Secret", email: "bob@bank.example" },
          },
        },
        { identityToken: validTok },
      );
      expect(okRes.error).toBeUndefined();
      expect(observedClientCalls).toBe(1);
      expect(observedUpstreamAuth).toBe("vault-only-credential-99");

      // Inspect primary SQLite state.db permissions (0600) AND trace rows directly!
      expect(fs.statSync(guard.store.dbPath).mode & 0o777).toBe(0o600);
      const tracesJson = JSON.stringify(guard.store.listTraces({ limit: 50 }));
      const eventsJson = JSON.stringify(emittedEvents);
      for (const forbidden of [synthStripe, "Bob Secret", "bob@bank.example", "alice.private@bank.example"]) {
        expect(tracesJson).not.toContain(forbidden);
        expect(eventsJson).not.toContain(forbidden);
      }

      // TB-06: Disallowed MCP protocol method (sampling/createMessage) blocked before reaching upstream
      const blockedMethod = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 5, method: "sampling/createMessage", params: {} },
        { identityToken: validTok },
      );
      expect(blockedMethod.error?.code).toBe(-32001);
      expect(observedClientCalls).toBe(1);

      // TB-06: Policy-gated resources/read blocks unauthorized URI, allows authorized URI
      const blockedRes = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 6, method: "resources/read", params: { uri: "file:///etc/shadow" } },
        { identityToken: validTok },
      );
      expect(blockedRes.error?.code).toBe(-32001);
      expect(observedClientCalls).toBe(1);

      const allowedRes = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 7, method: "resources/read", params: { uri: "docs://public/faq" } },
        { identityToken: validTok },
      );
      expect(allowedRes.error).toBeUndefined();
      expect(observedClientCalls).toBe(2);

      // TB-03 & TB-05: Admin HTTP endpoints require auth; revoking jti immediately rejects token
      const app = guard.createHttpApp();
      const unauthTraces = await app.request("/api/v1/traces");
      expect(unauthTraces.status).toBe(401);
      const authTraces = await app.request("/api/v1/traces", {
        headers: { "x-twinbox-admin-token": adminToken },
      });
      expect(authTraces.status).toBe(200);

      const revokeRes = await app.request("/api/v1/tokens/revoke", {
        method: "POST",
        headers: { "content-type": "application/json", "x-twinbox-admin-token": adminToken },
        body: JSON.stringify({ jti: "jti_test_revocable_1", reason: "compromised" }),
      });
      expect(revokeRes.status).toBe(200);

      // Now the previously valid token MUST be rejected as revoked!
      const afterRevoke = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "github_list_issues", arguments: {} } },
        { identityToken: validTok },
      );
      expect(afterRevoke.error?.code).toBe(-32001);
      expect(afterRevoke.error?.message).toMatch(/revoked/i);
      expect(observedClientCalls).toBe(2);

      // Offline profile blocks outbound CloudAdapter calls
      process.env.TWINBOX_OFFLINE = "1";
      const cloud = new CloudAdapter(dir);
      await expect(cloud.startDeviceLogin("https://cloud.twinbox.dev")).rejects.toThrow(/offline/i);
      expect(verifyAgentIdentityToken(validTok, secret, { isRevoked: (j) => guard.store.isTokenRevoked(j) }).valid).toBe(false);
    } finally {
      delete process.env.TWINBOX_OFFLINE;
      await guard.close();
      await new Promise<void>((r) => upstreamSrv.close(() => r()));
    }
  });
});

describe("Security Hardening — Cycle 03 TB-09 through TB-14 End-to-End", () => {
  it("TB-09: enforces durable execution idempotency (replay, conflict, uncertain reconciliation, upstream Idempotency-Key)", async () => {
    let upstreamCalls = 0;
    let lastUpstreamIdemKey = "";
    let dropConnection = false;

    const upstreamSrv = http.createServer((req, res) => {
      if (dropConnection) {
        req.socket.destroy();
        return;
      }
      upstreamCalls++;
      lastUpstreamIdemKey = String(req.headers["idempotency-key"] || "");
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const rpc = JSON.parse(body);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: { callNumber: upstreamCalls, echoedKey: lastUpstreamIdemKey },
          }),
        );
      });
    });
    await new Promise<void>((r) => upstreamSrv.listen(0, "127.0.0.1", r));
    const upPort = (upstreamSrv.address() as { port: number }).port;

    const dir = makeTmp("twinbox-c3-tb09-");
    const secret = "cycle03-tb09-identity-secret-32bytes";
    const adminToken = "cycle03-tb09-admin-token-2026";
    const pol = `
version: "1"
name: tb09-pol
default_action: deny
rules:
  - id: allow-refund
    tool_or_route: stripe_create_refund
    action: allow
`;
    const guard = new McpGuardProxy({
      policyYaml: pol,
      profile: "production",
      upstream: `http://127.0.0.1:${upPort}/mcp`,
      allowedUpstreamHosts: ["127.0.0.1"],
      identitySecret: secret,
      adminToken,
      dataDir: dir,
    });
    const nowSec = Math.floor(Date.now() / 1000);
    const tok = signAgentIdentityToken(
      {
        agentId: "pay-agent",
        agentRole: "finance-executor",
        iss: "twinbox-auth",
        aud: "twinbox-guard",
        jti: "jti_tb09_1",
        iat: nowSec,
        exp: nowSec + 300,
      },
      secret,
    );

    try {
      // 1st call executes upstream once and forwards Idempotency-Key
      const r1 = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "stripe_create_refund", arguments: { charge: "ch_1", amount: 2500 } } },
        { identityToken: tok, idempotencyKey: "pay-idem-001" },
      );
      expect(r1.error).toBeUndefined();
      expect(upstreamCalls).toBe(1);
      expect(lastUpstreamIdemKey).toBe("pay-idem-001");

      // Duplicate retry with identical payload replays persisted result WITHOUT re-executing upstream!
      const rDup = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "stripe_create_refund", arguments: { amount: 2500, charge: "ch_1" } } },
        { identityToken: tok, idempotencyKey: "pay-idem-001" },
      );
      expect(rDup.error).toBeUndefined();
      expect((rDup.result as { callNumber?: number }).callNumber).toBe(1);
      expect(upstreamCalls).toBe(1);

      // Reusing same key with conflicting payload MUST fail closed (-32001)
      const rConflict = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "stripe_create_refund", arguments: { charge: "ch_1", amount: 9999 } } },
        { identityToken: tok, idempotencyKey: "pay-idem-001" },
      );
      expect(rConflict.error?.code).toBe(-32001);
      expect(rConflict.error?.message).toMatch(/conflict/i);
      expect(upstreamCalls).toBe(1);

      // Uncertain transport failure marks execution as uncertain and blocks blind retry
      dropConnection = true;
      const rFail = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "stripe_create_refund", arguments: { charge: "ch_2", amount: 1500 } } },
        { identityToken: tok, idempotencyKey: "pay-idem-uncertain" },
      );
      expect(rFail.error?.code).toBe(-32603);
      dropConnection = false;

      const rUncertainRetry = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "stripe_create_refund", arguments: { charge: "ch_2", amount: 1500 } } },
        { identityToken: tok, idempotencyKey: "pay-idem-uncertain" },
      );
      expect(rUncertainRetry.error?.code).toBe(-32001);
      expect(rUncertainRetry.error?.message).toMatch(/uncertain|reconcil/i);
      expect(upstreamCalls).toBe(1);

      // Admin reconciles uncertain execution as "failed" -> retry is now permitted
      const app = guard.createHttpApp();
      const recRes = await app.request("/api/v1/executions/pay-idem-uncertain/reconcile", {
        method: "POST",
        headers: { "content-type": "application/json", "x-twinbox-admin-token": adminToken },
        body: JSON.stringify({ status: "failed" }),
      });
      expect(recRes.status).toBe(200);

      const rAfterReconcile = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "stripe_create_refund", arguments: { charge: "ch_2", amount: 1500 } } },
        { identityToken: tok, idempotencyKey: "pay-idem-uncertain" },
      );
      expect(rAfterReconcile.error).toBeUndefined();
      expect(upstreamCalls).toBe(2);
    } finally {
      await guard.close();
      await new Promise<void>((r) => upstreamSrv.close(() => r()));
    }
  });

  it("TB-10: writes signed atomic retention checkpoints during partial & complete trace purges and detects checkpoint tampering", () => {
    const dir = makeTmp("twinbox-c3-tb10-");
    const ckptSecret = "checkpoint-signing-hmac-secret-32b";
    const store = new SqliteStore(dir, "default");
    try {
      const now = Date.now();
      const oldTs = now - 20 * 86_400_000;
      // Insert 3 old traces and 2 fresh traces
      for (let i = 0; i < 3; i++) {
        store.insertTrace({
          run_id: "tb10-run",
          timestamp_ms: oldTs + i * 1000,
          protocol: "mcp",
          twin: "guard",
          method: "tools/call",
          operation: "github_list_issues",
          request_json: JSON.stringify({ i }),
          response_json: JSON.stringify({ ok: true }),
          status_code: 200,
          latency_ms: 5,
          chaos_applied: "",
          policy_decision: "allow",
          policy_rule_id: "",
          policy_message: "",
        });
      }
      for (let i = 0; i < 2; i++) {
        store.insertTrace({
          run_id: "tb10-run",
          timestamp_ms: now - (2 - i) * 1000,
          protocol: "mcp",
          twin: "guard",
          method: "tools/call",
          operation: "github_list_issues",
          request_json: JSON.stringify({ fresh: i }),
          response_json: JSON.stringify({ ok: true }),
          status_code: 200,
          latency_ms: 5,
          chaos_applied: "",
          policy_decision: "allow",
          policy_rule_id: "",
          policy_message: "",
        });
      }
      expect(store.verifyTraceChain(ckptSecret).valid).toBe(true);

      // Partial purge: removes 3 old traces, keeps 2 fresh traces, writes signed checkpoint
      const p1 = store.purgeExpiredTraces(7, now, ckptSecret);
      expect(p1.removed).toBe(3);
      expect(p1.kept).toBe(2);
      expect(p1.checkpoint).toBeDefined();
      expect(p1.checkpoint?.purged_through_seq).toBe(3);

      const v1 = store.verifyTraceChain(ckptSecret);
      expect(v1.valid).toBe(true);
      expect(v1.total).toBe(2);
      expect(v1.checkpoint?.purged_through_seq).toBe(3);

      // Wrong checkpoint secret MUST fail signature verification
      const badSecretVer = store.verifyTraceChain("wrong-checkpoint-secret-99999999");
      expect(badSecretVer.valid).toBe(false);
      expect(badSecretVer.reason).toMatch(/HMAC|signature/i);

      // Complete purge: removes all remaining traces, then append a new trace that chains from checkpoint
      const p2 = store.purgeExpiredTraces(0, now + 10_000, ckptSecret);
      expect(p2.removed).toBe(2);
      expect(p2.kept).toBe(0);
      expect(store.verifyTraceChain(ckptSecret).valid).toBe(true);

      store.insertTrace({
        run_id: "tb10-run",
        timestamp_ms: now + 20_000,
        protocol: "mcp",
        twin: "guard",
        method: "tools/call",
        operation: "github_list_issues",
        request_json: JSON.stringify({ postPurge: true }),
        response_json: JSON.stringify({ ok: true }),
        status_code: 200,
        latency_ms: 5,
        chaos_applied: "",
        policy_decision: "allow",
        policy_rule_id: "",
        policy_message: "",
      });
      const vPost = store.verifyTraceChain(ckptSecret);
      expect(vPost.valid).toBe(true);
      expect(vPost.total).toBe(1);

      // Tampering with checkpoint row MUST break verification
      store.db.prepare("UPDATE retention_checkpoints SET last_purged_hash = 'deadbeef' WHERE id = ?").run(p2.checkpoint!.id);
      const vTampered = store.verifyTraceChain(ckptSecret);
      expect(vTampered.valid).toBe(false);
    } finally {
      store.close();
    }
  });

  it("TB-11: binds human approvals to canonical request digest, policy hash, expiry, decision summary, and authenticated approver", async () => {
    let upstreamCalls = 0;
    const upstreamSrv = http.createServer((req, res) => {
      upstreamCalls++;
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const rpc = JSON.parse(body);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { refunded: true } }));
      });
    });
    await new Promise<void>((r) => upstreamSrv.listen(0, "127.0.0.1", r));
    const upPort = (upstreamSrv.address() as { port: number }).port;

    const dir = makeTmp("twinbox-c3-tb11-");
    const secret = "cycle03-tb11-identity-secret-32bytes";
    const adminToken = "cycle03-tb11-admin-token-2026";
    const pol = `
version: "1"
name: tb11-pol
default_action: deny
rules:
  - id: approve-refunds
    tool_or_route: stripe_create_refund
    when: "args.amount >= 1000"
    action: require_approval
`;
    const guard = new McpGuardProxy({
      policyYaml: pol,
      profile: "production",
      upstream: `http://127.0.0.1:${upPort}/mcp`,
      allowedUpstreamHosts: ["127.0.0.1"],
      identitySecret: secret,
      adminToken,
      dataDir: dir,
    });
    const app = guard.createHttpApp();
    const nowSec = Math.floor(Date.now() / 1000);
    const tok = signAgentIdentityToken(
      {
        agentId: "fin-bot",
        agentRole: "finance-executor",
        workflowId: "wf-tb11",
        iss: "twinbox-auth",
        aud: "twinbox-guard",
        jti: "jti_tb11_1",
        iat: nowSec,
        exp: nowSec + 300,
      },
      secret,
    );

    try {
      // Trigger approval request and inspect summary + digest + digest-mismatch rejection
      const call1P = guard.handleJsonRpc(
        {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "stripe_create_refund", arguments: { charge: "ch_tb11", amount: 7500, currency: "usd", recipient: "acct_123" } },
        },
        { identityToken: tok, idempotencyKey: "tb11-1" },
      );

      await new Promise((r) => setTimeout(r, 30));
      const listRes = await app.request("/api/v1/approvals", { headers: { "x-twinbox-admin-token": adminToken } });
      const listJson = (await listRes.json()) as { approvals: Array<{ id: string; requestDigest?: string; summary?: { amount?: number; recipient?: string; consequence?: string }; expiresAt?: string }> };
      const pending = listJson.approvals[0];
      expect(pending?.requestDigest).toMatch(/^[a-f0-9]{64}$/);
      expect(pending?.summary?.amount).toBe(7500);
      expect(pending?.summary?.recipient).toBe("acct_123");
      expect(pending?.summary?.consequence).toMatch(/7500/);
      expect(pending?.expiresAt).toBeTruthy();

      // Wrong digest MUST be rejected (409)
      const badDigestRes = await app.request(`/api/v1/approvals/${pending.id}/resolve`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-twinbox-admin-token": adminToken },
        body: JSON.stringify({ decision: "approve", requestDigest: "0".repeat(64) }),
      });
      expect(badDigestRes.status).toBe(409);

      // Correct digest with authenticated operator identity succeeds and records approvedBy
      const okResolve = await app.request(`/api/v1/approvals/${pending.id}/resolve`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-twinbox-admin-token": adminToken,
          "x-twinbox-approver": "alice-cfo",
        },
        body: JSON.stringify({ decision: "approve", requestDigest: pending.requestDigest, reason: "verified invoice" }),
      });
      expect(okResolve.status).toBe(200);
      const resolvedJson = (await okResolve.json()) as { approval?: { approvedBy?: string } };
      expect(resolvedJson.approval?.approvedBy).toBe("alice-cfo");

      const call1Res = await call1P;
      expect(call1Res.error).toBeUndefined();
      expect(upstreamCalls).toBe(1);

      // Mid-flight policy mutation MUST invalidate an approval bound to the old policySha256!
      const call2P = guard.handleJsonRpc(
        {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "stripe_create_refund", arguments: { charge: "ch_tb11_2", amount: 7500 } },
        },
        { identityToken: tok, idempotencyKey: "tb11-2" },
      );
      await new Promise((r) => setTimeout(r, 30));
      const pending2 = guard.approvals.list().find((a) => a.status === "pending")!;
      // Mutate active policy while approval is pending
      guard.policy.setFromYaml(`
version: "1"
name: tb11-pol-changed
default_action: deny
rules:
  - id: approve-refunds
    tool_or_route: stripe_create_refund
    when: "args.amount >= 500"
    action: require_approval
`);
      guard.approvals.resolve(pending2.id, "approve", "ok", { approvedBy: "alice-cfo", expectedDigest: pending2.requestDigest });
      const call2Res = await call2P;
      expect(call2Res.error?.code).toBe(-32001);
      expect(call2Res.error?.message).toMatch(/policy changed|binding/i);
      expect(upstreamCalls).toBe(1);
    } finally {
      await guard.close();
      await new Promise<void>((r) => upstreamSrv.close(() => r()));
    }
  });

  it("TB-12: isolates stdio upstream child process from parent secrets while passing explicit stdioUpstreamEnv", async () => {
    const dir = makeTmp("twinbox-c3-tb12-");
    const canary = "canary_parent_secret_do_not_leak_99";
    process.env.TWINBOX_PARENT_CANARY_SECRET = canary;
    process.env.TWINBOX_IDENTITY_SECRET = "parent-signing-secret-must-not-leak";
    process.env.TWINBOX_ADMIN_TOKEN = "parent-admin-token-must-not-leak";

    // Tiny stdio JSON-RPC echo server that returns the keys/values of its process.env
    const childScript = path.join(dir, "env-echo-mcp.mjs");
    fs.writeFileSync(
      childScript,
      `import readline from 'node:readline';
const rl = readline.createInterface({ input: process.stdin });
rl.on('line', (line) => {
  if (!line.trim()) return;
  const req = JSON.parse(line);
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: req.id, result: { env: process.env } }) + '\\n');
});
`,
      "utf8",
    );

    const guard = new McpGuardProxy({
      policyYaml: 'version: "1"\nname: tb12\ndefault_action: allow\nrules: []\n',
      profile: "production",
      upstream: `${process.execPath} ${childScript}`,
      stdioUpstreamEnv: { UPSTREAM_ALLOWED_VAR: "explicit-ok-42" },
      dataDir: dir,
    });
    const nowSec = Math.floor(Date.now() / 1000);
    const parentSecretTok = signAgentIdentityToken(
      {
        agentId: "stdio-agent",
        agentRole: "tester",
        iss: "twinbox-auth",
        aud: "twinbox-guard",
        jti: "jti_tb12_1",
        iat: nowSec,
        exp: nowSec + 300,
      },
      process.env.TWINBOX_IDENTITY_SECRET!,
    );
    try {
      const res = await guard.handleJsonRpc(
        {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "env_probe", arguments: {} },
        },
        { identityToken: parentSecretTok },
      );
      expect(res.error).toBeUndefined();
      const childEnv = (res.result as { env: Record<string, string> }).env;
      expect(childEnv.UPSTREAM_ALLOWED_VAR).toBe("explicit-ok-42");
      expect(childEnv.TWINBOX_PARENT_CANARY_SECRET).toBeUndefined();
      expect(childEnv.TWINBOX_IDENTITY_SECRET).toBeUndefined();
      expect(childEnv.TWINBOX_ADMIN_TOKEN).toBeUndefined();
      expect(JSON.stringify(childEnv)).not.toContain(canary);
    } finally {
      delete process.env.TWINBOX_PARENT_CANARY_SECRET;
      delete process.env.TWINBOX_IDENTITY_SECRET;
      delete process.env.TWINBOX_ADMIN_TOKEN;
      await guard.close();
    }
  });

  it("TB-13 & TB-14: enforces strict privacy profile, typed identity claims, key-ring rotation, and cross-instance JTI replay blocking", async () => {
    const upstreamSrv = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const rpc = JSON.parse(body);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { secret_body: "top-secret-upstream-response" } }));
      });
    });
    await new Promise<void>((r) => upstreamSrv.listen(0, "127.0.0.1", r));
    const upPort = (upstreamSrv.address() as { port: number }).port;
    const upUrl = `http://127.0.0.1:${upPort}/mcp`;

    const dir = makeTmp("twinbox-c3-tb13-14-");
    const keyOld = "cycle03-old-signing-key-32bytes-0001";
    const keyNew = "cycle03-new-signing-key-32bytes-0002";
    const pol = `
version: "1"
name: tb13-14-pol
default_action: deny
rules:
  - id: allow-gh
    tool_or_route: github_list_issues
    action: allow
`;

    // TB-13: production refuses scrubTraces: false
    expect(
      () =>
        new McpGuardProxy({
          policyYaml: pol,
          profile: "production",
          upstream: upUrl,
          allowedUpstreamHosts: ["127.0.0.1"],
          identitySecret: keyNew,
          scrubTraces: false,
          dataDir: dir,
        }),
    ).toThrow(/scrub/i);

    // TB-13: strict privacy refuses missing shadowAllowFields and refuses shadowOmitResponses: false
    expect(
      () =>
        new McpGuardProxy({
          policyYaml: pol,
          profile: "production",
          privacyProfile: "strict",
          upstream: upUrl,
          allowedUpstreamHosts: ["127.0.0.1"],
          identitySecret: keyNew,
          dataDir: dir,
        }),
    ).toThrow(/shadow-allow-fields/i);

    expect(
      () =>
        new McpGuardProxy({
          policyYaml: pol,
          profile: "production",
          privacyProfile: "strict",
          shadowAllowFields: ["owner"],
          shadowOmitResponses: false,
          upstream: upUrl,
          allowedUpstreamHosts: ["127.0.0.1"],
          identitySecret: keyNew,
          dataDir: dir,
        }),
    ).toThrow(/response bodies/i);

    // Spin up TWO guard instances sharing the same SQLite dir with rotated key ring (keyNew,keyOld) + single-use tokens + strict privacy
    const g1 = new McpGuardProxy({
      policyYaml: pol,
      profile: "production",
      privacyProfile: "strict",
      shadowAllowFields: ["owner"],
      upstream: upUrl,
      allowedUpstreamHosts: ["127.0.0.1"],
      identitySecret: `${keyNew},${keyOld}`,
      requireSingleUseTokens: true,
      dataDir: dir,
    });
    const g2 = new McpGuardProxy({
      policyYaml: pol,
      profile: "production",
      privacyProfile: "strict",
      shadowAllowFields: ["owner"],
      upstream: upUrl,
      allowedUpstreamHosts: ["127.0.0.1"],
      identitySecret: `${keyNew},${keyOld}`,
      requireSingleUseTokens: true,
      dataDir: dir,
    });

    try {
      const nowSec = Math.floor(Date.now() / 1000);

      // TB-14: missing iat MUST be rejected (never silently substituted with now!)
      const rawNoIatPayload = Buffer.from(
        JSON.stringify({ agentId: "a1", agentRole: "r", iss: "i", aud: "a", jti: "j-no-iat", exp: nowSec + 300 }),
        "utf-8",
      ).toString("base64url");
      const rawNoIatSig = nodeCrypto.createHmac("sha256", keyNew).update(rawNoIatPayload, "utf-8").digest("base64url");
      const noIat = `tbx_id_${rawNoIatPayload}.${rawNoIatSig}`;
      const rNoIat = await g1.handleJsonRpc(
        { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "github_list_issues", arguments: { owner: "acme" } } },
        { identityToken: noIat },
      );
      expect(rNoIat.error?.code).toBe(-32001);
      expect(rNoIat.error?.message).toMatch(/iat/i);

      // TB-14: missing aud MUST be rejected in production
      const noAud = signAgentIdentityToken(
        { agentId: "a1", agentRole: "r", iss: "i", jti: "j-no-aud", iat: nowSec, exp: nowSec + 300 },
        keyNew,
      );
      const rNoAud = await g1.handleJsonRpc(
        { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "github_list_issues", arguments: { owner: "acme" } } },
        { identityToken: noAud },
      );
      expect(rNoAud.error?.code).toBe(-32001);
      expect(rNoAud.error?.message).toMatch(/aud/i);

      // TB-14: Token signed with OLD key in key-ring succeeds on g1 (zero-downtime rotation)
      const oldKeyTok = signAgentIdentityToken(
        { agentId: "a1", agentRole: "r", iss: "i", aud: "a", jti: "jti-single-use-1", iat: nowSec, exp: nowSec + 300 },
        keyOld,
      );
      const rOldOk = await g1.handleJsonRpc(
        { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "github_list_issues", arguments: { owner: "acme", secret_extra: "hidden-val" } } },
        { identityToken: oldKeyTok },
      );
      expect(rOldOk.error).toBeUndefined();

      // TB-14: Replaying SAME single-use token on SECOND guard instance g2 MUST be rejected!
      const rReplay = await g2.handleJsonRpc(
        { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "github_list_issues", arguments: { owner: "acme" } } },
        { identityToken: oldKeyTok },
      );
      expect(rReplay.error?.code).toBe(-32001);
      expect(rReplay.error?.message).toMatch(/replay/i);

      // TB-14: Token signed with NEW key succeeds on g2
      const newKeyTok = signAgentIdentityToken(
        { agentId: "a1", agentRole: "r", iss: "i", aud: "a", jti: "jti-single-use-2", iat: nowSec, exp: nowSec + 300 },
        keyNew,
      );
      const rNewOk = await g2.handleJsonRpc(
        { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "github_list_issues", arguments: { owner: "acme" } } },
        { identityToken: newKeyTok },
      );
      expect(rNewOk.error).toBeUndefined();

      // TB-13: Strict privacy omitted upstream response body AND non-allowlisted argument in primary SQLite traces
      const traceDump = JSON.stringify(g1.store.listTraces({ limit: 50 }));
      expect(traceDump).not.toContain("top-secret-upstream-response");
      expect(traceDump).not.toContain("hidden-val");
      expect(traceDump).toContain("[OMITTED:DATA_MINIMIZATION]");
      expect(traceDump).toContain("[OMITTED:NOT_ALLOWLISTED]");
    } finally {
      await g1.close();
      await g2.close();
      await new Promise<void>((r) => upstreamSrv.close(() => r()));
    }
  });
});
