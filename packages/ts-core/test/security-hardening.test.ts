import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import {
  CloudAdapter,
  McpGuardProxy,
  PolicyEngine,
  ShadowRecorder,
  SqliteStore,
  generateEd25519KeyPair,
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
        new PolicyEngine(
          `version: "1"\ndefault_action: bogus_action\nrules: []\n`,
          { profile: "production" },
        ),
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

    // Deliberate dev mode default preserved
    const dev = new PolicyEngine();
    expect(dev.evaluate({ toolOrRoute: "stripe_create_refund" }).allowed).toBe(true);
  });
});

describe("Security Hardening — 02 Shadow Recording Privacy & Minimization", () => {
  it("scrubs nested corpus (emails, phones, IPs, JWT, Bearer, sensitive keys), enforces allowlist + 0600 mode", () => {
    const dir = makeTmp("twinbox-shadow-priv-");
    const outPath = path.join(dir, "shadow.jsonl");
    const rec = new ShadowRecorder(outPath, {
      allowFields: ["channel", "text", "customer"],
      omitResponses: true,
      retentionDays: 14,
    });

    const synthStripe = ["sk", "live", "51PrivacyCorpusTest987654321"].join("_");
    const synthJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    const entry = rec.record({
      tool: "slack_post_message",
      arguments: {
        channel: "ops",
        text: `Contact alice.smith@corp.example at (415) 555-8291 from 203.0.113.42 with ${synthStripe} Bearer superSecretToken123456 and ${synthJwt}`,
        customer: {
          full_name: "Alice Smith",
          street_address: "742 Evergreen Terrace",
          phone: "415-555-8291",
          email: "alice.smith@corp.example",
          note: "Follow-up on ticket #42",
        },
        unstructured_notes: "Confidential M&A deal memo with Project Phoenix",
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

    // Verify zero residual sensitive test corpus values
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
      "raw upstream response body",
    ]) {
      expect(raw).not.toContain(leaked);
    }

    // Verify deterministic pseudonyms + allowlist omission + response omission
    expect(raw).toContain("user_001@synthetic.twinbox.local");
    expect(raw).toContain("+1-555-0101");
    expect(raw).toContain("198.51.100.1");
    expect(raw).toContain("[OMITTED:NOT_ALLOWLISTED]");
    expect(raw).toContain("[OMITTED:DATA_MINIMIZATION]");
    expect(raw).toContain("[REDACTED:FIELD_FULL_NAME]");
    expect(raw).toContain("[REDACTED:FIELD_STREET_ADDRESS]");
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

    // 1. Key-ring supports key rotation (both old & new keys accepted -> trustLevel: trusted-issuer)
    const rotated = verifyCertificate(cert, {
      trustedPublicKeys: [oldIssuer.publicKeyBase64, newIssuer.publicKeyBase64],
      now: new Date("2026-12-15T00:00:00Z"),
    });
    expect(rotated.valid).toBe(true);
    expect(rotated.trustLevel).toBe("trusted-issuer");
    expect(rotated.authoritativePayload?.agent.artifactSha256).toBe("a".repeat(64));

    // 2. Untrusted attacker-signed cert rejected when trusted issuer is required
    const forged = signCertificate(payload, attacker);
    const untrustedRes = verifyCertificate(forged, {
      trustedPublicKeys: [oldIssuer.publicKeyBase64, newIssuer.publicKeyBase64],
    });
    expect(untrustedRes.valid).toBe(false);
    expect(untrustedRes.trustLevel).toBe("untrusted");

    // 3. requireTrustedIssuer rejects self-embedded key when no key-ring supplied
    const noRingRes = verifyCertificate(cert, { requireTrustedIssuer: true });
    expect(noRingRes.valid).toBe(false);

    // 4. Without trusted key-ring (dev mode), clearly labels as self-attested (NOT trusted-issuer)
    const devSelf = verifyCertificate(cert, { now: new Date("2026-12-15T00:00:00Z") });
    expect(devSelf.valid).toBe(true);
    expect(devSelf.trustLevel).toBe("self-attested");

    // 5. Modifying ANY displayed field in outer cert.payload (e.g. agent.name) MUST be rejected!
    const tamperedDisplay = structuredClone(cert);
    tamperedDisplay.payload.agent.name = "spoofed-agent-name";
    const tamperRes = verifyCertificate(tamperedDisplay, {
      trustedPublicKeys: [oldIssuer.publicKeyBase64],
      now: new Date("2026-12-15T00:00:00Z"),
    });
    expect(tamperRes.valid).toBe(false);
    expect(tamperRes.reason).toMatch(/diverges|tamper/i);

    // 6. HTML dossier renders from authoritative signed payloadB64, NOT tampered outer display fields
    const html = renderCertificateHtml(tamperedDisplay);
    expect(html).toContain("billing-agent");
    expect(html).not.toContain("spoofed-agent-name");

    // 7. Expired certificate is rejected
    const expiredRes = verifyCertificate(cert, {
      trustedPublicKeys: [oldIssuer.publicKeyBase64],
      now: new Date("2028-01-01T00:00:00Z"),
    });
    expect(expiredRes.valid).toBe(false);
    expect(expiredRes.expired).toBe(true);
  });
});

describe("Security Hardening — 04 Durable Atomic Spend Restrictions", () => {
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

  it("persists budgets across restarts, enforces across two concurrent instances, deduplicates retries, and rolls back failed calls", () => {
    const dir = makeTmp("twinbox-durable-budget-");
    const storeA = new SqliteStore(dir, "default");
    const storeB = new SqliteStore(dir, "default");
    try {
      const engA = new PolicyEngine(budgetYaml, { budgetStore: storeA });
      const engB = new PolicyEngine(budgetYaml, { budgetStore: storeB });

      // Instance A charges $40 (requestId req-1)
      expect(
        engA.evaluate({ toolOrRoute: "stripe_create_refund", args: { amount: 4000 }, workflowId: "wf-1", requestId: "req-1" }).allowed,
      ).toBe(true);

      // Idempotent retry of req-1 on Instance B must NOT double-charge
      expect(
        engB.evaluate({ toolOrRoute: "stripe_create_refund", args: { amount: 4000 }, workflowId: "wf-1", requestId: "req-1" }).allowed,
      ).toBe(true);

      // Instance B charges $40 (req-2) -> cumulative $80
      expect(
        engB.evaluate({ toolOrRoute: "stripe_create_refund", args: { amount: 4000 }, workflowId: "wf-1", requestId: "req-2" }).allowed,
      ).toBe(true);

      // Simulate process restart: close A & B, open fresh storeC + engC
      storeA.close();
      storeB.close();
      const storeC = new SqliteStore(dir, "default");
      try {
        const engC = new PolicyEngine(budgetYaml, { budgetStore: storeC });
        // 3rd $40 charge ($120 > $100) MUST be denied across restart!
        const blocked = engC.evaluate({
          toolOrRoute: "stripe_create_refund",
          args: { amount: 4000 },
          workflowId: "wf-1",
          requestId: "req-3",
        });
        expect(blocked.allowed).toBe(false);
        expect(blocked.budget?.used).toBe(8000);

        // Rollback failed req-2 -> frees $40, so req-3 ($40) now succeeds ($80 <= $100)
        expect(engC.rollbackBudgetRequest("req-2")).toBe(1);
        expect(
          engC.evaluate({
            toolOrRoute: "stripe_create_refund",
            args: { amount: 4000 },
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
});

describe("Security Hardening — 05 Signed Agent Identity, Credential Isolation & Offline Mode", () => {
  it("authenticates signed identity tokens, blocks spoofed headers, injects upstream creds, and enforces egress allowlist & offline mode", async () => {
    const secret = "super-strong-test-identity-secret-32b";
    let observedUpstreamAuth = "";
    let observedClientCalls = 0;

    // Spin up a tiny mock upstream MCP HTTP server to inspect forwarded headers & call count
    const upstreamSrv = http.createServer((req, res) => {
      observedClientCalls++;
      observedUpstreamAuth = String(req.headers["x-upstream-secret"] || "");
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const rpc = JSON.parse(body);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: "ok" }] } }));
      });
    });
    await new Promise<void>((r) => upstreamSrv.listen(0, "127.0.0.1", r));
    const upPort = (upstreamSrv.address() as { port: number }).port;
    const upUrl = `http://127.0.0.1:${upPort}/mcp`;

    const dir = makeTmp("twinbox-guard-hard-");
    const prodPolicy = `
version: "1"
name: strict-guard
default_action: deny
rules:
  - id: allow-finance-read
    tool_or_route: github_list_issues
    agent_role: finance-executor
    action: allow
`;

    // 1. Egress host allowlist blocks unapproved upstream host
    expect(
      () =>
        new McpGuardProxy({
          policyYaml: prodPolicy,
          profile: "production",
          upstream: upUrl,
          allowedUpstreamHosts: ["api.approved.internal"],
          dataDir: dir,
        }),
    ).toThrow(/egress blocked/i);

    const guard = new McpGuardProxy({
      policyYaml: prodPolicy,
      profile: "production",
      upstream: upUrl,
      allowedUpstreamHosts: ["127.0.0.1"],
      upstreamAuthHeader: "X-Upstream-Secret: vault-only-credential-99",
      identitySecret: secret,
      requireSignedIdentity: true,
      offline: true,
      dataDir: dir,
    });

    try {
      // 2. Spoofed plaintext headers WITHOUT signed token MUST be blocked before reaching upstream
      const spoofed = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "github_list_issues", arguments: {} } },
        { swarm: { agentId: "attacker", agentRole: "finance-executor" } },
      );
      expect(spoofed.error?.code).toBe(-32001);
      expect(observedClientCalls).toBe(0);

      // 3. Unauthorized delegator role in signed token MUST be rejected
      const badDelegTok = signAgentIdentityToken(
        {
          agentId: "fin-1",
          agentRole: "finance-executor",
          delegatorRole: "untrusted-triage",
          allowedDelegators: ["approved-orchestrator"],
        },
        secret,
      );
      expect(verifyAgentIdentityToken(badDelegTok, secret).valid).toBe(false);
      const badDelegRes = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "github_list_issues", arguments: {} } },
        { identityToken: badDelegTok },
      );
      expect(badDelegRes.error?.code).toBe(-32001);
      expect(observedClientCalls).toBe(0);

      // 4. Valid signed token succeeds AND guard injects upstream credential (agent never sees it)
      const validTok = signAgentIdentityToken(
        {
          agentId: "fin-1",
          agentRole: "finance-executor",
          delegatorRole: "approved-orchestrator",
          allowedDelegators: ["approved-orchestrator"],
          workflowId: "wf-prod-1",
        },
        secret,
      );
      const okRes = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "github_list_issues", arguments: {} } },
        { identityToken: validTok },
      );
      expect(okRes.error).toBeUndefined();
      expect(observedClientCalls).toBe(1);
      expect(observedUpstreamAuth).toBe("vault-only-credential-99");

      // 5. Unapproved tool denied by production default_action: deny and NEVER reaches upstream
      const unapprovedTool = await guard.handleJsonRpc(
        { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "stripe_create_refund", arguments: { amount: 100 } } },
        { identityToken: validTok },
      );
      expect(unapprovedTool.error?.code).toBe(-32001);
      expect(observedClientCalls).toBe(1);

      // 6. Offline profile blocks outbound CloudAdapter calls
      process.env.TWINBOX_OFFLINE = "1";
      const cloud = new CloudAdapter(dir);
      await expect(cloud.startDeviceLogin("https://cloud.twinbox.dev")).rejects.toThrow(/offline/i);
    } finally {
      await guard.close();
      await new Promise<void>((r) => upstreamSrv.close(() => r()));
    }
  });
});
