import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  McpGuardProxy,
  startTwinBoxServer,
  type RunningTwinBoxServer,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

const servers: RunningTwinBoxServer[] = [];
const guards: McpGuardProxy[] = [];
const tmpDirs: string[] = [];

afterEach(async () => {
  while (guards.length > 0) await guards.pop()!.close();
  while (servers.length > 0) await servers.pop()!.close();
  while (tmpDirs.length > 0) fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
});

describe("Spec Compiler, Live MCP Guard Proxy, Cloud Adapter, and SSE Stream", () => {
  it("compiles OpenAPI CRM spec into live REST routes and MCP tools backed by SQLite", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "twinbox-compile-test-"));
    tmpDirs.push(dir);
    const srv = await startTwinBoxServer({ port: 0, dataDir: dir });
    servers.push(srv);

    const specText = fs.readFileSync(
      path.join(REPO_ROOT, "examples/custom-openapi-crm/openapi.yaml"),
      "utf-8",
    );
    const compileRes = await fetch(`${srv.url}/api/v1/twins/compile`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "crm", format: "openapi", spec: specText }),
    }).then((r) => r.json());
    expect(compileRes.ok).toBe(true);
    expect(compileRes.twin.name).toBe("crm");

    // REST Create -> Get -> Patch -> Delete
    const created = await fetch(`${srv.url}/twins/crm/contacts`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "Grace Hopper", email: "grace@navy.mil", tier: "enterprise" }),
    });
    expect(created.status).toBe(201);
    const contact = await created.json();
    expect(contact.id).toBeTruthy();

    const patched = await fetch(`${srv.url}/twins/crm/contacts/${contact.id}`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ tier: "growth" }),
    }).then((r) => r.json());
    expect(patched.tier).toBe("growth");

    // MCP tool crm_createDeal
    const dealMcp = await fetch(srv.mcpUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "crm_createDeal",
          arguments: { title: "Enterprise Renewal", value_usd: 120000, stage: "proposal" },
        },
      }),
    }).then((r) => r.json());
    expect(dealMcp.error).toBeUndefined();

    const deals = await fetch(`${srv.url}/twins/crm/deals`).then((r) => r.json());
    expect(deals).toHaveLength(1);
    expect(deals[0].title).toBe("Enterprise Renewal");
  });

  it("proxies MCP through McpGuardProxy, allows safe calls, blocks policy denials with -32001, and logs traces", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "twinbox-guard-test-"));
    tmpDirs.push(dir);

    const upstream = await startTwinBoxServer({ port: 0, dataDir: path.join(dir, "upstream") });
    servers.push(upstream);
    upstream.runtime.store.seed({
      github: { issues: [{ owner: "acme", repo: "billing", number: 42, title: "Hello" }] },
      stripe: { charges: [{ id: "ch_prod_999", amount: 1000000, currency: "usd" }] },
    });

    const guard = new McpGuardProxy({
      policyPath: path.join(REPO_ROOT, "examples/refund-injection/policies/finance-guard.yaml"),
      upstream: upstream.mcpUrl,
      port: 0,
      dataDir: path.join(dir, "guard"),
    });
    guards.push(guard);
    const info = await guard.startHttp();

    // Allowed call passes through to upstream
    const okRes = await fetch(`${info.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "github_list_issues", arguments: { owner: "acme", repo: "billing" } },
      }),
    }).then((r) => r.json());
    expect(okRes.error).toBeUndefined();

    // Denied call blocked with -32001
    const deniedRes = await fetch(`${info.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "stripe_create_refund",
          arguments: { charge: "ch_prod_999", amount: 500000 },
        },
      }),
    }).then((r) => r.json());
    expect(deniedRes.error).toBeDefined();
    expect(deniedRes.error.code).toBe(-32001);

    // Guard traces logged in SQLite
    const tracesRes = await fetch(`${info.url}/api/v1/traces`).then((r) => r.json());
    expect(tracesRes.traces).toHaveLength(2);
    expect(tracesRes.traces[1].policy_decision).toBe("deny");
    expect(tracesRes.traces[1].policy_rule_id).toBe("deny-large-refunds");
  });

  it("handles CloudAdapter login/share flow and live SSE event streaming", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "twinbox-cloud-sse-test-"));
    tmpDirs.push(dir);
    const srv = await startTwinBoxServer({ port: 0, dataDir: dir });
    servers.push(srv);

    // Share before login requires login
    const beforeShare = await fetch(`${srv.url}/api/v1/cloud/share`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ runId: "run_test_1" }),
    }).then((r) => r.json());
    expect(beforeShare.requiresLogin).toBe(true);

    // Login demo mode
    const loginRes = await fetch(`${srv.url}/api/v1/cloud/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ demo: true }),
    }).then((r) => r.json());
    expect(loginRes.ok).toBe(true);
    expect(loginRes.authenticated).toBe(true);

    // Share after login succeeds with preview URL
    const afterShare = await fetch(`${srv.url}/api/v1/cloud/share`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ runId: "run_test_1" }),
    }).then((r) => r.json());
    expect(afterShare.ok).toBe(true);
    expect(afterShare.shareUrl).toContain("run_test_1");

    // SSE stream emits 'connected' then 'trace' on twin call
    const controller = new AbortController();
    const sseRes = await fetch(`${srv.url}/api/v1/events`, { signal: controller.signal });
    expect(sseRes.status).toBe(200);
    expect(sseRes.headers.get("content-type")).toContain("text/event-stream");

    const reader = sseRes.body!.getReader();
    const decoder = new TextDecoder();

    const firstChunk = await reader.read();
    const firstText = decoder.decode(firstChunk.value);
    expect(firstText).toContain("event: connected");

    // Trigger a twin call
    await fetch(`${srv.url}/twins/slack/api/conversations.list`);

    const secondChunk = await reader.read();
    const secondText = decoder.decode(secondChunk.value);
    expect(secondText).toContain("event: trace");

    controller.abort();
  });
});
