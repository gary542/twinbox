import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { startTwinBoxServer, type RunningTwinBoxServer } from "../src/index.js";

const servers: RunningTwinBoxServer[] = [];
const tmpDirs: string[] = [];

async function bootServer(): Promise<RunningTwinBoxServer> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "twinbox-twins-test-"));
  tmpDirs.push(dir);
  const srv = await startTwinBoxServer({ port: 0, dataDir: dir });
  servers.push(srv);
  return srv;
}

afterEach(async () => {
  while (servers.length > 0) {
    await servers.pop()!.close();
  }
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Built-in Digital Twins & Unified MCP Endpoint", () => {
  it("exercises GitHub, Slack, Stripe (with refund validation), and Linear via REST + MCP", async () => {
    const srv = await bootServer();

    // Health check
    const health = await fetch(`${srv.url}/api/v1/health`).then((r) => r.json());
    expect(health).toMatchObject({
      ok: true,
      runtime: "node",
      edition: "ts-node",
      sandboxId: "default",
    });

    // --- GitHub REST + MCP ---
    const ghIssueRes = await fetch(`${srv.url}/twins/github/repos/acme/app/issues`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ title: "Fix crash", body: "Details", labels: ["bug"] }),
    });
    expect(ghIssueRes.status).toBe(201);
    const ghIssue = await ghIssueRes.json();
    expect(ghIssue.number).toBe(1);

    const ghCommentMcp = await fetch(srv.mcpUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "github_create_comment",
          arguments: { owner: "acme", repo: "app", issue_number: 1, body: "Investigating now" },
        },
      }),
    }).then((r) => r.json());
    expect(ghCommentMcp.error).toBeUndefined();

    const ghPrRes = await fetch(`${srv.url}/twins/github/repos/acme/app/pulls`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ title: "PR fix", head: "fix", base: "main" }),
    });
    expect(ghPrRes.status).toBe(201);
    const prMerge1 = await fetch(`${srv.url}/twins/github/repos/acme/app/pulls/1/merge`, {
      method: "PUT",
    });
    expect(prMerge1.status).toBe(200);
    const prMerge2 = await fetch(`${srv.url}/twins/github/repos/acme/app/pulls/1/merge`, {
      method: "PUT",
    });
    expect(prMerge2.status).toBe(409);

    // --- Slack REST + MCP ---
    const chCreate = await fetch(`${srv.url}/twins/slack/api/conversations.create`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "ops", topic: "Operations" }),
    }).then((r) => r.json());
    expect(chCreate.ok).toBe(true);

    const postMsg = await fetch(`${srv.url}/twins/slack/api/chat.postMessage`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ channel: "#ops", text: "Deploy succeeded" }),
    }).then((r) => r.json());
    expect(postMsg.ok).toBe(true);

    const history = await fetch(`${srv.url}/twins/slack/api/conversations.history?channel=ops`).then((r) =>
      r.json(),
    );
    expect(history.ok).toBe(true);
    expect(history.messages).toHaveLength(1);
    expect(history.messages[0].text).toBe("Deploy succeeded");

    // --- Stripe REST (JSON + form-urlencoded) + Refund balance validation ---
    const chargeRes = await fetch(`${srv.url}/twins/stripe/v1/charges`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "amount=10000&currency=usd&description=Order+1",
    });
    expect(chargeRes.status).toBe(201);
    const charge = await chargeRes.json();
    expect(charge.amount).toBe(10000);

    // Partial refund succeeds
    const ref1 = await fetch(`${srv.url}/twins/stripe/v1/refunds`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ charge: charge.id, amount: 4000 }),
    });
    expect(ref1.status).toBe(201);

    // Over-refund fails with 400 amount_too_large
    const refTooBig = await fetch(`${srv.url}/twins/stripe/v1/refunds`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ charge: charge.id, amount: 7000 }),
    });
    expect(refTooBig.status).toBe(400);
    const refTooBigBody = await refTooBig.json();
    expect(refTooBigBody.error.code).toBe("amount_too_large");

    // Remaining balance refund succeeds
    const ref2 = await fetch(`${srv.url}/twins/stripe/v1/refunds`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ charge: charge.id }),
    });
    expect(ref2.status).toBe(201);
    expect((await ref2.json()).amount).toBe(6000);

    // Subsequent refund fails with charge_already_refunded
    const ref3 = await fetch(`${srv.url}/twins/stripe/v1/refunds`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ charge: charge.id, amount: 100 }),
    });
    expect(ref3.status).toBe(400);
    expect((await ref3.json()).error.code).toBe("charge_already_refunded");

    // --- Linear REST + GraphQL ---
    const linCreate = await fetch(`${srv.url}/twins/linear/issues`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ title: "Build GraphQL twin", team_key: "ENG" }),
    });
    expect(linCreate.status).toBe(201);
    const linIssue = await linCreate.json();
    expect(linIssue.identifier).toBe("ENG-1");

    const gqlCreate = await fetch(`${srv.url}/twins/linear/graphql`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        query: `mutation { issueCreate(input: { title: "From GQL", teamKey: "ENG" }) { success issue { identifier } } }`,
      }),
    }).then((r) => r.json());
    expect(gqlCreate.data.issueCreate.success).toBe(true);
    expect(gqlCreate.data.issueCreate.issue.identifier).toBe("ENG-2");

    // MCP initialize + tools/list
    const initRes = await fetch(srv.mcpUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 10, method: "initialize", params: {} }),
    }).then((r) => r.json());
    expect(initRes.result.serverInfo.name).toBe("twinbox");

    const listRes = await fetch(srv.mcpUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 11, method: "tools/list", params: {} }),
    }).then((r) => r.json());
    expect(listRes.result.tools.length).toBeGreaterThanOrEqual(13);
  });
});
