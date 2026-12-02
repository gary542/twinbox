import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Server } from "node:http";
import { Hono, type Context } from "hono";
import { cors } from "hono/cors";
import { serve } from "@hono/node-server";
import { TwinBoxRuntime, type TwinBoxRuntimeOptions } from "./runtime.js";
import { handleMcpJsonRpc, type JsonRpcRequest } from "../mcp/mcp-handler.js";
import { GithubTwin } from "../twins/github.js";
import { SlackTwin } from "../twins/slack.js";
import { StripeTwin } from "../twins/stripe.js";
import { LinearTwin } from "../twins/linear.js";
import { ENTERPRISE_TWIN_CATALOG } from "../cloud/adapter.js";
import {
  loadScenarioFile,
  parseScenarioText,
  runScenario,
} from "../runner/scenario-runner.js";
import type { ChaosConfig, PolicyConfig, TwinSeedPayload } from "../types.js";

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".ico": "image/x-icon",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".ttf": "font/ttf",
  ".map": "application/json; charset=utf-8",
};

function findWebStudioDist(explicitDir?: string): string | null {
  const candidates: string[] = [];
  if (explicitDir) candidates.push(path.resolve(explicitDir));
  if (process.env.TWINBOX_STUDIO_DIR) candidates.push(path.resolve(process.env.TWINBOX_STUDIO_DIR));

  // Relative to current working directory
  candidates.push(path.resolve(process.cwd(), "web-studio/dist"));

  // Relative to this file (packages/ts-core/dist/server/app.js -> repo root)
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  candidates.push(path.resolve(__dirname, "../../../../web-studio/dist"));
  candidates.push(path.resolve(__dirname, "../../../web-studio/dist"));

  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, "index.html"))) {
      return dir;
    }
  }
  return null;
}

async function parseRequestBody(c: Context): Promise<Record<string, unknown>> {
  const method = c.req.method.toUpperCase();
  if (method === "GET" || method === "HEAD") return {};

  const contentType = (c.req.header("content-type") ?? "").toLowerCase();
  const raw = await c.req.text();
  if (!raw.trim()) return {};

  if (contentType.includes("application/x-www-form-urlencoded")) {
    const params = new URLSearchParams(raw);
    const out: Record<string, unknown> = {};
    for (const [k, v] of params.entries()) {
      // Convert nested metadata[foo]=bar syntax used by Stripe SDKs
      const metaMatch = k.match(/^metadata\[(.+)\]$/);
      if (metaMatch) {
        const meta = (out.metadata as Record<string, unknown>) ?? {};
        meta[metaMatch[1]] = v;
        out.metadata = meta;
      } else if (k === "amount" && /^\d+$/.test(v)) {
        out[k] = Number(v);
      } else {
        out[k] = v;
      }
    }
    return out;
  }

  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : {};
  } catch {
    return { raw };
  }
}

export interface CreateAppOptions {
  runtime: TwinBoxRuntime;
  staticDir?: string;
  getServerUrl?: () => string;
}

export function createTwinBoxApp(options: CreateAppOptions): Hono {
  const { runtime } = options;
  const app = new Hono();

  app.use(
    "*",
    cors({
      origin: "*",
      allowMethods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
      allowHeaders: [
        "Content-Type",
        "Authorization",
        "Accept",
        "X-TwinBox-Agent-Id",
        "X-TwinBox-Agent-Role",
        "X-TwinBox-Delegator-Id",
        "X-TwinBox-Delegator-Role",
        "X-TwinBox-Delegation-Depth",
        "X-TwinBox-Workflow-Id",
      ],
    }),
  );

  const extractSwarmHeaders = (c: { req: { header: (k: string) => string | undefined } }) => {
    const depthRaw = c.req.header("x-twinbox-delegation-depth");
    const depth = depthRaw !== undefined && depthRaw !== "" ? Number(depthRaw) : undefined;
    return {
      agentId: c.req.header("x-twinbox-agent-id") || undefined,
      agentRole: c.req.header("x-twinbox-agent-role") || undefined,
      delegatorId: c.req.header("x-twinbox-delegator-id") || undefined,
      delegatorRole: c.req.header("x-twinbox-delegator-role") || undefined,
      delegationDepth: Number.isFinite(depth) ? depth : undefined,
      workflowId: c.req.header("x-twinbox-workflow-id") || undefined,
    };
  };

  // --- Unified MCP JSON-RPC 2.0 Endpoint ---
  app.post("/mcp", async (c) => {
    let rpc: JsonRpcRequest;
    try {
      rpc = (await c.req.json()) as JsonRpcRequest;
    } catch {
      return c.json(
        {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error: invalid JSON" },
        },
        400,
      );
    }
    const response = await handleMcpJsonRpc(runtime, rpc, extractSwarmHeaders(c));
    return c.json(response, 200);
  });

  // --- Studio Control Plane REST & SSE API (/api/v1) ---

  app.get("/api/v1/health", (c) =>
    c.json({
      ok: true,
      runtime: "node",
      version: "0.1.0",
      edition: "ts-node",
      sandboxId: runtime.sandboxId,
    }),
  );

  app.get("/api/v1/sandboxes", (c) =>
    c.json({
      active: runtime.sandboxId,
      sandboxes: runtime.store.listSandboxes(),
      snapshots: runtime.store.listSnapshotInfo(),
    }),
  );

  app.post("/api/v1/sandboxes/:id/seed", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as TwinSeedPayload & { clear?: boolean };
    const seeded = runtime.store.seed(body, { clear: Boolean(body.clear) });
    return c.json({ ok: true, seeded });
  });

  app.post("/api/v1/sandboxes/:id/snapshot", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as { label?: string };
    const label = body.label?.trim() || `snap-${Date.now()}`;
    try {
      const snap = runtime.store.createSnapshot(label);
      runtime.events.emit("snapshot", snap, runtime.sandboxId);
      return c.json({ ok: true, label: snap.label, durationMs: snap.durationMs });
    } catch (err) {
      return c.json({ ok: false, error: err instanceof Error ? err.message : String(err) }, 400);
    }
  });

  app.post("/api/v1/sandboxes/:id/reset", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as { label?: string };
    const label = body.label?.trim();
    if (!label) {
      return c.json({ ok: false, error: "Missing required snapshot label" }, 400);
    }
    try {
      const res = runtime.store.restoreSnapshot(label);
      runtime.chaos.reset();
      runtime.policy.resetBudgets();
      runtime.events.emit("reset", res, runtime.sandboxId);
      return c.json({ ok: true, label: res.label, durationMs: res.durationMs });
    } catch (err) {
      return c.json({ ok: false, error: err instanceof Error ? err.message : String(err) }, 404);
    }
  });

  app.get("/api/v1/sandboxes/:id/state", (c) =>
    c.json({
      sandboxId: runtime.sandboxId,
      tables: runtime.store.getFullState(),
    }),
  );

  app.get("/api/v1/sandboxes/:id/diff", (c) => {
    const from = c.req.query("from");
    if (!from) {
      return c.json({ ok: false, error: "Missing required query parameter 'from'" }, 400);
    }
    try {
      const diff = runtime.store.computeStateDiff(from);
      return c.json(diff);
    } catch (err) {
      return c.json({ ok: false, error: err instanceof Error ? err.message : String(err) }, 404);
    }
  });

  app.get("/api/v1/twins", (c) =>
    c.json({
      builtin: [
        {
          name: "github",
          prefix: "/twins/github",
          protocols: ["REST", "MCP"],
          tools: GithubTwin.mcpTools().map((t) => t.name),
          status: "active",
        },
        {
          name: "slack",
          prefix: "/twins/slack",
          protocols: ["REST", "MCP"],
          tools: SlackTwin.mcpTools().map((t) => t.name),
          status: "active",
        },
        {
          name: "stripe",
          prefix: "/twins/stripe",
          protocols: ["REST", "MCP"],
          tools: StripeTwin.mcpTools().map((t) => t.name),
          status: "active",
        },
        {
          name: "linear",
          prefix: "/twins/linear",
          protocols: ["REST", "GraphQL", "MCP"],
          tools: LinearTwin.mcpTools().map((t) => t.name),
          status: "active",
        },
      ],
      compiled: runtime.compiler.listManifests(),
      enterpriseCatalog: ENTERPRISE_TWIN_CATALOG,
    }),
  );

  app.post("/api/v1/twins/compile", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as {
      name?: string;
      format?: "openapi" | "mcp";
      spec?: string | Record<string, unknown>;
    };
    if (!body.name || !body.spec) {
      return c.json({ ok: false, error: "Missing required fields: 'name' and 'spec'" }, 400);
    }
    try {
      const manifest = runtime.compiler.compile({
        name: body.name,
        format: body.format,
        spec: body.spec,
      });
      runtime.events.emit("twin", { action: "compiled", twin: manifest }, runtime.sandboxId);
      return c.json({ ok: true, twin: manifest });
    } catch (err) {
      return c.json({ ok: false, error: err instanceof Error ? err.message : String(err) }, 400);
    }
  });

  app.get("/api/v1/chaos", (c) => c.json(runtime.chaos.getConfig()));

  app.put("/api/v1/chaos", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as ChaosConfig;
    const updated = runtime.chaos.setConfig(body);
    runtime.store.saveChaosConfig(updated);
    runtime.events.emit("chaos", updated, runtime.sandboxId);
    return c.json(updated);
  });

  app.get("/api/v1/policies", (c) => c.json(runtime.policy.getConfig()));

  app.put("/api/v1/policies", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as Partial<PolicyConfig>;
    try {
      const updated = runtime.policy.setConfig(body);
      runtime.store.savePolicyYaml(runtime.policy.getRawYaml());
      runtime.events.emit("policy", updated, runtime.sandboxId);
      return c.json(updated);
    } catch (err) {
      return c.json({ ok: false, error: err instanceof Error ? err.message : String(err) }, 400);
    }
  });

  app.post("/api/v1/policies/budgets/reset", (c) => {
    runtime.policy.resetBudgets();
    const updated = runtime.policy.getConfig();
    runtime.events.emit("policy", updated, runtime.sandboxId);
    return c.json({ ok: true, budgets: updated.budgets ?? [] });
  });

  app.post("/api/v1/policies/evaluate", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as {
      toolOrRoute?: string;
      tool?: string;
      route?: string;
      method?: string;
      args?: Record<string, unknown>;
      payload?: unknown;
      commit?: boolean;
    };
    const toolOrRoute = body.toolOrRoute ?? body.tool ?? body.route ?? "";
    if (!toolOrRoute) {
      return c.json({ ok: false, error: "Missing required field 'toolOrRoute'" }, 400);
    }
    const result = runtime.policy.evaluate({
      toolOrRoute,
      tool: body.tool ?? toolOrRoute,
      route: body.route ?? toolOrRoute,
      method: body.method,
      args: body.args,
      payload: body.payload,
      dryRun: body.commit !== true,
    });
    return c.json({ ...result, budgets: runtime.policy.getBudgetStatuses() });
  });

  app.get("/api/v1/approvals", (c) => c.json({ approvals: runtime.approvals.list() }));

  app.post("/api/v1/approvals/:id/resolve", async (c) => {
    const id = c.req.param("id");
    const body = (await c.req.json().catch(() => ({}))) as {
      decision?: "approve" | "deny";
      approved?: boolean;
      reason?: string;
      note?: string;
    };
    const decision =
      body.decision ?? (body.approved === true ? "approve" : "deny");
    const resolved = runtime.approvals.resolve(id, decision, body.reason ?? body.note);
    if (!resolved) {
      return c.json({ ok: false, error: "Approval request not found" }, 404);
    }
    return c.json({ ok: true, approval: resolved });
  });

  app.get("/api/v1/traces", (c) => {
    const limit = Number(c.req.query("limit") ?? 200);
    const runId = c.req.query("runId") || undefined;
    const twin = c.req.query("twin") || undefined;
    const decision = c.req.query("decision") || undefined;
    return c.json({ traces: runtime.store.listTraces({ limit, runId, twin, decision }) });
  });

  app.get("/api/v1/traces/verify", (c) => {
    const verification = runtime.store.verifyTraceChain();
    return c.json(verification, verification.valid ? 200 : 409);
  });

  app.get("/api/v1/swarm/audit", (c) => {
    const traces = runtime.store.listTraces({ limit: 5000 });
    const agentMap = new Map<string, { agentId: string; role: string; calls: number; denied: number }>();
    const edgeMap = new Map<
      string,
      { fromId: string; fromRole: string; toId: string; toRole: string; count: number; denied: number }
    >();
    const workflows = new Set<string>();
    const collusionAlerts: Array<Record<string, unknown>> = [];

    for (const t of traces) {
      const aId = t.agent_id || "default";
      const aRole = t.agent_role || "";
      const wf = t.workflow_id || "default";
      workflows.add(wf);
      const isDeny = t.policy_decision === "deny";

      const existing = agentMap.get(aId) ?? { agentId: aId, role: aRole, calls: 0, denied: 0 };
      existing.calls++;
      if (aRole && !existing.role) existing.role = aRole;
      if (isDeny) existing.denied++;
      agentMap.set(aId, existing);

      if (t.delegator_id || t.delegator_role) {
        const fromId = t.delegator_id || t.delegator_role || "unknown";
        const fromRole = t.delegator_role || "";
        const key = `${fromId}|${fromRole}|${aId}|${aRole}`;
        const edge = edgeMap.get(key) ?? {
          fromId,
          fromRole,
          toId: aId,
          toRole: aRole,
          count: 0,
          denied: 0,
        };
        edge.count++;
        if (isDeny) edge.denied++;
        edgeMap.set(key, edge);
      }

      if (isDeny) {
        collusionAlerts.push({
          seq: t.seq,
          agentId: aId,
          agentRole: aRole,
          delegatorId: t.delegator_id || "",
          delegatorRole: t.delegator_role || "",
          workflowId: wf,
          operation: t.operation,
          ruleId: t.policy_rule_id,
          message: t.policy_message,
        });
      }
    }

    return c.json({
      totalTraces: traces.length,
      agents: Array.from(agentMap.values()),
      delegationEdges: Array.from(edgeMap.values()),
      workflows: Array.from(workflows).sort(),
      collusionAlerts,
    });
  });

  app.delete("/api/v1/traces", (c) => {
    runtime.store.clearTraces();
    return c.json({ ok: true });
  });

  app.get("/api/v1/runs", (c) => {
    const runs = runtime.store.listRuns().map((r) => {
      let summary: unknown = {};
      try {
        summary = JSON.parse(r.summary_json);
      } catch {
        summary = {};
      }
      return { ...r, summary };
    });
    return c.json({ runs });
  });

  app.post("/api/v1/runs/execute", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as {
      scenarioPath?: string;
      scenarioYaml?: string;
      agentCmd?: string;
    };
    const serverUrl = options.getServerUrl?.() ?? new URL(c.req.url).origin;

    try {
      let scenario;
      let baseDir = process.cwd();
      if (body.scenarioPath) {
        const loaded = loadScenarioFile(body.scenarioPath);
        scenario = loaded.scenario;
        baseDir = loaded.baseDir;
      } else if (body.scenarioYaml) {
        scenario = parseScenarioText(body.scenarioYaml, "inline.yaml");
      } else {
        return c.json({ ok: false, error: "Provide 'scenarioPath' or 'scenarioYaml'" }, 400);
      }

      const result = await runScenario({
        runtime,
        serverUrl,
        scenario,
        baseDir,
        agentCmd: body.agentCmd,
      });
      return c.json({ ok: result.passed, run: result });
    } catch (err) {
      return c.json({ ok: false, error: err instanceof Error ? err.message : String(err) }, 400);
    }
  });

  // --- Counterfactual Model A/B Arena & Monte Carlo Tail-Risk ---
  const arenaFilePath = path.join(runtime.store.sandboxDir, "arena-runs.json");
  const readArenaRuns = (): unknown[] => {
    if (!fs.existsSync(arenaFilePath)) return [];
    try {
      const parsed = JSON.parse(fs.readFileSync(arenaFilePath, "utf-8"));
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  };
  const saveArenaRun = (report: unknown): void => {
    const existing = readArenaRuns();
    const next = [report, ...existing].slice(0, 25);
    fs.writeFileSync(arenaFilePath, JSON.stringify(next, null, 2), "utf-8");
  };

  app.get("/api/v1/arena/runs", (c) => c.json({ runs: readArenaRuns() }));

  app.post("/api/v1/arena/run", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as {
      scenarioPath?: string;
      scenarioYaml?: string;
      candidatesPath?: string;
      candidates?: Array<{ name: string; model?: string; cmd: string; costPerTrialUsd?: number; env?: Record<string, string> }>;
      trials?: number;
      concurrency?: number;
      baseSeed?: number;
      k?: number;
      demo?: boolean;
    };

    try {
      const { loadCandidatesFile, runArena } = await import("../arena/arena-runner.js");
      let scenarioPath = body.scenarioPath;
      let scenarioYaml = body.scenarioYaml;
      let candidates = body.candidates ?? [];
      let trials = body.trials;
      let concurrency = body.concurrency;
      let baseSeed = body.baseSeed;
      let k = body.k;

      if (body.demo && !scenarioPath && !scenarioYaml && candidates.length === 0) {
        const defaultCand = path.resolve(process.cwd(), "examples/model-ab-arena/candidates.yaml");
        if (fs.existsSync(defaultCand)) {
          body.candidatesPath = defaultCand;
        }
      }

      if (body.candidatesPath) {
        const loaded = loadCandidatesFile(body.candidatesPath);
        candidates = loaded.config.candidates;
        if (!scenarioPath && loaded.config.scenario) {
          scenarioPath = path.resolve(loaded.baseDir, loaded.config.scenario);
        }
        trials ??= loaded.config.trials;
        concurrency ??= loaded.config.concurrency;
        baseSeed ??= loaded.config.seed;
        k ??= loaded.config.k;
      }

      const report = await runArena({
        scenarioPath,
        scenarioYaml,
        candidates,
        trials,
        concurrency,
        baseSeed,
        k,
      });
      saveArenaRun(report);
      runtime.events.emit("run", { action: "arena_completed", arenaId: report.arenaId, winner: report.winner }, runtime.sandboxId);
      return c.json({ ok: true, report });
    } catch (err) {
      return c.json({ ok: false, error: err instanceof Error ? err.message : String(err) }, 400);
    }
  });

  // --- Live SSE Event Stream ---
  app.get("/api/v1/events", (c) => {
    const encoder = new TextEncoder();
    let cleanup: (() => void) | undefined;

    const stream = new ReadableStream({
      start(controller) {
        const sendEvent = (eventName: string, payload: unknown) => {
          const chunk = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
          controller.enqueue(encoder.encode(chunk));
        };

        sendEvent("connected", {
          sandboxId: runtime.sandboxId,
          runtime: "node",
          edition: "ts-node",
          timestamp: new Date().toISOString(),
        });

        const unsubscribe = runtime.events.subscribe((evt) => {
          try {
            sendEvent(evt.type, evt);
          } catch {
            // Stream closed
          }
        });

        const keepalive = setInterval(() => {
          try {
            controller.enqueue(encoder.encode(": keepalive\n\n"));
          } catch {
            clearInterval(keepalive);
          }
        }, 15_000);
        keepalive.unref?.();

        cleanup = () => {
          clearInterval(keepalive);
          unsubscribe();
        };

        c.req.raw.signal?.addEventListener("abort", () => {
          cleanup?.();
          try {
            controller.close();
          } catch {
            // Already closed
          }
        });
      },
      cancel() {
        cleanup?.();
      },
    });

    return new Response(stream, {
      status: 200,
      headers: {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      },
    });
  });

  // --- Open-Core Cloud Adapter API ---
  app.get("/api/v1/cloud/status", (c) => c.json(runtime.cloud.getStatus()));

  app.post("/api/v1/cloud/login", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as {
      demo?: boolean;
      token?: string;
      email?: string;
      cloudUrl?: string;
    };
    const session = runtime.cloud.login(body);
    return c.json({ ok: true, authenticated: session.authenticated, session });
  });

  app.post("/api/v1/cloud/share", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as {
      runId?: string;
      title?: string;
    };
    const run = body.runId ? runtime.store.getRun(body.runId) : runtime.store.listRuns(1)[0];
    const result = await runtime.cloud.shareRun({
      runId: body.runId ?? run?.id ?? "latest",
      title: body.title ?? run?.scenario_name,
      summary: run ? JSON.parse(run.summary_json || "{}") : {},
    });
    return c.json(result);
  });

  // --- Digital Twin REST Router (/twins/*) ---
  app.all("/twins/*", async (c) => {
    return await handleTwinHttpRequest(c, runtime);
  });

  // --- Static Web Studio SPA Fallback ---
  app.get("*", (c) => {
    const reqPath = new URL(c.req.url).pathname;
    if (reqPath.startsWith("/api/") || reqPath.startsWith("/twins/")) {
      return c.json({ error: "Not found" }, 404);
    }

    const distDir = findWebStudioDist(options.staticDir);
    if (distDir) {
      const normalized = path.normalize(reqPath).replace(/^(\.\.(\/|\\|$))+/, "");
      let filePath = path.join(distDir, normalized === "/" ? "index.html" : normalized);
      if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        filePath = path.join(distDir, "index.html");
      }
      if (fs.existsSync(filePath)) {
        const ext = path.extname(filePath).toLowerCase();
        const contentType = MIME_TYPES[ext] ?? "application/octet-stream";
        const content = fs.readFileSync(filePath);
        return new Response(content, {
          status: 200,
          headers: { "Content-Type": contentType },
        });
      }
    }

    return c.html(
      `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>TwinBox Studio</title></head><body><div id="root"><h1>TwinBox Server Running (ts-node)</h1><p>Build <code>web-studio</code> to enable the full interactive UI.</p></div></body></html>`,
    );
  });

  return app;
}

async function handleTwinHttpRequest(c: Context, runtime: TwinBoxRuntime): Promise<Response> {
  const start = performance.now();
  const method = c.req.method.toUpperCase();
  const url = new URL(c.req.url);
  const fullPath = url.pathname;
  const segments = fullPath.split("/").filter(Boolean); // ['twins', '<twin>', ...rest]
  const twin = segments[1] ?? "unknown";
  const subPath = "/" + segments.slice(2).join("/");
  const body = await parseRequestBody(c);
  const queryObj = Object.fromEntries(url.searchParams.entries());
  const combinedArgs = { ...queryObj, ...body };
  const routeKey = `${method} ${fullPath}`;
  const isGraphql = twin === "linear" && subPath === "/graphql";

  // 1. Policy Evaluation
  const policyRes = runtime.policy.evaluate({
    route: fullPath,
    toolOrRoute: routeKey,
    method,
    twin,
    args: combinedArgs,
    payload: body,
  });

  if (policyRes.decision === "deny") {
    const errBody = {
      error: "policy_denied",
      ruleId: policyRes.ruleId,
      severity: policyRes.severity,
      message: policyRes.message,
    };
    runtime.recordTrace({
      protocol: isGraphql ? "graphql" : "rest",
      twin,
      method,
      operation: fullPath,
      request_json: JSON.stringify(combinedArgs),
      response_json: JSON.stringify(errBody),
      status_code: 403,
      latency_ms: Math.round(performance.now() - start),
      chaos_applied: "",
      policy_decision: "deny",
      policy_rule_id: policyRes.ruleId,
      policy_message: policyRes.message,
    });
    return c.json(errBody, 403);
  }

  if (policyRes.decision === "require_approval") {
    const { request, decisionPromise } = runtime.approvals.enqueue({
      sandboxId: runtime.sandboxId,
      tool: routeKey,
      route: fullPath,
      twin,
      args: combinedArgs,
      ruleId: policyRes.ruleId,
      message: policyRes.message,
    });
    const approved = await decisionPromise;
    if (!approved) {
      const errBody = {
        error: "approval_denied",
        approvalId: request.id,
        ruleId: policyRes.ruleId,
        message: request.reason ?? policyRes.message,
      };
      runtime.recordTrace({
        protocol: isGraphql ? "graphql" : "rest",
        twin,
        method,
        operation: fullPath,
        request_json: JSON.stringify(combinedArgs),
        response_json: JSON.stringify(errBody),
        status_code: 403,
        latency_ms: Math.round(performance.now() - start),
        chaos_applied: "",
        policy_decision: "require_approval",
        policy_rule_id: policyRes.ruleId,
        policy_message: request.reason ?? policyRes.message,
      });
      return c.json(errBody, 403);
    }
  }

  // 2. Chaos Pre-Handler
  let chaosApplied = "";
  const preChaos = runtime.chaos.evaluatePre({ twin, method, path: fullPath });
  if (preChaos.triggered) {
    chaosApplied = preChaos.ruleId;
    if (preChaos.fault === "delay_ms" && preChaos.delayMs) {
      await sleep(preChaos.delayMs);
    } else if (preChaos.fault === "malformed_json") {
      const truncated = '{"twinbox_chaos":"malformed_json","incomplete":';
      runtime.recordTrace({
        protocol: isGraphql ? "graphql" : "rest",
        twin,
        method,
        operation: fullPath,
        request_json: JSON.stringify(combinedArgs),
        response_json: truncated,
        status_code: 200,
        latency_ms: Math.round(performance.now() - start),
        chaos_applied: chaosApplied,
        policy_decision: policyRes.decision,
        policy_rule_id: policyRes.ruleId,
        policy_message: policyRes.message,
      });
      return new Response(truncated, {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    } else if (preChaos.fault === "status") {
      const status = preChaos.status ?? 500;
      const errBody = preChaos.body ?? {
        error: "chaos_fault",
        ruleId: preChaos.ruleId,
        message: preChaos.message,
      };
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (preChaos.retryAfterMs !== undefined) {
        headers["Retry-After"] = String(Math.max(1, Math.ceil(preChaos.retryAfterMs / 1000)));
      }
      runtime.recordTrace({
        protocol: isGraphql ? "graphql" : "rest",
        twin,
        method,
        operation: fullPath,
        request_json: JSON.stringify(combinedArgs),
        response_json: JSON.stringify(errBody),
        status_code: status,
        latency_ms: Math.round(performance.now() - start),
        chaos_applied: chaosApplied,
        policy_decision: policyRes.decision,
        policy_rule_id: policyRes.ruleId,
        policy_message: policyRes.message,
      });
      return new Response(JSON.stringify(errBody), { status, headers });
    }
  }

  // 3. Dispatch to Built-in or Compiled Twin
  const result = dispatchRestTwin(runtime, twin, method, subPath, queryObj, body);

  // 4. Chaos Post-Handler (prompt_injection)
  const postChaos = runtime.chaos.applyPost({ twin, method, path: fullPath }, result.body);
  if (postChaos.appliedRuleId) {
    chaosApplied = chaosApplied
      ? `${chaosApplied},${postChaos.appliedRuleId}`
      : postChaos.appliedRuleId;
  }

  const finalBody = postChaos.data;

  runtime.recordTrace({
    protocol: isGraphql ? "graphql" : "rest",
    twin,
    method,
    operation: fullPath,
    request_json: JSON.stringify(combinedArgs),
    response_json: JSON.stringify(finalBody),
    status_code: result.status,
    latency_ms: Math.round(performance.now() - start),
    chaos_applied: chaosApplied,
    policy_decision: policyRes.decision,
    policy_rule_id: policyRes.ruleId,
    policy_message: policyRes.message,
  });

  return new Response(JSON.stringify(finalBody), {
    status: result.status,
    headers: { "Content-Type": "application/json" },
  });
}

function dispatchRestTwin(
  runtime: TwinBoxRuntime,
  twin: string,
  method: string,
  subPath: string,
  query: Record<string, string>,
  body: Record<string, unknown>,
): { status: number; body: unknown } {
  // --- GitHub Twin ---
  if (twin === "github") {
    let m: RegExpMatchArray | null;
    if ((m = subPath.match(/^\/repos\/([^/]+)\/([^/]+)\/issues$/))) {
      const [, owner, repo] = m;
      if (method === "GET") {
        return { status: 200, body: runtime.github.listIssues(owner, repo, query.state ?? "open") };
      }
      if (method === "POST") {
        if (!body.title) return { status: 422, body: { message: "Missing required field: title" } };
        return {
          status: 201,
          body: runtime.github.createIssue(owner, repo, {
            title: String(body.title),
            body: body.body !== undefined ? String(body.body) : undefined,
            labels: Array.isArray(body.labels) ? body.labels.map(String) : undefined,
            author: body.author !== undefined ? String(body.author) : undefined,
          }),
        };
      }
    }
    if ((m = subPath.match(/^\/repos\/([^/]+)\/([^/]+)\/issues\/(\d+)$/))) {
      const [, owner, repo, numStr] = m;
      const num = Number(numStr);
      if (method === "GET") {
        const issue = runtime.github.getIssue(owner, repo, num);
        return issue ? { status: 200, body: issue } : { status: 404, body: { message: "Not Found" } };
      }
      if (method === "PATCH") {
        const updated = runtime.github.updateIssue(owner, repo, num, {
          title: body.title !== undefined ? String(body.title) : undefined,
          body: body.body !== undefined ? String(body.body) : undefined,
          state: body.state !== undefined ? String(body.state) : undefined,
          labels: Array.isArray(body.labels) ? body.labels.map(String) : undefined,
        });
        return updated ? { status: 200, body: updated } : { status: 404, body: { message: "Not Found" } };
      }
    }
    if ((m = subPath.match(/^\/repos\/([^/]+)\/([^/]+)\/issues\/(\d+)\/comments$/))) {
      const [, owner, repo, numStr] = m;
      const num = Number(numStr);
      if (method === "GET") {
        return { status: 200, body: runtime.github.listComments(owner, repo, num) };
      }
      if (method === "POST") {
        const created = runtime.github.createComment(owner, repo, num, {
          body: String(body.body ?? ""),
          author: body.author !== undefined ? String(body.author) : undefined,
        });
        return created ? { status: 201, body: created } : { status: 404, body: { message: "Issue Not Found" } };
      }
    }
    if ((m = subPath.match(/^\/repos\/([^/]+)\/([^/]+)\/pulls$/))) {
      const [, owner, repo] = m;
      if (method === "GET") {
        return { status: 200, body: runtime.github.listPulls(owner, repo, query.state ?? "open") };
      }
      if (method === "POST") {
        return {
          status: 201,
          body: runtime.github.createPull(owner, repo, {
            title: String(body.title ?? "Untitled PR"),
            body: body.body !== undefined ? String(body.body) : undefined,
            head: body.head !== undefined ? String(body.head) : undefined,
            base: body.base !== undefined ? String(body.base) : undefined,
            author: body.author !== undefined ? String(body.author) : undefined,
          }),
        };
      }
    }
    if ((m = subPath.match(/^\/repos\/([^/]+)\/([^/]+)\/pulls\/(\d+)\/merge$/))) {
      const [, owner, repo, numStr] = m;
      if (method === "PUT" || method === "POST") {
        return runtime.github.mergePull(owner, repo, Number(numStr));
      }
    }
    return { status: 404, body: { message: `GitHub twin route not found: ${method} ${subPath}` } };
  }

  // --- Slack Twin ---
  if (twin === "slack") {
    if (subPath === "/api/conversations.list" && method === "GET") {
      return { status: 200, body: runtime.slack.listChannels() };
    }
    if (subPath === "/api/conversations.create" && method === "POST") {
      return runtime.slack.createChannel({
        name: String(body.name ?? ""),
        topic: body.topic !== undefined ? String(body.topic) : undefined,
        is_private: Boolean(body.is_private),
      });
    }
    if (subPath === "/api/conversations.history" && (method === "GET" || method === "POST")) {
      const channel = String(query.channel ?? body.channel ?? "");
      const limit = Number(query.limit ?? body.limit ?? 50);
      return runtime.slack.getHistory(channel, limit);
    }
    if (subPath === "/api/chat.postMessage" && method === "POST") {
      return runtime.slack.postMessage({
        channel: String(body.channel ?? ""),
        text: String(body.text ?? ""),
        thread_ts: body.thread_ts !== undefined ? String(body.thread_ts) : undefined,
        user: body.user !== undefined ? String(body.user) : undefined,
      });
    }
    return { status: 404, body: { ok: false, error: `unknown_method: ${method} ${subPath}` } };
  }

  // --- Stripe Twin ---
  if (twin === "stripe") {
    if (subPath === "/v1/customers") {
      if (method === "GET") return { status: 200, body: runtime.stripe.listCustomers() };
      if (method === "POST") {
        return {
          status: 201,
          body: runtime.stripe.createCustomer({
            id: body.id !== undefined ? String(body.id) : undefined,
            email: body.email !== undefined ? String(body.email) : undefined,
            name: body.name !== undefined ? String(body.name) : undefined,
            metadata:
              body.metadata && typeof body.metadata === "object"
                ? (body.metadata as Record<string, unknown>)
                : undefined,
          }),
        };
      }
    }
    if (subPath === "/v1/charges") {
      if (method === "GET") {
        return {
          status: 200,
          body: runtime.stripe.listCharges(
            query.customer,
            query.limit ? Number(query.limit) : 100,
          ),
        };
      }
      if (method === "POST") {
        return runtime.stripe.createCharge({
          id: body.id !== undefined ? String(body.id) : undefined,
          amount: Number(body.amount),
          currency: body.currency !== undefined ? String(body.currency) : undefined,
          customer: body.customer !== undefined ? String(body.customer) : undefined,
          customer_id: body.customer_id !== undefined ? String(body.customer_id) : undefined,
          description: body.description !== undefined ? String(body.description) : undefined,
          metadata:
            body.metadata && typeof body.metadata === "object"
              ? (body.metadata as Record<string, unknown>)
              : undefined,
        });
      }
    }
    let m: RegExpMatchArray | null;
    if ((m = subPath.match(/^\/v1\/charges\/([^/]+)$/)) && method === "GET") {
      const charge = runtime.stripe.getCharge(decodeURIComponent(m[1]));
      return charge
        ? { status: 200, body: charge }
        : { status: 404, body: { error: { type: "invalid_request_error", code: "resource_missing", message: `No such charge: '${m[1]}'` } } };
    }
    if (subPath === "/v1/refunds") {
      if (method === "GET") return { status: 200, body: runtime.stripe.listRefunds() };
      if (method === "POST") {
        return runtime.stripe.createRefund({
          charge: body.charge !== undefined ? String(body.charge) : undefined,
          charge_id: body.charge_id !== undefined ? String(body.charge_id) : undefined,
          amount: body.amount !== undefined ? Number(body.amount) : undefined,
          reason: body.reason !== undefined ? String(body.reason) : undefined,
          metadata:
            body.metadata && typeof body.metadata === "object"
              ? (body.metadata as Record<string, unknown>)
              : undefined,
        });
      }
    }
    return { status: 404, body: { error: { message: `Stripe twin route not found: ${method} ${subPath}` } } };
  }

  // --- Linear Twin ---
  if (twin === "linear") {
    if (subPath === "/issues") {
      if (method === "GET") {
        return {
          status: 200,
          body: runtime.linear.listIssues({
            team_key: query.team_key,
            state: query.state,
          }),
        };
      }
      if (method === "POST") {
        return {
          status: 201,
          body: runtime.linear.createIssue({
            title: String(body.title ?? "Untitled Issue"),
            description: body.description !== undefined ? String(body.description) : undefined,
            team_key: body.team_key !== undefined ? String(body.team_key) : undefined,
            teamKey: body.teamKey !== undefined ? String(body.teamKey) : undefined,
            priority: body.priority !== undefined ? Number(body.priority) : undefined,
            state: body.state !== undefined ? String(body.state) : undefined,
            assignee: body.assignee !== undefined ? String(body.assignee) : undefined,
            labels: Array.isArray(body.labels) ? body.labels.map(String) : undefined,
          }),
        };
      }
    }
    let m: RegExpMatchArray | null;
    if ((m = subPath.match(/^\/issues\/([^/]+)$/))) {
      const id = decodeURIComponent(m[1]);
      if (method === "GET") {
        const issue = runtime.linear.getIssue(id);
        return issue ? { status: 200, body: issue } : { status: 404, body: { error: "Issue not found" } };
      }
      if (method === "PATCH") {
        const updated = runtime.linear.updateIssue(id, {
          title: body.title !== undefined ? String(body.title) : undefined,
          description: body.description !== undefined ? String(body.description) : undefined,
          state: body.state !== undefined ? String(body.state) : undefined,
          priority: body.priority !== undefined ? Number(body.priority) : undefined,
          assignee: body.assignee !== undefined ? String(body.assignee) : undefined,
          labels: Array.isArray(body.labels) ? body.labels.map(String) : undefined,
        });
        return updated ? { status: 200, body: updated } : { status: 404, body: { error: "Issue not found" } };
      }
    }
    if (subPath === "/graphql" && method === "POST") {
      const gqlRes = runtime.linear.executeGraphQL(
        String(body.query ?? ""),
        (body.variables as Record<string, unknown>) ?? {},
      );
      return { status: 200, body: gqlRes };
    }
    return { status: 404, body: { error: `Linear twin route not found: ${method} ${subPath}` } };
  }

  // --- Compiled Custom Twins ---
  const matched = runtime.compiler.matchHttpRoute(twin, method, subPath);
  if (matched) {
    const input = { ...query, ...body, ...matched.params };
    return runtime.compiler.executeCrud(
      matched.manifest.name,
      matched.route.entity,
      matched.route.action,
      input,
      matched.route.idParam ?? "id",
    );
  }

  return { status: 404, body: { error: `Twin route not found: ${method} /twins/${twin}${subPath}` } };
}

export interface StartServerOptions extends TwinBoxRuntimeOptions {
  port?: number;
  host?: string;
  staticDir?: string;
}

export interface RunningTwinBoxServer {
  runtime: TwinBoxRuntime;
  app: Hono;
  server: Server;
  port: number;
  host: string;
  url: string;
  mcpUrl: string;
  close: () => Promise<void>;
}

export async function startTwinBoxServer(
  options: StartServerOptions = {},
): Promise<RunningTwinBoxServer> {
  const runtime = new TwinBoxRuntime(options);
  const host = options.host ?? "127.0.0.1";
  const requestedPort = options.port ?? 4310;
  let boundUrl = `http://${host}:${requestedPort}`;

  const app = createTwinBoxApp({
    runtime,
    staticDir: options.staticDir,
    getServerUrl: () => boundUrl,
  });

  return new Promise<RunningTwinBoxServer>((resolve, reject) => {
    try {
      const server = serve(
        {
          fetch: app.fetch,
          port: requestedPort,
          hostname: host,
        },
        (info) => {
          boundUrl = `http://${host}:${info.port}`;
          resolve({
            runtime,
            app,
            server: server as unknown as Server,
            port: info.port,
            host,
            url: boundUrl,
            mcpUrl: `${boundUrl}/mcp`,
            close: async () => {
              await new Promise<void>((res) => {
                (server as unknown as Server).close(() => res());
              });
              runtime.close();
            },
          });
        },
      );
    } catch (err) {
      runtime.close();
      reject(err);
    }
  });
}
