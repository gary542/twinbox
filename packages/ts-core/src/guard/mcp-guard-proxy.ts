import fs from "node:fs";
import readline from "node:readline";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import type { Server } from "node:http";
import { Hono } from "hono";
import { serve } from "@hono/node-server";
import { SqliteStore } from "../storage/sqlite-store.js";
import { PolicyEngine } from "../policy/policy-engine.js";
import { ApprovalQueue } from "../approvals/approval-queue.js";
import { EventBus } from "../events/event-bus.js";
import { ShadowRecorder } from "../shadow/shadow-recorder.js";
import type { JsonRpcRequest, JsonRpcResponse } from "../mcp/mcp-handler.js";

export interface McpGuardProxyOptions {
  policyPath?: string;
  policyYaml?: string;
  upstream: string;
  port?: number;
  host?: string;
  stdio?: boolean;
  dataDir?: string;
  sandboxId?: string;
  studioUrl?: string;
  approvalTimeoutMs?: number;
  recordShadowPath?: string;
}

interface UpstreamTransport {
  send(request: JsonRpcRequest): Promise<JsonRpcResponse>;
  close(): void;
}

class HttpUpstreamTransport implements UpstreamTransport {
  constructor(private readonly url: string) {}

  async send(request: JsonRpcRequest): Promise<JsonRpcResponse> {
    const res = await fetch(this.url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(request),
    });
    const text = await res.text();
    try {
      return JSON.parse(text) as JsonRpcResponse;
    } catch {
      return {
        jsonrpc: "2.0",
        id: request.id ?? null,
        error: {
          code: -32603,
          message: `Upstream returned non-JSON response (HTTP ${res.status}): ${text.slice(0, 200)}`,
        },
      };
    }
  }

  close(): void {
    // No persistent connection
  }
}

class StdioUpstreamTransport implements UpstreamTransport {
  private child: ChildProcessWithoutNullStreams;
  private pending = new Map<string, (res: JsonRpcResponse) => void>();

  constructor(command: string) {
    this.child = spawn(command, { shell: true, stdio: ["pipe", "pipe", "pipe"] });
    const rl = readline.createInterface({ input: this.child.stdout });
    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      try {
        const msg = JSON.parse(trimmed) as JsonRpcResponse;
        const key = String(msg.id ?? "");
        const resolver = this.pending.get(key);
        if (resolver) {
          this.pending.delete(key);
          resolver(msg);
        }
      } catch {
        // Ignore non-JSON log lines from upstream child
      }
    });
  }

  async send(request: JsonRpcRequest): Promise<JsonRpcResponse> {
    const key = String(request.id ?? "");
    return new Promise<JsonRpcResponse>((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(key);
        resolve({
          jsonrpc: "2.0",
          id: request.id ?? null,
          error: { code: -32603, message: "Upstream stdio MCP process timed out" },
        });
      }, 15_000);
      timer.unref?.();

      this.pending.set(key, (res) => {
        clearTimeout(timer);
        resolve(res);
      });
      this.child.stdin.write(`${JSON.stringify(request)}\n`);
    });
  }

  close(): void {
    try {
      this.child.kill();
    } catch {
      // Already exited
    }
  }
}

export class McpGuardProxy {
  public readonly store: SqliteStore;
  public readonly policy: PolicyEngine;
  public readonly events: EventBus;
  public readonly approvals: ApprovalQueue;
  private readonly upstream: UpstreamTransport;
  private readonly studioUrl?: string;
  private readonly approvalTimeoutMs: number;
  private readonly shadowRecorder?: ShadowRecorder;
  private httpServer?: Server;
  public port = 0;

  constructor(private readonly options: McpGuardProxyOptions) {
    this.store = new SqliteStore(options.dataDir ?? ".twinbox", options.sandboxId ?? "default");
    this.events = new EventBus();
    this.approvals = new ApprovalQueue(this.events);
    this.studioUrl = options.studioUrl;
    this.approvalTimeoutMs = options.approvalTimeoutMs ?? 15_000;
    if (options.recordShadowPath) {
      this.shadowRecorder = new ShadowRecorder(options.recordShadowPath);
    }

    if (options.policyYaml) {
      this.policy = new PolicyEngine(options.policyYaml);
    } else if (options.policyPath) {
      const content = fs.readFileSync(options.policyPath, "utf-8");
      this.policy = new PolicyEngine(content);
    } else {
      const persisted = this.store.loadPolicyYaml();
      this.policy = new PolicyEngine(persisted ?? undefined);
    }

    if (/^https?:\/\//i.test(options.upstream)) {
      this.upstream = new HttpUpstreamTransport(options.upstream);
    } else {
      this.upstream = new StdioUpstreamTransport(options.upstream);
    }
  }

  public async handleJsonRpc(rpc: JsonRpcRequest): Promise<JsonRpcResponse> {
    const id = rpc.id ?? null;
    if (!rpc || typeof rpc !== "object" || rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string") {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
      };
    }

    if (rpc.method !== "tools/call") {
      return await this.upstream.send(rpc);
    }

    const start = performance.now();
    const params = rpc.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const args =
      params.arguments && typeof params.arguments === "object"
        ? (params.arguments as Record<string, unknown>)
        : {};

    const evalRes = this.policy.evaluate({
      tool: toolName,
      toolOrRoute: toolName,
      method: "tools/call",
      twin: "guard",
      args,
      payload: args,
    });

    if (evalRes.decision === "deny") {
      const errObj = {
        code: -32001,
        message: `Guardrail policy denied (${evalRes.ruleId}): ${evalRes.message}`,
        data: {
          ruleId: evalRes.ruleId,
          severity: evalRes.severity,
          decision: "deny",
        },
      };
      this.recordGuardTrace(toolName, args, errObj, 403, start, "deny", evalRes.ruleId, evalRes.message);
      return { jsonrpc: "2.0", id, error: errObj };
    }

    if (evalRes.decision === "require_approval") {
      const { request, decisionPromise } = this.approvals.enqueue({
        sandboxId: this.store.sandboxId,
        tool: toolName,
        twin: "guard",
        args,
        ruleId: evalRes.ruleId,
        message: evalRes.message,
        timeoutMs: this.approvalTimeoutMs,
      });
      const approved = await decisionPromise;
      if (!approved) {
        const errObj = {
          code: -32002,
          message: `Guardrail approval denied or timed out (${evalRes.ruleId}): ${request.reason ?? evalRes.message}`,
          data: { approvalId: request.id, ruleId: evalRes.ruleId, status: request.status },
        };
        this.recordGuardTrace(
          toolName,
          args,
          errObj,
          403,
          start,
          "require_approval",
          evalRes.ruleId,
          request.reason ?? evalRes.message,
        );
        return { jsonrpc: "2.0", id, error: errObj };
      }
    }

    // Forward allowed call upstream
    const upstreamRes = await this.upstream.send(rpc);
    const status = upstreamRes.error ? 500 : 200;
    this.recordGuardTrace(
      toolName,
      args,
      upstreamRes,
      status,
      start,
      evalRes.decision,
      evalRes.ruleId,
      evalRes.message,
    );
    return upstreamRes;
  }

  private recordGuardTrace(
    toolName: string,
    args: Record<string, unknown>,
    response: unknown,
    statusCode: number,
    startTime: number,
    decision: string,
    ruleId: string,
    message: string,
  ): void {
    const trace = this.store.insertTrace({
      run_id: "",
      timestamp_ms: Date.now(),
      protocol: "mcp",
      twin: "guard",
      method: "tools/call",
      operation: toolName,
      request_json: JSON.stringify(args),
      response_json: JSON.stringify(response),
      status_code: statusCode,
      latency_ms: Math.round(performance.now() - startTime),
      chaos_applied: "",
      policy_decision: decision,
      policy_rule_id: ruleId,
      policy_message: message,
    });
    if (this.shadowRecorder) {
      this.shadowRecorder.record({
        tool: toolName,
        arguments: args,
        response,
        statusCode,
        policyDecision: decision,
        policyRuleId: ruleId,
      });
    }
    this.events.emit("trace", trace, this.store.sandboxId);

    if (this.studioUrl) {
      // Best-effort non-blocking notification if Studio URL configured
      void fetch(`${this.studioUrl.replace(/\/+$/, "")}/api/v1/health`).catch(() => {});
    }
  }

  public createHttpApp(): Hono {
    const app = new Hono();

    app.get("/api/v1/health", (c) =>
      c.json({
        ok: true,
        runtime: "node",
        version: "0.1.0",
        edition: "ts-node",
        mode: "guard-proxy",
        sandboxId: this.store.sandboxId,
      }),
    );

    app.get("/api/v1/policies", (c) => c.json(this.policy.getConfig()));

    app.get("/api/v1/traces", (c) => {
      const limit = Number(c.req.query("limit") ?? 200);
      return c.json({ traces: this.store.listTraces({ limit }) });
    });

    app.get("/api/v1/approvals", (c) => c.json({ approvals: this.approvals.list() }));

    app.post("/api/v1/approvals/:id/resolve", async (c) => {
      const id = c.req.param("id");
      const body = (await c.req.json().catch(() => ({}))) as {
        decision?: "approve" | "deny";
        approved?: boolean;
        reason?: string;
      };
      const decision =
        body.decision ?? (body.approved === true ? "approve" : "deny");
      const resolved = this.approvals.resolve(id, decision, body.reason);
      if (!resolved) {
        return c.json({ ok: false, error: "Approval request not found" }, 404);
      }
      return c.json({ ok: true, approval: resolved });
    });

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
      const res = await this.handleJsonRpc(rpc);
      return c.json(res, 200);
    });

    return app;
  }

  public async startHttp(): Promise<{ port: number; url: string }> {
    const app = this.createHttpApp();
    const port = this.options.port ?? 4320;
    const hostname = this.options.host ?? "127.0.0.1";

    return new Promise((resolve) => {
      this.httpServer = serve(
        {
          fetch: app.fetch,
          port,
          hostname,
        },
        (info) => {
          this.port = info.port;
          resolve({ port: info.port, url: `http://${hostname}:${info.port}` });
        },
      ) as unknown as Server;
    });
  }

  public startStdio(): void {
    const rl = readline.createInterface({
      input: process.stdin,
      terminal: false,
    });
    rl.on("line", async (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let rpc: JsonRpcRequest;
      try {
        rpc = JSON.parse(trimmed) as JsonRpcRequest;
      } catch {
        process.stdout.write(
          `${JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error: invalid JSON" },
          })}\n`,
        );
        return;
      }
      const res = await this.handleJsonRpc(rpc);
      process.stdout.write(`${JSON.stringify(res)}\n`);
    });
  }

  public async close(): Promise<void> {
    this.upstream.close();
    if (this.httpServer) {
      await new Promise<void>((resolve) => {
        this.httpServer?.close(() => resolve());
      });
    }
    this.store.close();
  }
}
