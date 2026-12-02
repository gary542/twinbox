import fs from "node:fs";
import crypto from "node:crypto";
import readline from "node:readline";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import type { Server } from "node:http";
import { Hono } from "hono";
import { serve } from "@hono/node-server";
import { SqliteStore } from "../storage/sqlite-store.js";
import { PolicyEngine, resolvePolicyProfile } from "../policy/policy-engine.js";
import { verifyAgentIdentityToken } from "../policy/identity.js";
import { ApprovalQueue } from "../approvals/approval-queue.js";
import { EventBus } from "../events/event-bus.js";
import { ShadowRecorder } from "../shadow/shadow-recorder.js";
import type { JsonRpcRequest, JsonRpcResponse } from "../mcp/mcp-handler.js";
import type { PolicyProfile, SwarmContext } from "../types.js";

export interface McpGuardProxyOptions {
  policyPath?: string;
  policyYaml?: string;
  profile?: PolicyProfile;
  upstream: string;
  port?: number;
  host?: string;
  stdio?: boolean;
  dataDir?: string;
  sandboxId?: string;
  studioUrl?: string;
  approvalTimeoutMs?: number;
  recordShadowPath?: string;
  shadowAllowFields?: string[];
  shadowOmitResponses?: boolean;
  shadowRetentionDays?: number;
  /** Shared HMAC-SHA256 secret to verify X-TwinBox-Identity-Token headers. */
  identitySecret?: string;
  /** When true (or when identitySecret is set), rejects unsigned/spoofed X-TwinBox-* headers. */
  requireSignedIdentity?: boolean;
  /** Optional host allowlist for HTTP upstreams (e.g. ["127.0.0.1", "mcp.internal.corp"]). */
  allowedUpstreamHosts?: string[];
  /** Optional upstream credential header injected ONLY by the guard proxy (format: "Name: Value"). */
  upstreamAuthHeader?: string;
  /** When true (or TWINBOX_OFFLINE=1), disables all outbound studio/cloud egress calls. */
  offline?: boolean;
}

export interface GuardRequestMeta {
  identityToken?: string;
  idempotencyKey?: string;
  swarm?: SwarmContext;
}

function parseAuthHeader(raw?: string): [string, string] | undefined {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return undefined;
  const idx = trimmed.indexOf(":");
  if (idx <= 0) return undefined;
  return [trimmed.slice(0, idx).trim(), trimmed.slice(idx + 1).trim()];
}

function validateUpstreamHost(upstream: string, allowlist?: string[]): void {
  if (!allowlist || allowlist.length === 0) return;
  if (!/^https?:\/\//i.test(upstream)) return;
  let parsed: URL;
  try {
    parsed = new URL(upstream);
  } catch {
    throw new Error(`Invalid upstream URL "${upstream}"`);
  }
  const host = parsed.hostname.toLowerCase();
  const allowed = allowlist.map((h) => h.trim().toLowerCase()).filter(Boolean);
  if (!allowed.includes(host)) {
    throw new Error(
      `Upstream host "${host}" is not in allowedUpstreamHosts [${allowed.join(", ")}] (egress blocked)`,
    );
  }
}

interface UpstreamTransport {
  send(request: JsonRpcRequest): Promise<{ response: JsonRpcResponse; httpStatus: number; transportError: boolean }>;
  close(): void;
}

class HttpUpstreamTransport implements UpstreamTransport {
  private readonly authHeader?: [string, string];

  constructor(
    private readonly url: string,
    upstreamAuthHeader?: string,
    private readonly allowedUpstreamHosts?: string[],
  ) {
    validateUpstreamHost(url, allowedUpstreamHosts);
    this.authHeader = parseAuthHeader(upstreamAuthHeader);
  }

  async send(request: JsonRpcRequest): Promise<{ response: JsonRpcResponse; httpStatus: number; transportError: boolean }> {
    validateUpstreamHost(this.url, this.allowedUpstreamHosts);
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (this.authHeader) {
      headers[this.authHeader[0]] = this.authHeader[1];
    }
    try {
      const res = await fetch(this.url, {
        method: "POST",
        headers,
        body: JSON.stringify(request),
      });
      const text = await res.text();
      try {
        return {
          response: JSON.parse(text) as JsonRpcResponse,
          httpStatus: res.status,
          transportError: res.status >= 500,
        };
      } catch {
        return {
          response: {
            jsonrpc: "2.0",
            id: request.id ?? null,
            error: {
              code: -32603,
              message: `Upstream returned non-JSON response (HTTP ${res.status}): ${text.slice(0, 200)}`,
            },
          },
          httpStatus: res.status,
          transportError: true,
        };
      }
    } catch (err) {
      return {
        response: {
          jsonrpc: "2.0",
          id: request.id ?? null,
          error: {
            code: -32603,
            message: `Upstream HTTP error: ${err instanceof Error ? err.message : String(err)}`,
          },
        },
        httpStatus: 502,
        transportError: true,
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

  async send(request: JsonRpcRequest): Promise<{ response: JsonRpcResponse; httpStatus: number; transportError: boolean }> {
    const key = String(request.id ?? "");
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(key);
        resolve({
          response: {
            jsonrpc: "2.0",
            id: request.id ?? null,
            error: { code: -32603, message: "Upstream stdio MCP process timed out" },
          },
          httpStatus: 504,
          transportError: true,
        });
      }, 15_000);
      timer.unref?.();

      this.pending.set(key, (res) => {
        clearTimeout(timer);
        resolve({ response: res, httpStatus: res.error ? 500 : 200, transportError: false });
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
  public readonly profile: PolicyProfile;
  public readonly offline: boolean;
  private readonly upstream: UpstreamTransport;
  private readonly studioUrl?: string;
  private readonly approvalTimeoutMs: number;
  private readonly shadowRecorder?: ShadowRecorder;
  private readonly identitySecret: string;
  private readonly requireSignedIdentity: boolean;
  private httpServer?: Server;
  public port = 0;

  constructor(private readonly options: McpGuardProxyOptions) {
    this.profile = resolvePolicyProfile(options.profile);
    this.offline = Boolean(options.offline || process.env.TWINBOX_OFFLINE === "1" || process.env.TWINBOX_OFFLINE === "true");
    this.identitySecret = (options.identitySecret ?? process.env.TWINBOX_IDENTITY_SECRET ?? "").trim();
    this.requireSignedIdentity = Boolean(options.requireSignedIdentity || this.identitySecret.length > 0);
    const upstreamAuth = options.upstreamAuthHeader ?? process.env.TWINBOX_UPSTREAM_AUTH_HEADER;

    // Validate upstream egress allowlist upfront before opening store or binding ports
    validateUpstreamHost(options.upstream, options.allowedUpstreamHosts);

    this.store = new SqliteStore(options.dataDir ?? ".twinbox", options.sandboxId ?? "default");
    this.events = new EventBus();
    this.approvals = new ApprovalQueue(this.events);
    this.studioUrl = this.offline ? undefined : options.studioUrl;
    this.approvalTimeoutMs = options.approvalTimeoutMs ?? 15_000;
    if (options.recordShadowPath) {
      this.shadowRecorder = new ShadowRecorder(options.recordShadowPath, {
        allowFields: options.shadowAllowFields,
        omitResponses: options.shadowOmitResponses,
        retentionDays: options.shadowRetentionDays,
      });
    }

    const engineOpts = { profile: this.profile, budgetStore: this.store };
    try {
      if (options.policyYaml !== undefined) {
        this.policy = new PolicyEngine(options.policyYaml, engineOpts);
      } else if (options.policyPath) {
        if (!fs.existsSync(options.policyPath)) {
          throw new Error(`Policy file not found: ${options.policyPath}`);
        }
        const content = fs.readFileSync(options.policyPath, "utf-8");
        this.policy = new PolicyEngine(content, engineOpts);
      } else {
        if (this.profile === "production") {
          throw new Error(
            "TwinBox guard in production profile requires an explicit --policy file or policyYaml (fail-closed)",
          );
        }
        const persisted = this.store.loadPolicyYaml();
        this.policy = new PolicyEngine(persisted ?? undefined, engineOpts);
      }
    } catch (err) {
      this.store.close();
      throw err;
    }

    if (/^https?:\/\//i.test(options.upstream)) {
      this.upstream = new HttpUpstreamTransport(
        options.upstream,
        upstreamAuth,
        options.allowedUpstreamHosts,
      );
    } else {
      this.upstream = new StdioUpstreamTransport(options.upstream);
    }
  }

  public async handleJsonRpc(
    rpc: JsonRpcRequest,
    meta?: GuardRequestMeta,
  ): Promise<JsonRpcResponse> {
    const id = rpc.id ?? null;
    if (!rpc || typeof rpc !== "object" || rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string") {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
      };
    }

    // Authenticate agent identity BEFORE non-tools/call or tools/call when signed identity is required
    let verifiedSwarm: SwarmContext = meta?.swarm ?? {};
    if (this.requireSignedIdentity) {
      const idRes = verifyAgentIdentityToken(meta?.identityToken, this.identitySecret);
      if (!idRes.valid || !idRes.claims) {
        const errObj = {
          code: -32001,
          message: `Guardrail identity authentication failed: ${idRes.reason ?? "invalid identity token"}`,
          data: {
            ruleId: "identity_auth_failed",
            severity: "critical",
            decision: "deny",
          },
        };
        const toolName =
          rpc.method === "tools/call" && typeof rpc.params?.name === "string"
            ? rpc.params.name
            : rpc.method;
        this.recordGuardTrace(
          toolName,
          (rpc.params?.arguments as Record<string, unknown>) ?? {},
          errObj,
          401,
          performance.now(),
          "deny",
          "identity_auth_failed",
          errObj.message,
          {},
        );
        return { jsonrpc: "2.0", id, error: errObj };
      }
      // Strictly replace any spoofable plaintext headers with cryptographically signed claims
      verifiedSwarm = {
        agentId: idRes.claims.agentId,
        agentRole: idRes.claims.agentRole,
        delegatorId: idRes.claims.delegatorId,
        delegatorRole: idRes.claims.delegatorRole,
        delegationDepth: idRes.claims.delegationDepth,
        workflowId: idRes.claims.workflowId,
      };
    }

    if (rpc.method !== "tools/call") {
      const out = await this.upstream.send(rpc);
      return out.response;
    }

    const start = performance.now();
    const params = rpc.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const args =
      params.arguments && typeof params.arguments === "object"
        ? (params.arguments as Record<string, unknown>)
        : {};
    const requestId =
      (meta?.idempotencyKey ?? "").trim() || `grd_${crypto.randomBytes(8).toString("hex")}`;

    const evalRes = this.policy.evaluate({
      tool: toolName,
      toolOrRoute: toolName,
      method: "tools/call",
      twin: "guard",
      args,
      payload: args,
      requestId,
      agentId: verifiedSwarm.agentId,
      agentRole: verifiedSwarm.agentRole,
      delegatorId: verifiedSwarm.delegatorId,
      delegatorRole: verifiedSwarm.delegatorRole,
      delegationDepth: verifiedSwarm.delegationDepth,
      workflowId: verifiedSwarm.workflowId,
    });

    if (evalRes.decision === "deny") {
      const errObj = {
        code: -32001,
        message: `Guardrail policy denied (${evalRes.ruleId}): ${evalRes.message}`,
        data: {
          ruleId: evalRes.ruleId,
          severity: evalRes.severity,
          decision: "deny",
          ...(evalRes.budget ? { budget: evalRes.budget } : {}),
        },
      };
      this.recordGuardTrace(
        toolName,
        args,
        errObj,
        403,
        start,
        "deny",
        evalRes.ruleId,
        evalRes.message,
        verifiedSwarm,
      );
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
          verifiedSwarm,
        );
        return { jsonrpc: "2.0", id, error: errObj };
      }
    }

    // Forward allowed call upstream
    const upstreamOut = await this.upstream.send(rpc);
    const upstreamRes = upstreamOut.response;
    const failed = upstreamOut.transportError || upstreamOut.httpStatus >= 500 || Boolean(upstreamRes.error);
    if (failed && this.policy.shouldReleaseBudgetOnUpstreamError(toolName)) {
      this.policy.rollbackBudgetRequest(requestId);
    }

    const status = upstreamOut.transportError
      ? upstreamOut.httpStatus
      : upstreamRes.error
        ? 500
        : 200;
    this.recordGuardTrace(
      toolName,
      args,
      upstreamRes,
      status,
      start,
      evalRes.decision,
      evalRes.ruleId,
      evalRes.message,
      verifiedSwarm,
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
    swarm: SwarmContext,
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
      agent_id: swarm.agentId || "default",
      agent_role: swarm.agentRole || "",
      delegator_id: swarm.delegatorId || "",
      delegator_role: swarm.delegatorRole || "",
      workflow_id: swarm.workflowId || "default",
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

    if (this.studioUrl && !this.offline) {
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
        profile: this.profile,
        offline: this.offline,
        signedIdentityRequired: this.requireSignedIdentity,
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
      const depthRaw = c.req.header("x-twinbox-delegation-depth");
      const meta: GuardRequestMeta = {
        identityToken: c.req.header("x-twinbox-identity-token") || c.req.header("authorization"),
        idempotencyKey: c.req.header("x-twinbox-idempotency-key"),
        swarm: {
          agentId: c.req.header("x-twinbox-agent-id") || undefined,
          agentRole: c.req.header("x-twinbox-agent-role") || undefined,
          delegatorId: c.req.header("x-twinbox-delegator-id") || undefined,
          delegatorRole: c.req.header("x-twinbox-delegator-role") || undefined,
          delegationDepth: depthRaw ? Number(depthRaw) : undefined,
          workflowId: c.req.header("x-twinbox-workflow-id") || undefined,
        },
      };
      const res = await this.handleJsonRpc(rpc, meta);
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
