import fs from "node:fs";
import crypto from "node:crypto";
import readline from "node:readline";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import type { Server } from "node:http";
import { Hono, type Context } from "hono";
import { serve } from "@hono/node-server";
import { SqliteStore } from "../storage/sqlite-store.js";
import { PolicyEngine, resolvePolicyProfile } from "../policy/policy-engine.js";
import { verifyAgentIdentityToken } from "../policy/identity.js";
import { ApprovalQueue } from "../approvals/approval-queue.js";
import { EventBus } from "../events/event-bus.js";
import {
  PrivacyScrubber,
  ShadowRecorder,
  type PurgeShadowResult,
} from "../shadow/shadow-recorder.js";
import type { JsonRpcRequest, JsonRpcResponse } from "../mcp/mcp-handler.js";
import type {
  ApprovalSummary,
  PolicyProfile,
  RetentionCheckpoint,
  SwarmContext,
} from "../types.js";

const DEFAULT_PROD_MCP_METHODS = [
  "initialize",
  "notifications/initialized",
  "ping",
  "tools/list",
  "tools/call",
];

const POLICY_GATED_MCP_METHODS = new Set([
  "resources/read",
  "resources/list",
  "resources/templates/list",
  "prompts/get",
  "prompts/list",
]);

const MINIMAL_CHILD_ENV_KEYS = ["PATH", "HOME", "TMPDIR", "LANG", "TZ", "NODE_ENV"];

export type PrivacyProfile = "standard" | "strict";

export interface McpGuardProxyOptions {
  policyPath?: string;
  policyYaml?: string;
  profile?: PolicyProfile;
  /** Strict privacy profile prohibits raw traces, omits responses by default, and requires schema allowlists (TB-13). */
  privacyProfile?: PrivacyProfile;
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
  /** Scrub primary SQLite traces, SSE events, and approval args (mandatory in production & strict privacy). */
  scrubTraces?: boolean;
  /** Trace retention days for verifiable SQLite trace purges (default: 7). */
  traceRetentionDays?: number;
  /** Shared HMAC-SHA256 secret (>= 16 chars) or comma-separated key ring for verifying X-TwinBox-Identity-Token. */
  identitySecret?: string;
  /** Optional explicit array of rotated HMAC signing secrets (supports zero-downtime key rotation, TB-14). */
  identitySecrets?: string[];
  /** When true (forced true in production), rejects unsigned/spoofed X-TwinBox-* headers. */
  requireSignedIdentity?: boolean;
  /** When true, consumes every token jti once in SQLite across instances to block bearer replay (TB-14). */
  requireSingleUseTokens?: boolean;
  /** Max allowed token lifetime in seconds when expiry is enforced (default: 3600). */
  identityMaxTtlSeconds?: number;
  /** Optional expected token issuer claim (iss). */
  identityIssuer?: string;
  /** Optional expected token audience claim (aud). */
  identityAudience?: string;
  /** Optional operator/admin token protecting /api/v1/* management routes in production. */
  adminToken?: string;
  /** Optional HMAC key used to sign SQLite audit retention checkpoints (defaults to primary identitySecret). */
  checkpointSecret?: string;
  /** Host allowlist for HTTP upstreams (mandatory for HTTP upstreams in production). */
  allowedUpstreamHosts?: string[];
  /** Explicit allowlist of MCP JSON-RPC methods in production (defaults to safe baseline). */
  allowedMcpMethods?: string[];
  /** Optional upstream credential header injected ONLY by the guard proxy (format: "Name: Value"). */
  upstreamAuthHeader?: string;
  /** Explicit minimal env vars passed to stdio upstream child process (never inherits parent secrets, TB-12). */
  stdioUpstreamEnv?: Record<string, string>;
  /** When true (or TWINBOX_OFFLINE=1), enforces air-gapped mode: loopback/stdio only & zero cloud egress. */
  offline?: boolean;
}

export interface GuardRequestMeta {
  identityToken?: string;
  idempotencyKey?: string;
  swarm?: SwarmContext;
}

function canonicalStableJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalStableJson(v)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStableJson(obj[k])}`).join(",")}}`;
}

function sha256Hex(text: string): string {
  return crypto.createHash("sha256").update(text, "utf-8").digest("hex");
}

function parseAuthHeader(raw?: string): [string, string] | undefined {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return undefined;
  const idx = trimmed.indexOf(":");
  if (idx <= 0) return undefined;
  return [trimmed.slice(0, idx).trim(), trimmed.slice(idx + 1).trim()];
}

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return h === "127.0.0.1" || h === "::1" || h === "localhost";
}

function resolvePrivacyProfile(explicit?: PrivacyProfile): PrivacyProfile {
  if (explicit === "strict" || explicit === "standard") return explicit;
  const env = (process.env.TWINBOX_PRIVACY_PROFILE ?? "").trim().toLowerCase();
  return env === "strict" ? "strict" : "standard";
}

function buildApprovalSummary(
  tool: string,
  args: Record<string, unknown>,
  principal: string,
  workflowId: string,
  scrubber: PrivacyScrubber,
): ApprovalSummary {
  const cleanStr = (v: unknown): string | undefined => {
    if (typeof v !== "string" || !v.trim()) return undefined;
    return scrubber.scrubString(v.trim()).text.slice(0, 120);
  };
  const recipient = cleanStr(args.recipient ?? args.to ?? args.charge ?? args.charge_id ?? args.user_id);
  const destination = cleanStr(
    args.destination ??
      args.channel ??
      args.uri ??
      (args.owner && args.repo ? `${String(args.owner)}/${String(args.repo)}` : undefined),
  );
  const amtNum = args.amount !== undefined ? Number(args.amount) : undefined;
  const amount = amtNum !== undefined && Number.isFinite(amtNum) ? amtNum : undefined;
  const currency = cleanStr(args.currency) ?? (amount !== undefined ? "usd" : undefined);

  let consequence = `Execute external tool "${tool}"`;
  if (amount !== undefined) {
    consequence = `Financial action "${tool}" for amount=${amount}${currency ? ` (${currency})` : ""}${recipient ? ` targeting ${recipient}` : ""}`;
  } else if (destination) {
    consequence = `Action "${tool}" targeting destination ${destination}`;
  }

  return {
    action: tool,
    ...(recipient ? { recipient } : {}),
    ...(destination ? { destination } : {}),
    ...(amount !== undefined ? { amount } : {}),
    ...(currency ? { currency } : {}),
    consequence,
    principal: principal || "default",
    workflowId: workflowId || "default",
  };
}

function validateUpstreamHost(
  upstream: string,
  allowlist: string[] | undefined,
  profile: PolicyProfile,
  offline: boolean,
): void {
  if (!/^https?:\/\//i.test(upstream)) return;
  let parsed: URL;
  try {
    parsed = new URL(upstream);
  } catch {
    throw new Error(`Invalid upstream URL "${upstream}"`);
  }
  const host = parsed.hostname.toLowerCase();

  if (offline && !isLoopbackHost(host)) {
    throw new Error(
      `Air-gapped offline mode blocks non-loopback HTTP upstream host "${host}" (only loopback or stdio permitted)`,
    );
  }

  const allowed = (allowlist ?? []).map((h) => h.trim().toLowerCase()).filter(Boolean);
  if (profile === "production" && allowed.length === 0) {
    throw new Error(
      "TwinBox guard in production profile requires --allowed-upstream-hosts for HTTP upstreams (fail-closed)",
    );
  }
  if (allowed.length > 0 && !allowed.includes(host)) {
    throw new Error(
      `Upstream host "${host}" is not in allowedUpstreamHosts [${allowed.join(", ")}] (egress blocked)`,
    );
  }
}

interface UpstreamTransport {
  send(
    request: JsonRpcRequest,
    idempotencyKey?: string,
  ): Promise<{
    response: JsonRpcResponse;
    httpStatus: number;
    confirmedFailure: boolean;
    uncertainOutcome: boolean;
  }>;
  close(): void;
}

class HttpUpstreamTransport implements UpstreamTransport {
  private readonly authHeader?: [string, string];

  constructor(
    private readonly url: string,
    upstreamAuthHeader: string | undefined,
    private readonly allowedUpstreamHosts: string[] | undefined,
    private readonly profile: PolicyProfile,
    private readonly offline: boolean,
  ) {
    validateUpstreamHost(url, allowedUpstreamHosts, profile, offline);
    this.authHeader = parseAuthHeader(upstreamAuthHeader);
  }

  async send(
    request: JsonRpcRequest,
    idempotencyKey?: string,
  ): Promise<{
    response: JsonRpcResponse;
    httpStatus: number;
    confirmedFailure: boolean;
    uncertainOutcome: boolean;
  }> {
    validateUpstreamHost(this.url, this.allowedUpstreamHosts, this.profile, this.offline);
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (this.authHeader) {
      headers[this.authHeader[0]] = this.authHeader[1];
    }
    if (idempotencyKey && idempotencyKey.trim()) {
      // TB-09: Forward upstream Idempotency-Key where supported
      headers["Idempotency-Key"] = idempotencyKey.trim();
    }
    try {
      const res = await fetch(this.url, {
        method: "POST",
        headers,
        body: JSON.stringify(request),
        redirect: "manual",
      });
      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get("location") ?? "(unknown)";
        return {
          response: {
            jsonrpc: "2.0",
            id: request.id ?? null,
            error: {
              code: -32603,
              message: `Upstream HTTP redirect (${res.status} -> ${loc}) blocked by egress containment policy`,
              data: { ruleId: "upstream_redirect_blocked" },
            },
          },
          httpStatus: 502,
          confirmedFailure: true,
          uncertainOutcome: false,
        };
      }
      const text = await res.text();
      try {
        const parsed = JSON.parse(text) as JsonRpcResponse;
        return {
          response: parsed,
          httpStatus: res.status,
          confirmedFailure: res.status >= 500 || Boolean(parsed.error),
          uncertainOutcome: false,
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
          confirmedFailure: res.status >= 500,
          uncertainOutcome: res.status < 500,
        };
      }
    } catch (err) {
      return {
        response: {
          jsonrpc: "2.0",
          id: request.id ?? null,
          error: {
            code: -32603,
            message: `Upstream HTTP transport error (outcome uncertain): ${err instanceof Error ? err.message : String(err)}`,
          },
        },
        httpStatus: 502,
        confirmedFailure: false,
        uncertainOutcome: true,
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

  constructor(command: string, offline: boolean, explicitEnv?: Record<string, string>) {
    // TB-12: Construct a minimal explicit child environment — NEVER inherit parent secrets!
    const childEnv: NodeJS.ProcessEnv = {};
    for (const k of MINIMAL_CHILD_ENV_KEYS) {
      if (process.env[k] !== undefined) {
        childEnv[k] = process.env[k];
      }
    }
    if (explicitEnv) {
      for (const [k, v] of Object.entries(explicitEnv)) {
        const upper = k.toUpperCase();
        // Never allow accidental forwarding of guard signing/admin secrets
        if (upper.startsWith("TWINBOX_IDENTITY_") || upper.startsWith("TWINBOX_ADMIN_")) {
          continue;
        }
        childEnv[k] = v;
      }
    }
    if (offline) {
      delete childEnv.HTTP_PROXY;
      delete childEnv.HTTPS_PROXY;
      delete childEnv.ALL_PROXY;
      childEnv.TWINBOX_OFFLINE = "1";
      childEnv.NO_PROXY = "*";
    }
    this.child = spawn(command, { shell: true, env: childEnv, stdio: ["pipe", "pipe", "pipe"] });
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

  async send(
    request: JsonRpcRequest,
  ): Promise<{
    response: JsonRpcResponse;
    httpStatus: number;
    confirmedFailure: boolean;
    uncertainOutcome: boolean;
  }> {
    const key = String(request.id ?? "");
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(key);
        resolve({
          response: {
            jsonrpc: "2.0",
            id: request.id ?? null,
            error: { code: -32603, message: "Upstream stdio MCP process timed out (outcome uncertain)" },
          },
          httpStatus: 504,
          confirmedFailure: false,
          uncertainOutcome: true,
        });
      }, 15_000);
      timer.unref?.();

      this.pending.set(key, (res) => {
        clearTimeout(timer);
        resolve({
          response: res,
          httpStatus: res.error ? 500 : 200,
          confirmedFailure: Boolean(res.error),
          uncertainOutcome: false,
        });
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
  public readonly privacyProfile: PrivacyProfile;
  public readonly offline: boolean;
  private readonly upstream: UpstreamTransport;
  private readonly studioUrl?: string;
  private readonly approvalTimeoutMs: number;
  private readonly shadowRecorder?: ShadowRecorder;
  private readonly traceScrubber?: PrivacyScrubber;
  private readonly summaryScrubber: PrivacyScrubber;
  private readonly omitTraceResponses: boolean;
  private readonly traceRetentionDays: number;
  private readonly identitySecretRing: string[];
  private readonly requireSignedIdentity: boolean;
  private readonly requireSingleUseTokens: boolean;
  private readonly identityMaxTtlSeconds: number;
  private readonly identityIssuer?: string;
  private readonly identityAudience?: string;
  private readonly adminToken: string;
  private readonly checkpointSecret?: string;
  private readonly allowedMcpMethods: Set<string>;
  private httpServer?: Server;
  public port = 0;

  constructor(private readonly options: McpGuardProxyOptions) {
    this.profile = resolvePolicyProfile(options.profile);
    this.privacyProfile = resolvePrivacyProfile(options.privacyProfile);
    this.offline = Boolean(
      options.offline || process.env.TWINBOX_OFFLINE === "1" || process.env.TWINBOX_OFFLINE === "true",
    );

    // TB-14: Build HMAC signing secret ring (supports comma-separated secrets or array for rotation)
    const rawRing: string[] = [];
    if (options.identitySecrets) {
      rawRing.push(...options.identitySecrets);
    }
    const secretStr = (options.identitySecret ?? process.env.TWINBOX_IDENTITY_SECRET ?? "").trim();
    if (secretStr) {
      rawRing.push(...secretStr.split(","));
    }
    this.identitySecretRing = rawRing.map((s) => s.trim()).filter((s) => s.length >= 16);

    this.adminToken = (options.adminToken ?? process.env.TWINBOX_ADMIN_TOKEN ?? "").trim();
    this.checkpointSecret =
      (options.checkpointSecret ?? process.env.TWINBOX_CHECKPOINT_SECRET ?? "").trim() ||
      this.identitySecretRing[0] ||
      this.adminToken ||
      undefined;
    this.identityMaxTtlSeconds = options.identityMaxTtlSeconds ?? 3600;
    this.identityIssuer = options.identityIssuer ?? process.env.TWINBOX_IDENTITY_ISSUER;
    this.identityAudience = options.identityAudience ?? process.env.TWINBOX_IDENTITY_AUDIENCE;
    this.requireSingleUseTokens = Boolean(options.requireSingleUseTokens);

    // TB-01: Signed identity authentication is MANDATORY in production profile
    this.requireSignedIdentity =
      this.profile === "production"
        ? true
        : Boolean(options.requireSignedIdentity || this.identitySecretRing.length > 0);
    if (this.requireSignedIdentity && this.identitySecretRing.length === 0) {
      throw new Error(
        "TwinBox guard requires a valid --identity-secret / TWINBOX_IDENTITY_SECRET (>= 16 chars) when production profile or signed identity is enabled (TB-01 fail-closed)",
      );
    }

    // TB-13: Strict privacy profile & non-overridable production trace scrubbing
    if (this.profile === "production" && options.scrubTraces === false) {
      throw new Error(
        "Primary trace scrubbing cannot be disabled in production profile (TB-13 fail-closed)",
      );
    }
    if (this.privacyProfile === "strict") {
      if (options.scrubTraces === false) {
        throw new Error("Strict privacy profile prohibits disabling trace scrubbing (TB-13)");
      }
      if (options.shadowOmitResponses === false) {
        throw new Error("Strict privacy profile prohibits persisting response bodies (TB-13)");
      }
      if (!options.shadowAllowFields || options.shadowAllowFields.length === 0) {
        throw new Error(
          "Strict privacy profile requires explicit recursive --shadow-allow-fields schema allowlist (TB-13)",
        );
      }
    }

    const upstreamAuth = options.upstreamAuthHeader ?? process.env.TWINBOX_UPSTREAM_AUTH_HEADER;

    // TB-02: Validate upstream egress allowlist & air-gapped loopback restriction upfront
    validateUpstreamHost(options.upstream, options.allowedUpstreamHosts, this.profile, this.offline);

    // TB-06: Explicit MCP protocol method allowlist in production
    const methodList =
      options.allowedMcpMethods && options.allowedMcpMethods.length > 0
        ? options.allowedMcpMethods.map((m) => m.trim()).filter(Boolean)
        : DEFAULT_PROD_MCP_METHODS;
    this.allowedMcpMethods = new Set(methodList);

    this.store = new SqliteStore(options.dataDir ?? ".twinbox", options.sandboxId ?? "default");
    this.events = new EventBus();
    this.approvals = new ApprovalQueue(this.events);
    this.studioUrl = this.offline ? undefined : options.studioUrl;
    this.approvalTimeoutMs = options.approvalTimeoutMs ?? 15_000;
    this.traceRetentionDays = options.traceRetentionDays ?? options.shadowRetentionDays ?? 7;

    const scrubPrimary =
      this.privacyProfile === "strict" || (options.scrubTraces ?? this.profile === "production");
    this.summaryScrubber = new PrivacyScrubber();
    if (scrubPrimary) {
      this.traceScrubber = new PrivacyScrubber(options.shadowAllowFields);
    }
    this.omitTraceResponses =
      this.privacyProfile === "strict" ? true : Boolean(options.shadowOmitResponses);

    if (options.recordShadowPath) {
      this.shadowRecorder = new ShadowRecorder(options.recordShadowPath, {
        allowFields: options.shadowAllowFields,
        omitResponses: this.omitTraceResponses,
        retentionDays: options.shadowRetentionDays,
      });
      this.shadowRecorder.purgeExpired();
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
        this.profile,
        this.offline,
      );
    } else {
      this.upstream = new StdioUpstreamTransport(
        options.upstream,
        this.offline,
        options.stdioUpstreamEnv,
      );
    }
  }

  public revokeToken(jti: string, reason = "revoked"): void {
    this.store.revokeToken(jti, reason);
  }

  public reconcileExecution(
    executionKey: string,
    status: "completed" | "failed",
    responseJson = "",
  ): boolean {
    return this.store.reconcileExecution(executionKey, status, responseJson);
  }

  public purgeExpired(now = new Date()): {
    traces: { removed: number; kept: number; checkpoint?: RetentionCheckpoint };
    shadow?: PurgeShadowResult;
  } {
    const traces = this.store.purgeExpiredTraces(
      this.traceRetentionDays,
      now.getTime(),
      this.checkpointSecret,
    );
    const shadow = this.shadowRecorder ? this.shadowRecorder.purgeExpired(now) : undefined;
    return { traces, shadow };
  }

  private minimizeForPrimaryTrace(
    args: Record<string, unknown>,
    response: unknown,
  ): { safeArgs: Record<string, unknown>; safeResponse: unknown } {
    if (!this.traceScrubber) {
      return { safeArgs: args, safeResponse: response };
    }
    const sArgs = this.traceScrubber.scrubValue(
      args,
      Boolean(this.traceScrubber.allowFields),
      "",
    ).value;
    const sResp = this.omitTraceResponses
      ? "[OMITTED:DATA_MINIMIZATION]"
      : this.traceScrubber.scrubValue(response, false, "").value;
    return { safeArgs: sArgs, safeResponse: sResp };
  }

  private authenticateAdmin(c: Context): { ok: boolean; operatorId?: string } {
    if (this.profile !== "production" && !this.adminToken) {
      return { ok: true, operatorId: "dev-operator" };
    }
    const headerToken = (
      c.req.header("x-twinbox-admin-token") ||
      (c.req.header("authorization")?.toLowerCase().startsWith("bearer ")
        ? c.req.header("authorization")!.slice(7).trim()
        : "")
    ).trim();
    if (this.adminToken && headerToken) {
      const a = Buffer.from(headerToken, "utf-8");
      const b = Buffer.from(this.adminToken, "utf-8");
      if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
        const approver = c.req.header("x-twinbox-approver")?.trim();
        return { ok: true, operatorId: approver || "admin-token-operator" };
      }
    }
    const idTok = c.req.header("x-twinbox-identity-token") || c.req.header("authorization");
    if (this.identitySecretRing.length > 0 && idTok) {
      const res = verifyAgentIdentityToken(idTok, this.identitySecretRing, {
        requireExpiry: this.profile === "production",
        maxTtlSeconds: this.identityMaxTtlSeconds,
        expectedIssuer: this.identityIssuer,
        expectedAudience: this.identityAudience,
        isRevoked: (jti) => this.store.isTokenRevoked(jti),
      });
      if (res.valid && res.claims && (res.claims.agentRole === "admin" || res.claims.agentRole === "operator")) {
        return { ok: true, operatorId: `${res.claims.agentRole}:${res.claims.agentId}` };
      }
    }
    return { ok: false };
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

    // TB-01, TB-05 & TB-14: Authenticate agent identity, key ring, strict typed lifecycle, revocation & replay
    let verifiedSwarm: SwarmContext = meta?.swarm ?? {};
    if (this.requireSignedIdentity) {
      const idRes = verifyAgentIdentityToken(meta?.identityToken, this.identitySecretRing, {
        requireExpiry: this.profile === "production",
        maxTtlSeconds: this.identityMaxTtlSeconds,
        expectedIssuer: this.identityIssuer,
        expectedAudience: this.identityAudience,
        isRevoked: (jti) => this.store.isTokenRevoked(jti),
        tryConsumeJti: this.requireSingleUseTokens
          ? (jti, expMs) => this.store.tryConsumeTokenJti(jti, expMs)
          : undefined,
      });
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
      verifiedSwarm = {
        agentId: idRes.claims.agentId,
        agentRole: idRes.claims.agentRole,
        delegatorId: idRes.claims.delegatorId,
        delegatorRole: idRes.claims.delegatorRole,
        delegationDepth: idRes.claims.delegationDepth,
        workflowId: idRes.claims.workflowId,
      };
    }

    const start = performance.now();

    // TB-06: Enforce MCP protocol method allowlist & policy gating for non-tools/call methods in production
    if (rpc.method !== "tools/call") {
      if (this.profile === "production") {
        if (!this.allowedMcpMethods.has(rpc.method)) {
          const errObj = {
            code: -32001,
            message: `MCP method "${rpc.method}" is not permitted in production profile`,
            data: { ruleId: "mcp_method_denied", severity: "critical", decision: "deny" },
          };
          this.recordGuardTrace(
            `mcp:${rpc.method}`,
            (rpc.params as Record<string, unknown>) ?? {},
            errObj,
            403,
            start,
            "deny",
            "mcp_method_denied",
            errObj.message,
            verifiedSwarm,
          );
          return { jsonrpc: "2.0", id, error: errObj };
        }
        if (POLICY_GATED_MCP_METHODS.has(rpc.method)) {
          const paramsObj = (rpc.params && typeof rpc.params === "object"
            ? rpc.params
            : {}) as Record<string, unknown>;
          const mEval = this.policy.evaluate({
            tool: `mcp:${rpc.method}`,
            toolOrRoute: `mcp:${rpc.method}`,
            method: rpc.method,
            twin: "guard",
            args: paramsObj,
            payload: paramsObj,
            agentId: verifiedSwarm.agentId,
            agentRole: verifiedSwarm.agentRole,
            delegatorId: verifiedSwarm.delegatorId,
            delegatorRole: verifiedSwarm.delegatorRole,
            delegationDepth: verifiedSwarm.delegationDepth,
            workflowId: verifiedSwarm.workflowId,
          });
          if (!mEval.allowed) {
            const errObj = {
              code: -32001,
              message: `Guardrail policy denied MCP method "${rpc.method}" (${mEval.ruleId}): ${mEval.message}`,
              data: { ruleId: mEval.ruleId, severity: mEval.severity, decision: mEval.decision },
            };
            this.recordGuardTrace(
              `mcp:${rpc.method}`,
              paramsObj,
              errObj,
              403,
              start,
              mEval.decision,
              mEval.ruleId,
              mEval.message,
              verifiedSwarm,
            );
            return { jsonrpc: "2.0", id, error: errObj };
          }
        }
      }
      const out = await this.upstream.send(rpc);
      return out.response;
    }

    const params = rpc.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const args =
      params.arguments && typeof params.arguments === "object"
        ? (params.arguments as Record<string, unknown>)
        : {};
    const principal = verifiedSwarm.agentId || "default";
    const rawIdemKey = (meta?.idempotencyKey ?? "").trim();
    const requestId = rawIdemKey || `grd_${crypto.randomBytes(8).toString("hex")}`;
    const canonicalPayloadDigest = sha256Hex(canonicalStableJson({ tool: toolName, args }));

    // TB-09: Durable execution idempotency registry bound to principal, operation & canonical payload digest
    let execKey = "";
    if (rawIdemKey) {
      execKey = rawIdemKey;
      const claim = this.store.claimExecution(execKey, principal, toolName, canonicalPayloadDigest);
      if (claim.action === "replay" && claim.responseJson) {
        try {
          const cached = JSON.parse(claim.responseJson) as JsonRpcResponse;
          return { ...cached, id };
        } catch {
          // Fall through to conflict error if corrupted
        }
      }
      if (claim.action === "conflict" || claim.action === "in_flight" || claim.action === "uncertain") {
        const ruleId =
          claim.action === "conflict"
            ? "idempotency_key_conflict"
            : claim.action === "in_flight"
              ? "execution_in_flight"
              : "execution_uncertain_pending_reconciliation";
        const errObj = {
          code: -32001,
          message: `Execution idempotency guard (${ruleId}): ${claim.reason ?? claim.action}`,
          data: { ruleId, executionKey: execKey, status: claim.action },
        };
        this.recordGuardTrace(toolName, args, errObj, 409, start, "deny", ruleId, errObj.message, verifiedSwarm);
        return { jsonrpc: "2.0", id, error: errObj };
      }
    }

    const releaseClaimAsFailed = (errObj: unknown) => {
      if (execKey) {
        this.store.completeExecution(execKey, "failed", JSON.stringify({ jsonrpc: "2.0", id, error: errObj }));
      }
    };

    let evalRes = this.policy.evaluate({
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
      releaseClaimAsFailed(errObj);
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
      // TB-11: Action-bound approval with decision-critical summary, requestDigest, principal, policySha256 & expiry
      const safeApprovalArgs = this.minimizeForPrimaryTrace(args, null).safeArgs;
      const summary = buildApprovalSummary(
        toolName,
        args,
        principal,
        verifiedSwarm.workflowId || "default",
        this.summaryScrubber,
      );
      const policySha256 = sha256Hex(this.policy.getRawYaml());
      const { request, decisionPromise } = this.approvals.enqueue({
        sandboxId: this.store.sandboxId,
        tool: toolName,
        twin: "guard",
        args: safeApprovalArgs,
        summary,
        requestDigest: canonicalPayloadDigest,
        principal,
        policySha256,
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
        releaseClaimAsFailed(errObj);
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

      // TB-11: Re-verify binding (digest, principal, policy version & expiry) before executing!
      const currentPolicySha256 = sha256Hex(this.policy.getRawYaml());
      const bindingErr =
        request.requestDigest !== canonicalPayloadDigest
          ? "Approval requestDigest mismatch"
          : request.principal !== principal
            ? "Approval principal mismatch"
            : request.policySha256 !== currentPolicySha256
              ? "Active policy changed after approval was created"
              : request.expiresAt && Date.parse(request.expiresAt) <= Date.now()
                ? "Approval expired before execution"
                : "";
      if (bindingErr) {
        const errObj = {
          code: -32001,
          message: `Approval binding check failed: ${bindingErr}`,
          data: { ruleId: "approval_binding_failed", approvalId: request.id },
        };
        releaseClaimAsFailed(errObj);
        this.recordGuardTrace(
          toolName,
          args,
          errObj,
          403,
          start,
          "deny",
          "approval_binding_failed",
          errObj.message,
          verifiedSwarm,
        );
        return { jsonrpc: "2.0", id, error: errObj };
      }

      // TB-04: Re-evaluate current policy and atomically reserve budgets AFTER approval & BEFORE forwarding!
      evalRes = this.policy.evaluate({
        tool: toolName,
        toolOrRoute: toolName,
        method: "tools/call",
        twin: "guard",
        args,
        payload: args,
        requestId,
        approved: true,
        agentId: verifiedSwarm.agentId,
        agentRole: verifiedSwarm.agentRole,
        delegatorId: verifiedSwarm.delegatorId,
        delegatorRole: verifiedSwarm.delegatorRole,
        delegationDepth: verifiedSwarm.delegationDepth,
        workflowId: verifiedSwarm.workflowId,
      });
      if (!evalRes.allowed) {
        const errObj = {
          code: -32001,
          message: `Post-approval guardrail policy denied (${evalRes.ruleId}): ${evalRes.message}`,
          data: {
            ruleId: evalRes.ruleId,
            severity: evalRes.severity,
            decision: evalRes.decision,
            ...(evalRes.budget ? { budget: evalRes.budget } : {}),
          },
        };
        releaseClaimAsFailed(errObj);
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
    }

    // Forward allowed call upstream (passing Idempotency-Key where supported)
    const upstreamOut = await this.upstream.send(rpc, rawIdemKey || undefined);
    const upstreamRes = upstreamOut.response;

    // TB-04 & TB-09: Persist execution outcome & reconcile budget reservations
    const budgetKey = evalRes.budgetRequestKey || requestId;
    if (upstreamOut.uncertainOutcome) {
      this.policy.markBudgetUncertain(budgetKey);
      if (execKey) {
        this.store.completeExecution(execKey, "uncertain", JSON.stringify(upstreamRes));
      }
    } else if (upstreamOut.confirmedFailure) {
      if (this.policy.shouldReleaseBudgetOnUpstreamError(toolName)) {
        this.policy.rollbackBudgetRequest(budgetKey);
      }
      if (execKey) {
        this.store.completeExecution(execKey, "failed", JSON.stringify(upstreamRes));
      }
    } else if (execKey) {
      this.store.completeExecution(execKey, "completed", JSON.stringify(upstreamRes));
    }

    const status = upstreamOut.uncertainOutcome
      ? upstreamOut.httpStatus
      : upstreamRes.error
        ? 500
        : upstreamOut.httpStatus;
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
    const { safeArgs, safeResponse } = this.minimizeForPrimaryTrace(args, response);
    const trace = this.store.insertTrace({
      run_id: "",
      timestamp_ms: Date.now(),
      protocol: "mcp",
      twin: "guard",
      method: "tools/call",
      operation: toolName,
      request_json: JSON.stringify(safeArgs),
      response_json: JSON.stringify(safeResponse),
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
        privacyProfile: this.privacyProfile,
        offline: this.offline,
        signedIdentityRequired: this.requireSignedIdentity,
        primaryTraceScrubbing: Boolean(this.traceScrubber),
        sandboxId: this.store.sandboxId,
      }),
    );

    const requireAdmin = (c: Context): { denied?: Response; operatorId?: string } => {
      const auth = this.authenticateAdmin(c);
      if (!auth.ok) {
        return {
          denied: c.json({ ok: false, error: "Unauthorized: admin/operator authentication required" }, 401),
        };
      }
      return { operatorId: auth.operatorId };
    };

    app.get("/api/v1/policies", (c) => {
      const { denied } = requireAdmin(c);
      if (denied) return denied;
      return c.json(this.policy.getConfig());
    });

    app.get("/api/v1/traces", (c) => {
      const { denied } = requireAdmin(c);
      if (denied) return denied;
      const limit = Number(c.req.query("limit") ?? 200);
      return c.json({ traces: this.store.listTraces({ limit }) });
    });

    app.get("/api/v1/traces/verify", (c) => {
      const { denied } = requireAdmin(c);
      if (denied) return denied;
      return c.json(this.store.verifyTraceChain(this.checkpointSecret));
    });

    app.get("/api/v1/approvals", (c) => {
      const { denied } = requireAdmin(c);
      if (denied) return denied;
      return c.json({ approvals: this.approvals.list() });
    });

    app.post("/api/v1/approvals/:id/resolve", async (c) => {
      const { denied, operatorId } = requireAdmin(c);
      if (denied) return denied;
      const id = c.req.param("id");
      const body = (await c.req.json().catch(() => ({}))) as {
        decision?: "approve" | "deny";
        approved?: boolean;
        reason?: string;
        requestDigest?: string;
      };
      const decision =
        body.decision ?? (body.approved === true ? "approve" : "deny");
      const resolved = this.approvals.resolve(id, decision, body.reason, {
        approvedBy: operatorId,
        expectedDigest: body.requestDigest,
      });
      if (!resolved) {
        return c.json({ ok: false, error: "Approval request not found, expired, or digest mismatch" }, 409);
      }
      return c.json({ ok: true, approval: resolved });
    });

    app.post("/api/v1/executions/:key/reconcile", async (c) => {
      const { denied } = requireAdmin(c);
      if (denied) return denied;
      const key = c.req.param("key");
      const body = (await c.req.json().catch(() => ({}))) as {
        status?: "completed" | "failed";
        response?: unknown;
      };
      if (body.status !== "completed" && body.status !== "failed") {
        return c.json({ ok: false, error: "status must be 'completed' or 'failed'" }, 400);
      }
      const ok = this.reconcileExecution(
        key,
        body.status,
        body.response !== undefined ? JSON.stringify(body.response) : "",
      );
      if (!ok) return c.json({ ok: false, error: "Execution key not found" }, 404);
      return c.json({ ok: true, executionKey: key, status: body.status });
    });

    app.post("/api/v1/tokens/revoke", async (c) => {
      const { denied } = requireAdmin(c);
      if (denied) return denied;
      const body = (await c.req.json().catch(() => ({}))) as { jti?: string; reason?: string };
      if (!body.jti || !body.jti.trim()) {
        return c.json({ ok: false, error: "Missing required jti" }, 400);
      }
      this.revokeToken(body.jti, body.reason ?? "admin-revoked");
      return c.json({ ok: true, revoked: body.jti.trim() });
    });

    app.post("/api/v1/retention/purge", (c) => {
      const { denied } = requireAdmin(c);
      if (denied) return denied;
      return c.json({ ok: true, ...this.purgeExpired() });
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
