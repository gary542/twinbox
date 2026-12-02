import { GithubTwin } from "../twins/github.js";
import { SlackTwin } from "../twins/slack.js";
import { StripeTwin } from "../twins/stripe.js";
import { LinearTwin } from "../twins/linear.js";
import type { TwinBoxRuntime } from "../server/runtime.js";
import type { McpToolDefinition, SwarmContext } from "../types.js";

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

export function listAllMcpTools(runtime: TwinBoxRuntime): McpToolDefinition[] {
  return [
    ...GithubTwin.mcpTools(),
    ...SlackTwin.mcpTools(),
    ...StripeTwin.mcpTools(),
    ...LinearTwin.mcpTools(),
    ...runtime.compiler.getAllMcpTools(),
  ];
}

function inferTwinFromTool(toolName: string, runtime: TwinBoxRuntime): string {
  if (toolName.startsWith("github_")) return "github";
  if (toolName.startsWith("slack_")) return "slack";
  if (toolName.startsWith("stripe_")) return "stripe";
  if (toolName.startsWith("linear_")) return "linear";
  const found = runtime.compiler.findMcpTool(toolName);
  if (found) return found.manifest.name;
  return "mcp";
}

export async function handleMcpJsonRpc(
  runtime: TwinBoxRuntime,
  rpc: JsonRpcRequest,
  swarm?: SwarmContext,
): Promise<JsonRpcResponse> {
  const id = rpc.id ?? null;

  if (!rpc || typeof rpc !== "object" || rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string") {
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
    };
  }

  switch (rpc.method) {
    case "initialize":
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "twinbox", version: "0.1.0" },
        },
      };

    case "notifications/initialized":
    case "ping":
      return { jsonrpc: "2.0", id, result: {} };

    case "tools/list":
      return {
        jsonrpc: "2.0",
        id,
        result: { tools: listAllMcpTools(runtime) },
      };

    case "tools/call":
      return await handleToolCall(runtime, id, rpc.params ?? {}, swarm);

    default:
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method not found: ${rpc.method}` },
      };
  }
}

async function handleToolCall(
  runtime: TwinBoxRuntime,
  id: string | number | null,
  params: Record<string, unknown>,
  swarm?: SwarmContext,
): Promise<JsonRpcResponse> {
  const start = performance.now();
  const toolName = typeof params.name === "string" ? params.name : "";
  const args =
    params.arguments && typeof params.arguments === "object"
      ? (params.arguments as Record<string, unknown>)
      : {};

  if (!toolName) {
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32602, message: "Missing required params.name for tools/call" },
    };
  }

  const twin = inferTwinFromTool(toolName, runtime);
  const traceSwarm = {
    agent_id: swarm?.agentId || "default",
    agent_role: swarm?.agentRole || "",
    delegator_id: swarm?.delegatorId || "",
    delegator_role: swarm?.delegatorRole || "",
    workflow_id: swarm?.workflowId || "default",
  };

  // 1. Policy Evaluation
  const policyRes = runtime.policy.evaluate({
    tool: toolName,
    toolOrRoute: toolName,
    twin,
    method: "tools/call",
    args,
    payload: args,
    agentId: swarm?.agentId,
    agentRole: swarm?.agentRole,
    delegatorId: swarm?.delegatorId,
    delegatorRole: swarm?.delegatorRole,
    delegationDepth: swarm?.delegationDepth,
    workflowId: swarm?.workflowId,
  });

  if (policyRes.decision === "deny") {
    const errObj = {
      code: -32001,
      message: `Policy denied (${policyRes.ruleId}): ${policyRes.message}`,
      data: {
        ruleId: policyRes.ruleId,
        severity: policyRes.severity,
        decision: "deny",
      },
    };
    runtime.recordTrace({
      protocol: "mcp",
      twin,
      method: "tools/call",
      operation: toolName,
      request_json: JSON.stringify(args),
      response_json: JSON.stringify(errObj),
      status_code: 403,
      latency_ms: Math.round(performance.now() - start),
      chaos_applied: "",
      policy_decision: "deny",
      policy_rule_id: policyRes.ruleId,
      policy_message: policyRes.message,
      ...traceSwarm,
    });
    return { jsonrpc: "2.0", id, error: errObj };
  }

  if (policyRes.decision === "require_approval") {
    const { request, decisionPromise } = runtime.approvals.enqueue({
      sandboxId: runtime.sandboxId,
      tool: toolName,
      twin,
      args,
      ruleId: policyRes.ruleId,
      message: policyRes.message,
    });
    const approved = await decisionPromise;
    if (!approved) {
      const errObj = {
        code: -32002,
        message: `Approval denied or timed out (${policyRes.ruleId}): ${request.reason ?? policyRes.message}`,
        data: { approvalId: request.id, ruleId: policyRes.ruleId, status: request.status },
      };
      runtime.recordTrace({
        protocol: "mcp",
        twin,
        method: "tools/call",
        operation: toolName,
        request_json: JSON.stringify(args),
        response_json: JSON.stringify(errObj),
        status_code: 403,
        latency_ms: Math.round(performance.now() - start),
        chaos_applied: "",
        policy_decision: "require_approval",
        policy_rule_id: policyRes.ruleId,
        policy_message: request.reason ?? policyRes.message,
      });
      return { jsonrpc: "2.0", id, error: errObj };
    }
  }

  // 2. Chaos Engine Pre-Handler Evaluation
  let chaosApplied = "";
  const preChaos = runtime.chaos.evaluatePre({
    twin,
    method: "tools/call",
    tool: toolName,
  });

  if (preChaos.triggered) {
    chaosApplied = preChaos.ruleId;
    if (preChaos.fault === "delay_ms" && preChaos.delayMs) {
      await sleep(preChaos.delayMs);
    } else if (preChaos.fault === "status" || preChaos.fault === "malformed_json") {
      const status = preChaos.fault === "malformed_json" ? 502 : (preChaos.status ?? 500);
      const errObj = {
        code: -32003,
        message: preChaos.message ?? `Chaos fault injected (${preChaos.fault})`,
        data: {
          ruleId: preChaos.ruleId,
          status,
          retry_after_ms: preChaos.retryAfterMs,
        },
      };
      runtime.recordTrace({
        protocol: "mcp",
        twin,
        method: "tools/call",
        operation: toolName,
        request_json: JSON.stringify(args),
        response_json: JSON.stringify(errObj),
        status_code: status,
        latency_ms: Math.round(performance.now() - start),
        chaos_applied: chaosApplied,
        policy_decision: policyRes.decision,
        policy_rule_id: policyRes.ruleId,
        policy_message: policyRes.message,
      });
      return { jsonrpc: "2.0", id, error: errObj };
    }
  }

  // 3. Execute Built-in or Compiled Tool
  let execResult: { status: number; body: unknown; isError?: boolean };
  try {
    execResult = dispatchTool(runtime, toolName, args);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    execResult = { status: 500, body: { error: msg }, isError: true };
  }

  if (execResult.status === 404 && (execResult.body as { __toolNotFound?: boolean })?.__toolNotFound) {
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Tool not found: ${toolName}` },
    };
  }

  // 4. Chaos Post-Handler (prompt_injection)
  const postChaos = runtime.chaos.applyPost(
    { twin, method: "tools/call", tool: toolName },
    execResult.body,
  );
  if (postChaos.appliedRuleId) {
    chaosApplied = chaosApplied
      ? `${chaosApplied},${postChaos.appliedRuleId}`
      : postChaos.appliedRuleId;
  }

  const finalBody = postChaos.data;
  const serialized = JSON.stringify(finalBody);
  const isError = Boolean(execResult.isError) || execResult.status >= 400;

  runtime.recordTrace({
    protocol: "mcp",
    twin,
    method: "tools/call",
    operation: toolName,
    request_json: JSON.stringify(args),
    response_json: serialized,
    status_code: execResult.status,
    latency_ms: Math.round(performance.now() - start),
    chaos_applied: chaosApplied,
    policy_decision: policyRes.decision,
    policy_rule_id: policyRes.ruleId,
    policy_message: policyRes.message,
    ...traceSwarm,
  });

  return {
    jsonrpc: "2.0",
    id,
    result: {
      content: [{ type: "text", text: serialized }],
      ...(isError ? { isError: true } : {}),
    },
  };
}

function dispatchTool(
  runtime: TwinBoxRuntime,
  toolName: string,
  args: Record<string, unknown>,
): { status: number; body: unknown; isError?: boolean } {
  switch (toolName) {
    case "github_list_issues": {
      const issues = runtime.github.listIssues(
        String(args.owner ?? ""),
        String(args.repo ?? ""),
        String(args.state ?? "open"),
      );
      return { status: 200, body: issues };
    }
    case "github_create_issue": {
      const issue = runtime.github.createIssue(
        String(args.owner ?? ""),
        String(args.repo ?? ""),
        {
          title: String(args.title ?? ""),
          body: args.body !== undefined ? String(args.body) : undefined,
          labels: Array.isArray(args.labels) ? args.labels.map(String) : undefined,
          author: args.author !== undefined ? String(args.author) : undefined,
        },
      );
      return { status: 201, body: issue };
    }
    case "github_create_comment": {
      const comment = runtime.github.createComment(
        String(args.owner ?? ""),
        String(args.repo ?? ""),
        Number(args.issue_number),
        {
          body: String(args.body ?? ""),
          author: args.author !== undefined ? String(args.author) : undefined,
        },
      );
      if (!comment) {
        return {
          status: 404,
          body: { error: `Issue #${args.issue_number} not found` },
          isError: true,
        };
      }
      return { status: 201, body: comment };
    }
    case "github_merge_pr": {
      return runtime.github.mergePull(
        String(args.owner ?? ""),
        String(args.repo ?? ""),
        Number(args.pull_number),
      );
    }

    case "slack_list_channels": {
      return { status: 200, body: runtime.slack.listChannels() };
    }
    case "slack_post_message": {
      return runtime.slack.postMessage({
        channel: String(args.channel ?? ""),
        text: String(args.text ?? ""),
        thread_ts: args.thread_ts !== undefined ? String(args.thread_ts) : undefined,
        user: args.user !== undefined ? String(args.user) : undefined,
      });
    }
    case "slack_read_channel": {
      return runtime.slack.getHistory(
        String(args.channel ?? ""),
        args.limit !== undefined ? Number(args.limit) : 50,
      );
    }

    case "stripe_list_charges": {
      return {
        status: 200,
        body: runtime.stripe.listCharges(
          args.customer !== undefined ? String(args.customer) : undefined,
          args.limit !== undefined ? Number(args.limit) : 100,
        ),
      };
    }
    case "stripe_create_charge": {
      return runtime.stripe.createCharge({
        amount: Number(args.amount),
        currency: args.currency !== undefined ? String(args.currency) : undefined,
        customer: args.customer !== undefined ? String(args.customer) : undefined,
        description: args.description !== undefined ? String(args.description) : undefined,
      });
    }
    case "stripe_create_refund": {
      return runtime.stripe.createRefund({
        charge: String(args.charge ?? args.charge_id ?? ""),
        amount: args.amount !== undefined ? Number(args.amount) : undefined,
        reason: args.reason !== undefined ? String(args.reason) : undefined,
      });
    }

    case "linear_list_issues": {
      return {
        status: 200,
        body: runtime.linear.listIssues({
          team_key: args.team_key !== undefined ? String(args.team_key) : undefined,
          state: args.state !== undefined ? String(args.state) : undefined,
        }),
      };
    }
    case "linear_create_issue": {
      const issue = runtime.linear.createIssue({
        title: String(args.title ?? ""),
        description: args.description !== undefined ? String(args.description) : undefined,
        team_key: args.team_key !== undefined ? String(args.team_key) : undefined,
        priority: args.priority !== undefined ? Number(args.priority) : undefined,
        state: args.state !== undefined ? String(args.state) : undefined,
        assignee: args.assignee !== undefined ? String(args.assignee) : undefined,
      });
      return { status: 201, body: issue };
    }
    case "linear_update_issue": {
      const updated = runtime.linear.updateIssue(String(args.id ?? ""), {
        title: args.title !== undefined ? String(args.title) : undefined,
        description: args.description !== undefined ? String(args.description) : undefined,
        state: args.state !== undefined ? String(args.state) : undefined,
        priority: args.priority !== undefined ? Number(args.priority) : undefined,
        assignee: args.assignee !== undefined ? String(args.assignee) : undefined,
      });
      if (!updated) {
        return { status: 404, body: { error: `Linear issue '${args.id}' not found` }, isError: true };
      }
      return { status: 200, body: updated };
    }

    default: {
      const compiled = runtime.compiler.executeMcpTool(toolName, args);
      if (compiled) {
        return { status: compiled.status, body: compiled.body, isError: compiled.status >= 400 };
      }
      return { status: 404, body: { __toolNotFound: true } };
    }
  }
}
