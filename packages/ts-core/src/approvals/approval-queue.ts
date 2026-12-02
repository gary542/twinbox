import crypto from "node:crypto";
import type { EventBus } from "../events/event-bus.js";
import type { ApprovalRequest, ApprovalSummary } from "../types.js";

interface PendingResolver {
  resolve: (approved: boolean) => void;
  timer: ReturnType<typeof setTimeout>;
}

export interface ResolveApprovalOptions {
  approvedBy?: string;
  expectedDigest?: string;
  nowMs?: number;
}

export class ApprovalQueue {
  private approvals = new Map<string, ApprovalRequest>();
  private pendingResolvers = new Map<string, PendingResolver>();

  constructor(private readonly events?: EventBus) {}

  public list(): ApprovalRequest[] {
    return Array.from(this.approvals.values()).sort((a, b) =>
      b.createdAt.localeCompare(a.createdAt),
    );
  }

  public get(id: string): ApprovalRequest | undefined {
    return this.approvals.get(id);
  }

  public enqueue(params: {
    sandboxId: string;
    tool: string;
    route?: string;
    twin: string;
    args: Record<string, unknown>;
    summary?: ApprovalSummary;
    requestDigest?: string;
    principal?: string;
    policySha256?: string;
    ruleId: string;
    message: string;
    timeoutMs?: number;
  }): { request: ApprovalRequest; decisionPromise: Promise<boolean> } {
    const id = `apr_${crypto.randomBytes(6).toString("hex")}`;
    const timeoutMs = params.timeoutMs ?? 15_000;
    const now = Date.now();
    const request: ApprovalRequest = {
      id,
      sandboxId: params.sandboxId,
      tool: params.tool,
      route: params.route,
      twin: params.twin,
      args: params.args,
      summary: params.summary,
      requestDigest: params.requestDigest,
      principal: params.principal,
      policySha256: params.policySha256,
      expiresAt: new Date(now + timeoutMs).toISOString(),
      ruleId: params.ruleId,
      message: params.message,
      status: "pending",
      createdAt: new Date(now).toISOString(),
    };
    this.approvals.set(id, request);
    this.events?.emit("approval", { action: "created", approval: request }, params.sandboxId);

    const decisionPromise = new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => {
        if (request.status === "pending") {
          request.status = "timeout";
          request.resolvedAt = new Date().toISOString();
          request.reason = "Approval request timed out";
          this.pendingResolvers.delete(id);
          this.events?.emit("approval", { action: "timeout", approval: request }, params.sandboxId);
          resolve(false);
        }
      }, timeoutMs);
      timer.unref?.();
      this.pendingResolvers.set(id, { resolve, timer });
    });

    return { request, decisionPromise };
  }

  public resolve(
    id: string,
    decision: "approve" | "deny",
    reason?: string,
    opts?: ResolveApprovalOptions,
  ): ApprovalRequest | null {
    const req = this.approvals.get(id);
    if (!req) return null;
    if (req.status !== "pending") return req;

    const nowMs = opts?.nowMs ?? Date.now();
    // TB-11: Reject expired approvals even if timer has not fired yet
    if (decision === "approve" && req.expiresAt && Date.parse(req.expiresAt) <= nowMs) {
      req.status = "timeout";
      req.resolvedAt = new Date(nowMs).toISOString();
      req.reason = "Approval expired before resolution";
      const pending = this.pendingResolvers.get(id);
      if (pending) {
        clearTimeout(pending.timer);
        this.pendingResolvers.delete(id);
        pending.resolve(false);
      }
      return null;
    }

    // TB-11: Reject mismatched canonical request digest when operator pins expectedDigest
    if (
      decision === "approve" &&
      opts?.expectedDigest &&
      req.requestDigest &&
      opts.expectedDigest !== req.requestDigest
    ) {
      return null;
    }

    req.status = decision === "approve" ? "approved" : "denied";
    req.resolvedAt = new Date(nowMs).toISOString();
    req.reason = reason;
    req.approvedBy = opts?.approvedBy;

    const pending = this.pendingResolvers.get(id);
    if (pending) {
      clearTimeout(pending.timer);
      this.pendingResolvers.delete(id);
      pending.resolve(decision === "approve");
    }

    this.events?.emit("approval", { action: "resolved", approval: req }, req.sandboxId);
    return req;
  }
}
