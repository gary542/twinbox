import crypto from "node:crypto";
import type { EventBus } from "../events/event-bus.js";
import type { ApprovalRequest } from "../types.js";

interface PendingResolver {
  resolve: (approved: boolean) => void;
  timer: ReturnType<typeof setTimeout>;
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
    ruleId: string;
    message: string;
    timeoutMs?: number;
  }): { request: ApprovalRequest; decisionPromise: Promise<boolean> } {
    const id = `apr_${crypto.randomBytes(6).toString("hex")}`;
    const request: ApprovalRequest = {
      id,
      sandboxId: params.sandboxId,
      tool: params.tool,
      route: params.route,
      twin: params.twin,
      args: params.args,
      ruleId: params.ruleId,
      message: params.message,
      status: "pending",
      createdAt: new Date().toISOString(),
    };
    this.approvals.set(id, request);
    this.events?.emit("approval", { action: "created", approval: request }, params.sandboxId);

    const timeoutMs = params.timeoutMs ?? 15_000;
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
      // Do not keep Node event loop alive solely for pending timeout
      timer.unref?.();
      this.pendingResolvers.set(id, { resolve, timer });
    });

    return { request, decisionPromise };
  }

  public resolve(
    id: string,
    decision: "approve" | "deny",
    reason?: string,
  ): ApprovalRequest | null {
    const req = this.approvals.get(id);
    if (!req) return null;
    if (req.status !== "pending") return req;

    const approved = decision === "approve";
    req.status = approved ? "approved" : "denied";
    req.resolvedAt = new Date().toISOString();
    req.reason = reason ?? (approved ? "Approved via TwinBox Studio" : "Denied via TwinBox Studio");

    const waiter = this.pendingResolvers.get(id);
    if (waiter) {
      clearTimeout(waiter.timer);
      this.pendingResolvers.delete(id);
      waiter.resolve(approved);
    }

    this.events?.emit("approval", { action: req.status, approval: req }, req.sandboxId);
    return req;
  }
}
