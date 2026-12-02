import { SqliteStore } from "../storage/sqlite-store.js";
import { EventBus } from "../events/event-bus.js";
import { ChaosEngine } from "../chaos/chaos-engine.js";
import { PolicyEngine } from "../policy/policy-engine.js";
import { ApprovalQueue } from "../approvals/approval-queue.js";
import { CloudAdapter } from "../cloud/adapter.js";
import { GithubTwin } from "../twins/github.js";
import { SlackTwin } from "../twins/slack.js";
import { StripeTwin } from "../twins/stripe.js";
import { LinearTwin } from "../twins/linear.js";
import { SpecCompiler } from "../compiler/spec-compiler.js";
import type { ChaosConfig, PolicyConfig, TraceRow } from "../types.js";

export interface TwinBoxRuntimeOptions {
  dataDir?: string;
  sandboxId?: string;
  policyYaml?: string;
  policyConfig?: PolicyConfig;
  chaosConfig?: ChaosConfig;
}

export class TwinBoxRuntime {
  public readonly dataDir: string;
  public readonly sandboxId: string;
  public readonly store: SqliteStore;
  public readonly events: EventBus;
  public readonly chaos: ChaosEngine;
  public readonly policy: PolicyEngine;
  public readonly approvals: ApprovalQueue;
  public readonly cloud: CloudAdapter;
  public readonly github: GithubTwin;
  public readonly slack: SlackTwin;
  public readonly stripe: StripeTwin;
  public readonly linear: LinearTwin;
  public readonly compiler: SpecCompiler;
  public activeRunId = "";

  constructor(options: TwinBoxRuntimeOptions = {}) {
    this.dataDir = options.dataDir ?? process.env.TWINBOX_DATA_DIR ?? ".twinbox";
    this.sandboxId = options.sandboxId ?? "default";
    this.store = new SqliteStore(this.dataDir, this.sandboxId);
    this.events = new EventBus();

    const persistedChaos = this.store.loadChaosConfig<ChaosConfig>();
    this.chaos = new ChaosEngine(options.chaosConfig ?? persistedChaos ?? undefined);

    const persistedPolicy = this.store.loadPolicyYaml();
    const policyOpts = { budgetStore: this.store };
    if (options.policyYaml) {
      this.policy = new PolicyEngine(options.policyYaml, policyOpts);
    } else if (options.policyConfig) {
      this.policy = new PolicyEngine(options.policyConfig, policyOpts);
    } else if (persistedPolicy) {
      this.policy = new PolicyEngine(persistedPolicy, policyOpts);
    } else {
      this.policy = new PolicyEngine(undefined, policyOpts);
    }

    this.approvals = new ApprovalQueue(this.events);
    this.cloud = new CloudAdapter(this.dataDir);
    this.github = new GithubTwin(this.store);
    this.slack = new SlackTwin(this.store);
    this.stripe = new StripeTwin(this.store);
    this.linear = new LinearTwin(this.store);
    this.compiler = new SpecCompiler(this.store);
  }

  public recordTrace(
    trace: Omit<TraceRow, "seq" | "run_id" | "timestamp_ms"> & {
      run_id?: string;
      timestamp_ms?: number;
    },
  ): TraceRow {
    const saved = this.store.insertTrace({
      ...trace,
      run_id: trace.run_id ?? this.activeRunId,
      timestamp_ms: trace.timestamp_ms ?? Date.now(),
    });
    this.events.emit("trace", saved, this.sandboxId);
    return saved;
  }

  public close(): void {
    this.store.close();
  }
}
