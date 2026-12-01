import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  startTwinBoxServer,
  loadScenarioFile,
  runScenario,
  type ChaosConfig,
  type CompiledTwinManifest,
  type PolicyConfig,
  type PolicyEvalInput,
  type PolicyEvalResult,
  type RunningTwinBoxServer,
  type ScenarioDefinition,
  type ScenarioRunResult,
  type StateDiff,
  type TraceRow,
  type TwinSeedPayload,
} from "@twinbox/core";

export interface TwinBoxStartOptions {
  port?: number;
  host?: string;
  dataDir?: string;
  sandboxId?: string;
  seed?: TwinSeedPayload;
  chaos?: ChaosConfig;
  policy?: PolicyConfig | string;
  staticDir?: string;
  cleanupOnClose?: boolean;
}

export class TwinBox {
  private readonly server: RunningTwinBoxServer;
  private readonly tempDir?: string;
  private readonly cleanupOnClose: boolean;
  private rpcId = 1;

  private constructor(
    server: RunningTwinBoxServer,
    tempDir?: string,
    cleanupOnClose = false,
  ) {
    this.server = server;
    this.tempDir = tempDir;
    this.cleanupOnClose = cleanupOnClose;
  }

  public static async start(options: TwinBoxStartOptions = {}): Promise<TwinBox> {
    let tempDir: string | undefined;
    let dataDir = options.dataDir;
    let cleanup = options.cleanupOnClose ?? false;

    if (!dataDir) {
      tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "twinbox-sdk-"));
      dataDir = tempDir;
      cleanup = options.cleanupOnClose ?? true;
    }

    const server = await startTwinBoxServer({
      port: options.port ?? 0,
      host: options.host ?? "127.0.0.1",
      dataDir,
      sandboxId: options.sandboxId ?? "default",
      chaosConfig: options.chaos,
      policyYaml: typeof options.policy === "string" ? options.policy : undefined,
      policyConfig: typeof options.policy === "object" ? options.policy : undefined,
      staticDir: options.staticDir,
    });

    if (options.seed) {
      server.runtime.store.seed(options.seed, { clear: false });
    }

    return new TwinBox(server, tempDir, cleanup);
  }

  public get url(): string {
    return this.server.url;
  }

  public get mcpUrl(): string {
    return this.server.mcpUrl;
  }

  public get port(): number {
    return this.server.port;
  }

  public get runtime() {
    return this.server.runtime;
  }

  public get env(): Record<string, string> {
    return {
      TWINBOX_URL: this.url,
      TWINBOX_MCP_URL: this.mcpUrl,
      GITHUB_API_URL: `${this.url}/twins/github`,
      STRIPE_API_URL: `${this.url}/twins/stripe`,
      SLACK_API_URL: `${this.url}/twins/slack`,
      LINEAR_API_URL: `${this.url}/twins/linear`,
    };
  }

  public seed(payload: TwinSeedPayload, clear = false): Record<string, number> {
    return this.server.runtime.store.seed(payload, { clear });
  }

  public snapshot(label: string) {
    return this.server.runtime.store.createSnapshot(label);
  }

  public reset(label: string) {
    const res = this.server.runtime.store.restoreSnapshot(label);
    this.server.runtime.chaos.reset();
    return res;
  }

  public diff(fromLabel: string): StateDiff {
    return this.server.runtime.store.computeStateDiff(fromLabel);
  }

  public state() {
    return this.server.runtime.store.getFullState();
  }

  public setChaos(config: ChaosConfig): ChaosConfig {
    return this.server.runtime.chaos.setConfig(config);
  }

  public setPolicy(policy: PolicyConfig | string): PolicyConfig {
    return typeof policy === "string"
      ? this.server.runtime.policy.setFromYaml(policy)
      : this.server.runtime.policy.setConfig(policy);
  }

  public evaluatePolicy(input: PolicyEvalInput): PolicyEvalResult {
    return this.server.runtime.policy.evaluate(input);
  }

  public compileTwin(params: {
    name: string;
    format?: "openapi" | "mcp";
    spec: string | Record<string, unknown>;
  }): CompiledTwinManifest {
    return this.server.runtime.compiler.compile(params);
  }

  public traces(limit = 200): TraceRow[] {
    return this.server.runtime.store.listTraces({ limit });
  }

  public async callMcp(
    toolName: string,
    args: Record<string, unknown> = {},
  ): Promise<{ result?: unknown; error?: { code: number; message: string; data?: unknown } }> {
    const res = await fetch(this.mcpUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: this.rpcId++,
        method: "tools/call",
        params: { name: toolName, arguments: args },
      }),
    });
    return (await res.json()) as {
      result?: unknown;
      error?: { code: number; message: string; data?: unknown };
    };
  }

  public async runScenario(
    scenarioOrPath: string | ScenarioDefinition,
    opts?: { agentCmd?: string; junitPath?: string; jsonPath?: string },
  ): Promise<ScenarioRunResult> {
    let scenario: ScenarioDefinition;
    let baseDir = process.cwd();
    if (typeof scenarioOrPath === "string") {
      const loaded = loadScenarioFile(scenarioOrPath);
      scenario = loaded.scenario;
      baseDir = loaded.baseDir;
    } else {
      scenario = scenarioOrPath;
    }

    return await runScenario({
      runtime: this.server.runtime,
      serverUrl: this.url,
      scenario,
      baseDir,
      agentCmd: opts?.agentCmd,
      junitPath: opts?.junitPath,
      jsonPath: opts?.jsonPath,
    });
  }

  public async close(): Promise<void> {
    await this.server.close();
    if (this.cleanupOnClose && this.tempDir && fs.existsSync(this.tempDir)) {
      fs.rmSync(this.tempDir, { recursive: true, force: true });
    }
  }
}

export * from "@twinbox/core";
