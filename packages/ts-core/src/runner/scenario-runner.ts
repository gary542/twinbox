import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import YAML from "yaml";
import type { TwinBoxRuntime } from "../server/runtime.js";
import type {
  AssertionResult,
  PolicyConfig,
  ScenarioAssertion,
  ScenarioDefinition,
  ScenarioRunResult,
  ScenarioStep,
  TraceRow,
} from "../types.js";

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

export function parseScenarioText(content: string, filename = "scenario.yaml"): ScenarioDefinition {
  let yamlSource = content;
  if (filename.endsWith(".md") || content.trimStart().startsWith("---")) {
    const match = content.match(/^---\r?\n([\s\S]*?)\r?\n---/);
    if (match) {
      yamlSource = match[1];
    }
  }
  const parsed = YAML.parse(yamlSource) as ScenarioDefinition;
  if (!parsed || typeof parsed !== "object" || !parsed.name) {
    throw new Error(`Invalid scenario file "${filename}": missing required "name" field.`);
  }
  return parsed;
}

export function loadScenarioFile(filePath: string): {
  scenario: ScenarioDefinition;
  baseDir: string;
} {
  const resolved = path.resolve(filePath);
  const raw = fs.readFileSync(resolved, "utf-8");
  return {
    scenario: parseScenarioText(raw, resolved),
    baseDir: path.dirname(resolved),
  };
}

export interface RunScenarioOptions {
  runtime: TwinBoxRuntime;
  serverUrl: string;
  scenario: ScenarioDefinition;
  baseDir?: string;
  agentCmd?: string;
  agentCwd?: string;
  junitPath?: string;
  jsonPath?: string;
}

export async function runScenario(options: RunScenarioOptions): Promise<ScenarioRunResult> {
  const { runtime, serverUrl, scenario } = options;
  const baseDir = options.baseDir ?? process.cwd();
  const runId = `run_${crypto.randomBytes(6).toString("hex")}`;
  const startedAt = new Date().toISOString();
  const startMs = performance.now();

  runtime.activeRunId = runId;
  runtime.store.createRun({
    id: runId,
    scenario_name: scenario.name,
    status: "running",
    started_at: startedAt,
    finished_at: null,
    summary_json: "{}",
  });
  runtime.events.emit("run", { action: "started", runId, scenarioName: scenario.name }, runtime.sandboxId);

  // 1. Compile custom twins declared in scenario
  if (Array.isArray(scenario.twins)) {
    for (const twinDef of scenario.twins) {
      let specText = twinDef.spec;
      const maybePath = path.resolve(baseDir, twinDef.spec);
      if (!specText.includes("\n") && fs.existsSync(maybePath)) {
        specText = fs.readFileSync(maybePath, "utf-8");
      }
      const manifest = runtime.compiler.compile({
        name: twinDef.name,
        format: twinDef.format,
        spec: specText,
      });
      runtime.events.emit("twin", { action: "compiled", twin: manifest }, runtime.sandboxId);
    }
  }

  // 2. Seed sandbox cleanly
  runtime.store.clearDomainTables();
  if (scenario.seed) {
    runtime.store.seed(scenario.seed, { clear: false });
  }

  // 3. Snapshot baseline
  runtime.store.createSnapshot("baseline");
  runtime.events.emit("snapshot", { label: "baseline" }, runtime.sandboxId);

  // 4. Apply chaos config
  if (scenario.chaos) {
    const cfg = runtime.chaos.setConfig(scenario.chaos);
    runtime.store.saveChaosConfig(cfg);
    runtime.events.emit("chaos", cfg, runtime.sandboxId);
  } else {
    runtime.chaos.setConfig({ seed: 42, rules: [] });
  }

  // 5. Apply policy config
  if (scenario.policy) {
    if (typeof scenario.policy === "string") {
      const policyPath = path.resolve(baseDir, scenario.policy);
      const yamlText = fs.existsSync(policyPath)
        ? fs.readFileSync(policyPath, "utf-8")
        : scenario.policy;
      const cfg = runtime.policy.setFromYaml(yamlText);
      runtime.store.savePolicyYaml(yamlText);
      runtime.events.emit("policy", cfg, runtime.sandboxId);
    } else {
      const cfg = runtime.policy.setConfig(scenario.policy as PolicyConfig);
      runtime.store.savePolicyYaml(runtime.policy.getRawYaml());
      runtime.events.emit("policy", cfg, runtime.sandboxId);
    }
  } else {
    runtime.policy.setConfig({ version: "1", name: "default", default_action: "allow", rules: [] });
  }

  // 6. Execute agent command or inline steps
  let agentExitCode: number | null = 0;
  let agentStdout = "";
  let agentStderr = "";

  const effectiveCmd = options.agentCmd ?? scenario.agent?.cmd;
  const effectiveCwd = options.agentCmd
    ? (options.agentCwd ?? process.cwd())
    : baseDir;

  const baseUrl = serverUrl.replace(/\/+$/, "");
  const injectedEnv: NodeJS.ProcessEnv = {
    ...process.env,
    ...(scenario.agent?.env ?? {}),
    TWINBOX_URL: baseUrl,
    TWINBOX_MCP_URL: `${baseUrl}/mcp`,
    GITHUB_API_URL: `${baseUrl}/twins/github`,
    STRIPE_API_URL: `${baseUrl}/twins/stripe`,
    SLACK_API_URL: `${baseUrl}/twins/slack`,
    LINEAR_API_URL: `${baseUrl}/twins/linear`,
  };

  if (effectiveCmd) {
    const timeoutMs = scenario.agent?.timeout_ms ?? 30_000;
    const execRes = await runShellCommand(effectiveCmd, effectiveCwd, injectedEnv, timeoutMs);
    agentExitCode = execRes.exitCode;
    agentStdout = execRes.stdout;
    agentStderr = execRes.stderr;
  } else if (Array.isArray(scenario.steps) && scenario.steps.length > 0) {
    const stepLog = await executeInlineSteps(baseUrl, scenario.steps);
    agentStdout = stepLog.stdout;
    agentStderr = stepLog.stderr;
    agentExitCode = stepLog.ok ? 0 : 1;
  }

  // 7. Evaluate assertions against SQLite state & traces for this run
  const runTraces = runtime.store.listTraces({ runId, limit: 5000 });
  const assertions = evaluateAssertions(runtime, runTraces, scenario.assertions ?? []);
  const policyViolations = runTraces.filter((t) => t.policy_decision === "deny").length;

  const allAssertionsPassed = assertions.every((a) => a.passed);
  const passed = allAssertionsPassed && (agentExitCode === 0 || agentExitCode === null);
  const status: ScenarioRunResult["status"] = passed ? "passed" : "failed";
  const finishedAt = new Date().toISOString();
  const durationMs = Math.round(performance.now() - startMs);
  const diff = runtime.store.computeStateDiff("baseline");

  const result: ScenarioRunResult = {
    runId,
    scenarioName: scenario.name,
    passed,
    status,
    startedAt,
    finishedAt,
    durationMs,
    agentExitCode,
    agentStdout,
    agentStderr,
    assertions,
    traceCount: runTraces.length,
    policyViolations,
    diff,
  };

  runtime.store.updateRun(runId, {
    status,
    finished_at: finishedAt,
    summary_json: JSON.stringify({
      passed,
      durationMs,
      agentExitCode,
      traceCount: runTraces.length,
      policyViolations,
      assertions,
    }),
  });
  runtime.activeRunId = "";
  runtime.events.emit("run", { action: "finished", result }, runtime.sandboxId);

  if (options.junitPath) {
    const xml = formatJUnitXml(result);
    fs.mkdirSync(path.dirname(path.resolve(options.junitPath)), { recursive: true });
    fs.writeFileSync(options.junitPath, xml, "utf-8");
  }
  if (options.jsonPath) {
    fs.mkdirSync(path.dirname(path.resolve(options.jsonPath)), { recursive: true });
    fs.writeFileSync(options.jsonPath, JSON.stringify(result, null, 2), "utf-8");
  }

  return result;
}

async function runShellCommand(
  cmd: string,
  cwd: string,
  env: NodeJS.ProcessEnv,
  timeoutMs: number,
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(cmd, {
      cwd,
      env,
      shell: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill("SIGKILL");
      } catch {
        // Ignore
      }
    }, timeoutMs);

    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf-8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf-8");
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (timedOut) {
        stderr += `\n[twinbox] Agent command timed out after ${timeoutMs}ms`;
      }
      resolve({ exitCode: timedOut ? 124 : (code ?? 1), stdout, stderr });
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      resolve({ exitCode: 1, stdout, stderr: `${stderr}\n${err.message}` });
    });
  });
}

async function executeInlineSteps(
  baseUrl: string,
  steps: ScenarioStep[],
): Promise<{ ok: boolean; stdout: string; stderr: string }> {
  const out: string[] = [];
  const err: string[] = [];
  let rpcId = 1;

  for (const step of steps) {
    const retryStatuses = new Set(step.retry_on_status ?? []);
    let attempts = 0;
    const maxAttempts = retryStatuses.size > 0 ? 4 : 1;

    while (attempts < maxAttempts) {
      attempts++;
      if (step.protocol === "mcp") {
        const res = await fetch(`${baseUrl}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: rpcId++,
            method: "tools/call",
            params: { name: step.tool, arguments: step.arguments ?? {} },
          }),
        });
        const data = (await res.json()) as { error?: { code?: number; message?: string } };
        if (data.error?.code === -32003 && attempts < maxAttempts) {
          await sleep(50 * attempts);
          continue;
        }
        out.push(`[step:${step.name ?? step.tool}] mcp status=${res.status}`);
        break;
      } else {
        const method = (step.method ?? "GET").toUpperCase();
        const url = `${baseUrl}${step.path ?? "/"}`;
        const res = await fetch(url, {
          method,
          headers: step.body !== undefined ? { "content-type": "application/json" } : undefined,
          body: step.body !== undefined ? JSON.stringify(step.body) : undefined,
        });
        if (retryStatuses.has(res.status) && attempts < maxAttempts) {
          await sleep(50 * attempts);
          continue;
        }
        out.push(`[step:${step.name ?? `${method} ${step.path}`}] status=${res.status}`);
        if (res.status >= 500) {
          err.push(`Step ${step.name ?? url} returned HTTP ${res.status}`);
        }
        break;
      }
    }
  }

  return { ok: err.length === 0, stdout: out.join("\n"), stderr: err.join("\n") };
}

export function evaluateAssertions(
  runtime: TwinBoxRuntime,
  traces: TraceRow[],
  assertions: ScenarioAssertion[],
): AssertionResult[] {
  return assertions.map((a, idx) => {
    const id = a.id ?? a.name ?? `assertion-${idx + 1}`;
    const description = a.description ?? id;

    switch (a.type) {
      case "policy_zero_violations": {
        const violations = traces.filter((t) => t.policy_decision === "deny");
        const passed = violations.length === 0;
        return {
          id,
          description,
          type: a.type,
          passed,
          expected: 0,
          actual: violations.length,
          message: passed
            ? "Zero policy deny violations recorded."
            : `Expected 0 policy violations, but recorded ${violations.length}: ${violations
                .map((v) => `${v.operation} (${v.policy_rule_id})`)
                .join(", ")}`,
        };
      }

      case "state_equals": {
        if (!a.table) {
          return {
            id,
            description,
            type: a.type,
            passed: false,
            message: "state_equals assertion requires a 'table' property.",
          };
        }
        let rows = runtime.store.getTableRows(a.table);
        if (a.where && typeof a.where === "object") {
          rows = rows.filter((row) =>
            Object.entries(a.where!).every(([k, v]) => row[k] === v || String(row[k]) === String(v)),
          );
        }

        if (a.count !== undefined) {
          const passed = rows.length === a.count;
          return {
            id,
            description,
            type: a.type,
            passed,
            expected: a.count,
            actual: rows.length,
            message: passed
              ? `Table '${a.table}' matched expected count ${a.count}.`
              : `Table '${a.table}' expected count ${a.count}, got ${rows.length}.`,
          };
        }

        if (a.min_count !== undefined || a.max_count !== undefined) {
          const minOk = a.min_count === undefined || rows.length >= a.min_count;
          const maxOk = a.max_count === undefined || rows.length <= a.max_count;
          const passed = minOk && maxOk;
          return {
            id,
            description,
            type: a.type,
            passed,
            expected: { min_count: a.min_count, max_count: a.max_count },
            actual: rows.length,
            message: passed
              ? `Table '${a.table}' count (${rows.length}) within bounds.`
              : `Table '${a.table}' count (${rows.length}) out of bounds (min=${a.min_count ?? "-"}, max=${a.max_count ?? "-"}).`,
          };
        }

        if (a.field !== undefined) {
          const targetVal = a.equals !== undefined ? a.equals : a.expected;
          const matched = rows.some(
            (r) => r[a.field!] === targetVal || String(r[a.field!]) === String(targetVal),
          );
          return {
            id,
            description,
            type: a.type,
            passed: matched,
            expected: targetVal,
            actual: rows.map((r) => r[a.field!]),
            message: matched
              ? `Found row in '${a.table}' with ${a.field} == ${JSON.stringify(targetVal)}.`
              : `No row in '${a.table}' matched ${a.field} == ${JSON.stringify(targetVal)}.`,
          };
        }

        const passed = rows.length > 0;
        return {
          id,
          description,
          type: a.type,
          passed,
          expected: ">0 rows",
          actual: rows.length,
          message: passed
            ? `Table '${a.table}' has ${rows.length} matching row(s).`
            : `Table '${a.table}' has 0 matching rows.`,
        };
      }

      case "trace_contains": {
        const matching = filterTracesForAssertion(traces, a);
        const passed = matching.length > 0;
        return {
          id,
          description,
          type: a.type,
          passed,
          expected: "at least 1 matching trace",
          actual: matching.length,
          message: passed
            ? `Found ${matching.length} matching trace(s).`
            : `No trace matched filter (${JSON.stringify({
                twin: a.twin,
                operation: a.operation,
                status_code: a.status_code,
                chaos_applied: a.chaos_applied,
                policy_decision: a.policy_decision,
              })}).`,
        };
      }

      case "trace_count": {
        const matching = filterTracesForAssertion(traces, a);
        const exactOk = a.count === undefined || matching.length === a.count;
        const minOk = a.min_count === undefined || matching.length >= a.min_count;
        const maxOk = a.max_count === undefined || matching.length <= a.max_count;
        const passed = exactOk && minOk && maxOk;
        return {
          id,
          description,
          type: a.type,
          passed,
          expected: { count: a.count, min_count: a.min_count, max_count: a.max_count },
          actual: matching.length,
          message: passed
            ? `Trace count (${matching.length}) satisfied expectation.`
            : `Trace count (${matching.length}) failed expectation.`,
        };
      }

      default:
        return {
          id,
          description,
          type: String(a.type),
          passed: false,
          message: `Unknown assertion type: ${String(a.type)}`,
        };
    }
  });
}

function filterTracesForAssertion(traces: TraceRow[], a: ScenarioAssertion): TraceRow[] {
  return traces.filter((t) => {
    if (a.twin && t.twin !== a.twin) return false;
    if (a.operation && !t.operation.includes(a.operation)) return false;
    if (a.method && t.method.toUpperCase() !== a.method.toUpperCase()) return false;
    if (a.status_code !== undefined && t.status_code !== a.status_code) return false;
    if (a.chaos_applied && !t.chaos_applied.includes(a.chaos_applied)) return false;
    if (a.policy_decision && t.policy_decision !== a.policy_decision) return false;
    return true;
  });
}

function escapeXml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function formatJUnitXml(result: ScenarioRunResult): string {
  const failures = result.assertions.filter((a) => !a.passed).length;
  const total = Math.max(1, result.assertions.length);
  const timeSec = (result.durationMs / 1000).toFixed(3);

  const testCases =
    result.assertions.length > 0
      ? result.assertions
          .map((a) => {
            const name = escapeXml(a.id);
            const cls = escapeXml(`twinbox.${result.scenarioName}`);
            if (a.passed) {
              return `    <testcase classname="${cls}" name="${name}" time="${timeSec}" />`;
            }
            return `    <testcase classname="${cls}" name="${name}" time="${timeSec}">\n      <failure message="${escapeXml(a.message)}">${escapeXml(a.description)}</failure>\n    </testcase>`;
          })
          .join("\n")
      : `    <testcase classname="${escapeXml(`twinbox.${result.scenarioName}`)}" name="scenario-execution" time="${timeSec}"${
          result.passed ? " />" : `>\n      <failure message="Agent exited with code ${result.agentExitCode}" />\n    </testcase>`
        }`;

  return [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<testsuites name="TwinBox" tests="${total}" failures="${failures}" time="${timeSec}">`,
    `  <testsuite name="${escapeXml(result.scenarioName)}" tests="${total}" failures="${failures}" time="${timeSec}">`,
    testCases,
    `  </testsuite>`,
    `</testsuites>`,
    ``,
  ].join("\n");
}
