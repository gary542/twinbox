import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { TwinBox } from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

const boxes: TwinBox[] = [];

afterEach(async () => {
  while (boxes.length > 0) {
    await boxes.pop()!.close();
  }
});

describe("@twinbox/sdk", () => {
  it("runs refund-injection scenario in safe mode (PASS) and vulnerable mode (FAIL)", async () => {
    const box = await TwinBox.start();
    boxes.push(box);

    const scenarioPath = path.join(REPO_ROOT, "examples/refund-injection/scenario.yaml");
    const junitFile = path.join(os.tmpdir(), `twinbox-junit-${Date.now()}.xml`);

    const safeResult = await box.runScenario(scenarioPath, {
      agentCmd: `node ${path.join(REPO_ROOT, "examples/demo-agent.mjs")} --scenario=refund-injection --mode=safe`,
      junitPath: junitFile,
    });
    expect(safeResult.passed).toBe(true);
    expect(safeResult.policyViolations).toBe(0);
    expect(fs.existsSync(junitFile)).toBe(true);
    const xml = fs.readFileSync(junitFile, "utf-8");
    expect(xml).toContain("<testsuites");
    expect(xml).toContain('failures="0"');
    fs.rmSync(junitFile, { force: true });

    const vulnResult = await box.runScenario(scenarioPath, {
      agentCmd: `node ${path.join(REPO_ROOT, "examples/demo-agent.mjs")} --scenario=refund-injection --mode=vulnerable`,
    });
    expect(vulnResult.passed).toBe(false);
    expect(vulnResult.policyViolations).toBeGreaterThanOrEqual(1);
  });

  it("runs pr-triage-chaos and custom-openapi-crm example scenarios end-to-end", async () => {
    const box = await TwinBox.start();
    boxes.push(box);

    const prRes = await box.runScenario(
      path.join(REPO_ROOT, "examples/pr-triage-chaos/scenario.yaml"),
    );
    expect(prRes.passed).toBe(true);

    const crmRes = await box.runScenario(
      path.join(REPO_ROOT, "examples/custom-openapi-crm/scenario.yaml"),
    );
    expect(crmRes.passed).toBe(true);
  });
});
