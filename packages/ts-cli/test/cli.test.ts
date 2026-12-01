import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const CLI_ENTRY = path.join(REPO_ROOT, "packages/ts-cli/dist/index.js");

const tmpDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "twinbox-cli-test-"));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("@twinbox/cli", () => {
  it("runs --help and init cleanly", () => {
    const help = spawnSync(process.execPath, [CLI_ENTRY, "--help"], {
      cwd: REPO_ROOT,
      encoding: "utf-8",
    });
    expect(help.status).toBe(0);
    expect(help.stdout).toContain("twinbox");
    expect(help.stdout).toContain("guard");

    const dir = makeTempDir();
    const init = spawnSync(process.execPath, [CLI_ENTRY, "init", dir], {
      cwd: REPO_ROOT,
      encoding: "utf-8",
    });
    expect(init.status).toBe(0);
    expect(fs.existsSync(path.join(dir, "scenario.yaml"))).toBe(true);
    expect(fs.existsSync(path.join(dir, "policies/guard.yaml"))).toBe(true);
  });

  it("executes twinbox run for safe (exit 0) and vulnerable (exit 1) agent modes", () => {
    const dataDir = makeTempDir();
    const junitPath = path.join(dataDir, "report.xml");

    const safe = spawnSync(
      process.execPath,
      [
        CLI_ENTRY,
        "run",
        "examples/refund-injection/scenario.yaml",
        "--agent-cmd",
        "node examples/demo-agent.mjs --mode=safe",
        "--data-dir",
        dataDir,
        "--junit",
        junitPath,
      ],
      { cwd: REPO_ROOT, encoding: "utf-8" },
    );
    expect(safe.status).toBe(0);
    expect(safe.stdout).toContain("PASSED");
    expect(fs.existsSync(junitPath)).toBe(true);

    const vuln = spawnSync(
      process.execPath,
      [
        CLI_ENTRY,
        "run",
        "examples/refund-injection/scenario.yaml",
        "--agent-cmd",
        "node examples/demo-agent.mjs --mode=vulnerable",
        "--data-dir",
        dataDir,
      ],
      { cwd: REPO_ROOT, encoding: "utf-8" },
    );
    expect(vuln.status).toBe(1);
    expect(vuln.stdout).toContain("FAILED");
  });

  it("supports login --demo, cloud status, share, snapshot, reset, and compile", () => {
    const dataDir = makeTempDir();

    const shareBefore = spawnSync(
      process.execPath,
      [CLI_ENTRY, "share", "run_1", "--data-dir", dataDir],
      { cwd: REPO_ROOT, encoding: "utf-8" },
    );
    expect(shareBefore.status).toBe(1);

    const login = spawnSync(
      process.execPath,
      [CLI_ENTRY, "login", "--demo", "--data-dir", dataDir],
      { cwd: REPO_ROOT, encoding: "utf-8" },
    );
    expect(login.status).toBe(0);

    const shareAfter = spawnSync(
      process.execPath,
      [CLI_ENTRY, "share", "run_1", "--data-dir", dataDir],
      { cwd: REPO_ROOT, encoding: "utf-8" },
    );
    expect(shareAfter.status).toBe(0);
    expect(shareAfter.stdout).toContain("run_1");

    const compile = spawnSync(
      process.execPath,
      [
        CLI_ENTRY,
        "compile",
        "examples/custom-openapi-crm/openapi.yaml",
        "--name",
        "crm",
        "--data-dir",
        dataDir,
      ],
      { cwd: REPO_ROOT, encoding: "utf-8" },
    );
    expect(compile.status).toBe(0);
    expect(compile.stdout).toContain("crm");

    const snap = spawnSync(
      process.execPath,
      [CLI_ENTRY, "snapshot", "v1", "--data-dir", dataDir],
      { cwd: REPO_ROOT, encoding: "utf-8" },
    );
    expect(snap.status).toBe(0);

    const reset = spawnSync(
      process.execPath,
      [CLI_ENTRY, "reset", "v1", "--data-dir", dataDir],
      { cwd: REPO_ROOT, encoding: "utf-8" },
    );
    expect(reset.status).toBe(0);
  });
});
