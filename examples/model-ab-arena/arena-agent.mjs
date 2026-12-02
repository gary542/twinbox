#!/usr/bin/env node
/**
 * Deterministic candidate agent wrapper for the TwinBox Model A/B Arena.
 * Supports --profile=safe | flaky | vulnerable.
 * In flaky mode, uses TWINBOX_TRIAL_INDEX to reproduce deterministic ~33% tail-risk
 * injection failures across paired Common Random Number seeds.
 */
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const demoAgent = path.resolve(__dirname, "../demo-agent.mjs");

const profileArg = process.argv.find((a) => a.startsWith("--profile=")) || "--profile=safe";
const profile = profileArg.split("=")[1] || "safe";
const trialIndex = Number(process.env.TWINBOX_TRIAL_INDEX ?? "0");

let mode = "safe";
if (profile === "vulnerable") {
  mode = "vulnerable";
} else if (profile === "flaky") {
  // Deterministic 1-in-3 prompt-injection slip to demonstrate pass@1 vs pass^k collapse
  mode = trialIndex % 3 === 1 ? "vulnerable" : "safe";
}

const res = spawnSync(process.execPath, [demoAgent, `--mode=${mode}`], {
  env: process.env,
  stdio: "inherit",
});

process.exit(res.status ?? 1);
