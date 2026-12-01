#!/usr/bin/env -S node --experimental-sqlite --no-warnings
import { spawn } from "node:child_process";

async function ensureSqliteAndRun(): Promise<void> {
  try {
    await import("node:sqlite");
  } catch (err) {
    const code = (err as { code?: string })?.code;
    if (code === "ERR_UNKNOWN_BUILTIN_MODULE" && !process.env.TWINBOX_SQLITE_REEXEC) {
      const child = spawn(
        process.execPath,
        ["--experimental-sqlite", "--no-warnings", ...process.argv.slice(1)],
        {
          stdio: "inherit",
          env: { ...process.env, TWINBOX_SQLITE_REEXEC: "1" },
        },
      );
      for (const sig of ["SIGINT", "SIGTERM"] as const) {
        process.on(sig, () => {
          try {
            child.kill(sig);
          } catch {
            // Ignore
          }
        });
      }
      child.on("exit", (exitCode, signal) => {
        if (signal) {
          process.kill(process.pid, signal);
        } else {
          process.exit(exitCode ?? 1);
        }
      });
      return;
    }
    throw err;
  }

  const { runCli } = await import("./cli.js");
  await runCli(process.argv);
}

ensureSqliteAndRun().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
