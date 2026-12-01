import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { SqliteStore, DOMAIN_TABLES } from "../src/index.js";

const tmpDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "twinbox-store-test-"));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("SqliteStore", () => {
  it("initializes all 13 canonical tables and supports seeding", () => {
    const dir = makeTempDir();
    const store = new SqliteStore(dir, "default");

    const tables = store.connection
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
      .all() as Array<{ name: string }>;
    const names = new Set(tables.map((t) => t.name));

    for (const t of [...DOMAIN_TABLES, "traces", "runs"]) {
      expect(names.has(t)).toBe(true);
    }

    const seeded = store.seed({
      github: {
        repos: [{ owner: "acme", name: "billing" }],
        issues: [{ owner: "acme", repo: "billing", number: 42, title: "Test issue", body: "Body" }],
      },
      stripe: {
        charges: [{ id: "ch_1", amount: 5000, currency: "usd" }],
      },
      slack: {
        channels: [{ id: "C_GEN", name: "general" }],
      },
      linear: {
        issues: [{ id: "lin_1", identifier: "ENG-1", title: "Linear test" }],
      },
      custom: [
        { twin: "crm", entity: "contacts", id: "cnt_1", data: { name: "Ada", email: "ada@example.com" } },
      ],
    });

    expect(seeded.github_repos).toBe(1);
    expect(seeded.github_issues).toBe(1);
    expect(seeded.stripe_charges).toBe(1);
    expect(seeded.slack_channels).toBe(1);
    expect(seeded.linear_issues).toBe(1);
    expect(seeded.custom_records).toBe(1);

    const state = store.getFullState();
    expect(state.github_issues).toHaveLength(1);
    expect(state.custom_records).toHaveLength(1);
    store.close();
  });

  it("snapshots, computes exact added/modified/removed state diffs, and resets atomically", () => {
    const dir = makeTempDir();
    const store = new SqliteStore(dir, "default");

    store.seed({
      github: {
        issues: [
          { owner: "acme", repo: "app", number: 1, title: "Initial", body: "v1", state: "open" },
          { owner: "acme", repo: "app", number: 2, title: "To delete", body: "bye", state: "open" },
        ],
      },
    });

    const snap = store.createSnapshot("baseline");
    expect(snap.label).toBe("baseline");
    expect(store.listSnapshots()).toEqual(["baseline"]);
    expect(store.listSnapshotInfo()[0]?.sizeBytes).toBeGreaterThan(0);

    // Mutate: modify issue #1, delete issue #2, add issue #3
    store.connection
      .prepare("UPDATE github_issues SET title = 'Modified' WHERE number = 1")
      .run();
    store.connection.prepare("DELETE FROM github_issues WHERE number = 2").run();
    store.connection
      .prepare(
        "INSERT INTO github_issues (owner, repo, number, title, body, state, labels_json, author, created_at, updated_at) VALUES ('acme', 'app', 3, 'Added', '', 'open', '[]', 'bot', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
      )
      .run();

    const diff = store.computeStateDiff("baseline");
    expect(diff.from).toBe("baseline");
    expect(diff.tables.github_issues.added).toHaveLength(1);
    expect(diff.tables.github_issues.added[0]?.title).toBe("Added");
    expect(diff.tables.github_issues.modified).toHaveLength(1);
    expect(diff.tables.github_issues.modified[0]?.before.title).toBe("Initial");
    expect(diff.tables.github_issues.modified[0]?.after.title).toBe("Modified");
    expect(diff.tables.github_issues.removed).toHaveLength(1);
    expect(diff.tables.github_issues.removed[0]?.title).toBe("To delete");

    // Restore snapshot and verify clean rollback
    const restored = store.restoreSnapshot("baseline");
    expect(restored.label).toBe("baseline");

    const rowsAfter = store.getTableRows("github_issues");
    expect(rowsAfter).toHaveLength(2);
    expect(rowsAfter.find((r) => r.number === 1)?.title).toBe("Initial");
    expect(rowsAfter.find((r) => r.number === 2)?.title).toBe("To delete");

    const emptyDiff = store.computeStateDiff("baseline");
    expect(emptyDiff.tables.github_issues.added).toHaveLength(0);
    expect(emptyDiff.tables.github_issues.modified).toHaveLength(0);
    expect(emptyDiff.tables.github_issues.removed).toHaveLength(0);

    store.close();
  });
});
