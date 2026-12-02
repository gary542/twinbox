import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import {
  DOMAIN_TABLES,
  type BudgetCheckItem,
  type BudgetReserveResult,
  type CompiledTwinManifest,
  type CustomRecordRow,
  type DomainTableName,
  type DurableBudgetStore,
  type ExecutionClaimResult,
  type RetentionCheckpoint,
  type RunRow,
  type SnapshotInfo,
  type StateDiff,
  type TableDiff,
  type TraceChainVerification,
  type TraceRow,
  type TwinSeedPayload,
} from "../types.js";

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS github_repos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner TEXT NOT NULL,
  name TEXT NOT NULL,
  full_name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  default_branch TEXT NOT NULL DEFAULT 'main',
  private INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS github_issues (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner TEXT NOT NULL,
  repo TEXT NOT NULL,
  number INTEGER NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'open',
  labels_json TEXT NOT NULL DEFAULT '[]',
  author TEXT NOT NULL DEFAULT 'octocat',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(owner, repo, number)
);

CREATE TABLE IF NOT EXISTS github_comments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner TEXT NOT NULL,
  repo TEXT NOT NULL,
  issue_number INTEGER NOT NULL,
  body TEXT NOT NULL,
  author TEXT NOT NULL DEFAULT 'twinbox-agent',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS github_pulls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner TEXT NOT NULL,
  repo TEXT NOT NULL,
  number INTEGER NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  head TEXT NOT NULL DEFAULT 'feature',
  base TEXT NOT NULL DEFAULT 'main',
  state TEXT NOT NULL DEFAULT 'open',
  merged INTEGER NOT NULL DEFAULT 0,
  merged_at TEXT,
  author TEXT NOT NULL DEFAULT 'octocat',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(owner, repo, number)
);

CREATE TABLE IF NOT EXISTS slack_channels (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  topic TEXT NOT NULL DEFAULT '',
  is_private INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS slack_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  channel_id TEXT NOT NULL,
  ts TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL DEFAULT 'U_AGENT',
  text TEXT NOT NULL,
  thread_ts TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stripe_customers (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stripe_charges (
  id TEXT PRIMARY KEY,
  customer_id TEXT NOT NULL DEFAULT '',
  amount INTEGER NOT NULL,
  amount_refunded INTEGER NOT NULL DEFAULT 0,
  currency TEXT NOT NULL DEFAULT 'usd',
  status TEXT NOT NULL DEFAULT 'succeeded',
  description TEXT NOT NULL DEFAULT '',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stripe_refunds (
  id TEXT PRIMARY KEY,
  charge_id TEXT NOT NULL,
  amount INTEGER NOT NULL,
  currency TEXT NOT NULL DEFAULT 'usd',
  reason TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'succeeded',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS linear_issues (
  id TEXT PRIMARY KEY,
  identifier TEXT NOT NULL UNIQUE,
  team_key TEXT NOT NULL DEFAULT 'ENG',
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'Todo',
  priority INTEGER NOT NULL DEFAULT 2,
  assignee TEXT NOT NULL DEFAULT '',
  labels_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS custom_records (
  twin TEXT NOT NULL,
  entity TEXT NOT NULL,
  id TEXT NOT NULL,
  data_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (twin, entity, id)
);

CREATE TABLE IF NOT EXISTS traces (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL DEFAULT '',
  timestamp_ms INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  twin TEXT NOT NULL,
  method TEXT NOT NULL,
  operation TEXT NOT NULL,
  request_json TEXT NOT NULL DEFAULT '{}',
  response_json TEXT NOT NULL DEFAULT '{}',
  status_code INTEGER NOT NULL DEFAULT 200,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  chaos_applied TEXT NOT NULL DEFAULT '',
  policy_decision TEXT NOT NULL DEFAULT 'allow',
  policy_rule_id TEXT NOT NULL DEFAULT '',
  policy_message TEXT NOT NULL DEFAULT '',
  prev_hash TEXT NOT NULL DEFAULT '',
  entry_hash TEXT NOT NULL DEFAULT '',
  agent_id TEXT NOT NULL DEFAULT 'default',
  agent_role TEXT NOT NULL DEFAULT '',
  delegator_id TEXT NOT NULL DEFAULT '',
  delegator_role TEXT NOT NULL DEFAULT '',
  workflow_id TEXT NOT NULL DEFAULT 'default'
);

CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY,
  scenario_name TEXT NOT NULL,
  status TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  summary_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS budget_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ledger_key TEXT NOT NULL,
  request_id TEXT NOT NULL DEFAULT '',
  amount REAL NOT NULL,
  ts_ms INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'committed'
);

CREATE INDEX IF NOT EXISTS idx_budget_ledger_key_ts ON budget_ledger(ledger_key, ts_ms);
CREATE UNIQUE INDEX IF NOT EXISTS idx_budget_ledger_req ON budget_ledger(ledger_key, request_id) WHERE request_id != '';

CREATE TABLE IF NOT EXISTS revoked_tokens (
  jti TEXT PRIMARY KEY,
  revoked_at_ms INTEGER NOT NULL,
  reason TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS consumed_token_jtis (
  jti TEXT PRIMARY KEY,
  consumed_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS execution_registry (
  execution_key TEXT PRIMARY KEY,
  principal TEXT NOT NULL,
  operation TEXT NOT NULL,
  payload_digest TEXT NOT NULL,
  status TEXT NOT NULL,
  response_json TEXT NOT NULL DEFAULT '',
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS retention_checkpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  purged_through_seq INTEGER NOT NULL,
  last_purged_hash TEXT NOT NULL,
  next_seq INTEGER NOT NULL,
  purged_count INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  sig_hmac TEXT NOT NULL
);
`;

function sanitizeLabel(label: string): string {
  const cleaned = label.replace(/[^a-zA-Z0-9._-]/g, "_").trim();
  if (!cleaned || cleaned === "." || cleaned === "..") {
    throw new Error(`Invalid snapshot label: "${label}"`);
  }
  return cleaned;
}

function rowKey(table: DomainTableName, row: Record<string, unknown>): string {
  if (table === "custom_records") {
    return `${String(row.twin)}::${String(row.entity)}::${String(row.id)}`;
  }
  return String(row.id);
}

function stableRowEqual(a: Record<string, unknown>, b: Record<string, unknown>): boolean {
  const keysA = Object.keys(a).sort();
  const keysB = Object.keys(b).sort();
  if (keysA.length !== keysB.length) return false;
  for (let i = 0; i < keysA.length; i++) {
    const k = keysA[i];
    if (k !== keysB[i]) return false;
    if (a[k] !== b[k]) return false;
  }
  return true;
}

export class SqliteStore implements DurableBudgetStore {
  public readonly dataDir: string;
  public readonly sandboxId: string;
  public readonly sandboxDir: string;
  public readonly dbPath: string;
  public readonly snapshotsDir: string;
  public readonly twinsDir: string;
  private db!: DatabaseSync;

  constructor(dataDir = ".twinbox", sandboxId = "default") {
    this.dataDir = path.resolve(dataDir);
    this.sandboxId = sanitizeLabel(sandboxId);
    this.sandboxDir = path.join(this.dataDir, "sandboxes", this.sandboxId);
    this.dbPath = path.join(this.sandboxDir, "state.db");
    this.snapshotsDir = path.join(this.sandboxDir, "snapshots");
    this.twinsDir = path.join(this.sandboxDir, "twins");

    fs.mkdirSync(this.sandboxDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(this.snapshotsDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(this.twinsDir, { recursive: true, mode: 0o700 });
    this.open();
    try {
      fs.chmodSync(this.dbPath, 0o600);
    } catch {
      // Ignore on filesystems without POSIX chmod
    }
  }

  private execWithBusyRetry(sql: string): void {
    const sab = new Int32Array(new SharedArrayBuffer(4));
    let lastErr: unknown;
    for (let attempt = 0; attempt < 15; attempt++) {
      try {
        this.db.exec(sql);
        return;
      } catch (err) {
        lastErr = err;
        const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
        if (!msg.includes("locked") && !msg.includes("busy")) {
          throw err;
        }
        Atomics.wait(sab, 0, 0, 25 + attempt * 25);
      }
    }
    throw lastErr;
  }

  private open(): void {
    this.db = new DatabaseSync(this.dbPath);
    this.execWithBusyRetry("PRAGMA busy_timeout = 5000;");
    this.execWithBusyRetry("PRAGMA journal_mode = WAL;");
    this.execWithBusyRetry("PRAGMA synchronous = NORMAL;");
    this.execWithBusyRetry("PRAGMA foreign_keys = OFF;");
    this.execWithBusyRetry(SCHEMA_SQL);
    this.ensureTraceHashColumns();
  }

  private ensureTraceHashColumns(): void {
    const cols = this.db.prepare("PRAGMA table_info(traces)").all() as Array<{ name: string }>;
    const names = new Set(cols.map((c) => c.name));
    if (!names.has("prev_hash")) {
      this.db.exec("ALTER TABLE traces ADD COLUMN prev_hash TEXT NOT NULL DEFAULT '';");
    }
    if (!names.has("entry_hash")) {
      this.db.exec("ALTER TABLE traces ADD COLUMN entry_hash TEXT NOT NULL DEFAULT '';");
    }
    if (!names.has("agent_id")) {
      this.db.exec("ALTER TABLE traces ADD COLUMN agent_id TEXT NOT NULL DEFAULT 'default';");
    }
    if (!names.has("agent_role")) {
      this.db.exec("ALTER TABLE traces ADD COLUMN agent_role TEXT NOT NULL DEFAULT '';");
    }
    if (!names.has("delegator_id")) {
      this.db.exec("ALTER TABLE traces ADD COLUMN delegator_id TEXT NOT NULL DEFAULT '';");
    }
    if (!names.has("delegator_role")) {
      this.db.exec("ALTER TABLE traces ADD COLUMN delegator_role TEXT NOT NULL DEFAULT '';");
    }
    if (!names.has("workflow_id")) {
      this.db.exec("ALTER TABLE traces ADD COLUMN workflow_id TEXT NOT NULL DEFAULT 'default';");
    }
  }

  public get connection(): DatabaseSync {
    return this.db;
  }

  public close(): void {
    try {
      this.db.close();
    } catch {
      // Already closed
    }
  }

  public listSandboxes(): string[] {
    const root = path.join(this.dataDir, "sandboxes");
    if (!fs.existsSync(root)) return [this.sandboxId];
    return fs
      .readdirSync(root, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name)
      .sort();
  }

  public listSnapshots(): string[] {
    if (!fs.existsSync(this.snapshotsDir)) return [];
    return fs
      .readdirSync(this.snapshotsDir)
      .filter((f) => f.endsWith(".db"))
      .map((f) => f.slice(0, -3))
      .sort();
  }

  public listSnapshotInfo(): SnapshotInfo[] {
    if (!fs.existsSync(this.snapshotsDir)) return [];
    return fs
      .readdirSync(this.snapshotsDir)
      .filter((f) => f.endsWith(".db"))
      .map((f) => {
        const stat = fs.statSync(path.join(this.snapshotsDir, f));
        return {
          label: f.slice(0, -3),
          createdAt: stat.mtime.toISOString(),
          sizeBytes: stat.size,
        };
      })
      .sort((a, b) => a.label.localeCompare(b.label));
  }

  public createSnapshot(label: string): { label: string; path: string; durationMs: number } {
    const start = performance.now();
    const safe = sanitizeLabel(label);
    const target = path.join(this.snapshotsDir, `${safe}.db`);
    const tmp = `${target}.${process.pid}.${Date.now()}.tmp`;

    this.db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
    fs.copyFileSync(this.dbPath, tmp);
    fs.renameSync(tmp, target);

    return {
      label: safe,
      path: target,
      durationMs: Math.round((performance.now() - start) * 100) / 100,
    };
  }

  public restoreSnapshot(label: string): { label: string; durationMs: number } {
    const start = performance.now();
    const safe = sanitizeLabel(label);
    const source = path.join(this.snapshotsDir, `${safe}.db`);
    if (!fs.existsSync(source)) {
      throw new Error(`Snapshot "${safe}" not found`);
    }

    this.close();
    for (const suffix of ["-wal", "-shm"]) {
      const sidecar = `${this.dbPath}${suffix}`;
      if (fs.existsSync(sidecar)) {
        fs.rmSync(sidecar, { force: true });
      }
    }

    const tmp = `${this.dbPath}.restore.${process.pid}.${Date.now()}.tmp`;
    fs.copyFileSync(source, tmp);
    fs.renameSync(tmp, this.dbPath);

    this.open();
    return {
      label: safe,
      durationMs: Math.round((performance.now() - start) * 100) / 100,
    };
  }

  public getTableRows(table: string): Record<string, unknown>[] {
    if (!DOMAIN_TABLES.includes(table as DomainTableName) && table !== "traces" && table !== "runs") {
      throw new Error(`Unknown table: ${table}`);
    }
    const stmt = this.db.prepare(`SELECT * FROM ${table}`);
    return stmt.all().map((r) => ({ ...(r as Record<string, unknown>) }));
  }

  public getFullState(): Record<DomainTableName, Record<string, unknown>[]> {
    const state = {} as Record<DomainTableName, Record<string, unknown>[]>;
    for (const table of DOMAIN_TABLES) {
      state[table] = this.getTableRows(table);
    }
    return state;
  }

  public computeStateDiff(fromLabel: string): StateDiff {
    const safe = sanitizeLabel(fromLabel);
    const snapPath = path.join(this.snapshotsDir, `${safe}.db`);
    if (!fs.existsSync(snapPath)) {
      throw new Error(`Snapshot "${safe}" not found`);
    }

    const snapDb = new DatabaseSync(snapPath, { readOnly: true });
    try {
      const tables: Record<string, TableDiff> = {};
      for (const table of DOMAIN_TABLES) {
        const beforeRows = snapDb
          .prepare(`SELECT * FROM ${table}`)
          .all()
          .map((r) => ({ ...(r as Record<string, unknown>) }));
        const afterRows = this.getTableRows(table);

        const beforeMap = new Map<string, Record<string, unknown>>();
        for (const r of beforeRows) beforeMap.set(rowKey(table, r), r);

        const afterMap = new Map<string, Record<string, unknown>>();
        for (const r of afterRows) afterMap.set(rowKey(table, r), r);

        const added: Record<string, unknown>[] = [];
        const modified: Array<{ before: Record<string, unknown>; after: Record<string, unknown> }> = [];
        const removed: Record<string, unknown>[] = [];

        for (const [k, afterRow] of afterMap) {
          const beforeRow = beforeMap.get(k);
          if (!beforeRow) {
            added.push(afterRow);
          } else if (!stableRowEqual(beforeRow, afterRow)) {
            modified.push({ before: beforeRow, after: afterRow });
          }
        }
        for (const [k, beforeRow] of beforeMap) {
          if (!afterMap.has(k)) {
            removed.push(beforeRow);
          }
        }

        tables[table] = { added, modified, removed };
      }

      return {
        sandboxId: this.sandboxId,
        from: safe,
        tables,
      };
    } finally {
      snapDb.close();
    }
  }

  public clearDomainTables(): void {
    this.db.exec("BEGIN");
    try {
      for (const table of DOMAIN_TABLES) {
        this.db.exec(`DELETE FROM ${table}`);
      }
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  public seed(payload: TwinSeedPayload, options?: { clear?: boolean }): Record<string, number> {
    if (options?.clear) {
      this.clearDomainTables();
    }
    const now = new Date().toISOString();
    const counts: Record<string, number> = {};

    this.db.exec("BEGIN");
    try {
      if (payload.github?.repos) {
        const stmt = this.db.prepare(`
          INSERT OR REPLACE INTO github_repos (owner, name, full_name, description, default_branch, private, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `);
        for (const r of payload.github.repos) {
          const owner = String(r.owner ?? "acme");
          const name = String(r.name ?? "repo");
          const fullName = String(r.full_name ?? `${owner}/${name}`);
          stmt.run(
            owner,
            name,
            fullName,
            String(r.description ?? ""),
            String(r.default_branch ?? "main"),
            r.private ? 1 : 0,
            String(r.created_at ?? now),
          );
        }
        counts.github_repos = payload.github.repos.length;
      }

      if (payload.github?.issues) {
        const stmt = this.db.prepare(`
          INSERT OR REPLACE INTO github_issues (owner, repo, number, title, body, state, labels_json, author, created_at, updated_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);
        let idx = 1;
        for (const issue of payload.github.issues) {
          const owner = String(issue.owner ?? "acme");
          const repo = String(issue.repo ?? "app");
          const num = Number(issue.number ?? idx++);
          const labels = Array.isArray(issue.labels)
            ? JSON.stringify(issue.labels)
            : typeof issue.labels_json === "string"
              ? issue.labels_json
              : "[]";
          stmt.run(
            owner,
            repo,
            num,
            String(issue.title ?? `Issue #${num}`),
            String(issue.body ?? ""),
            String(issue.state ?? "open"),
            labels,
            String(issue.author ?? "octocat"),
            String(issue.created_at ?? now),
            String(issue.updated_at ?? now),
          );
        }
        counts.github_issues = payload.github.issues.length;
      }

      if (payload.github?.comments) {
        const stmt = this.db.prepare(`
          INSERT INTO github_comments (owner, repo, issue_number, body, author, created_at)
          VALUES (?, ?, ?, ?, ?, ?)
        `);
        for (const c of payload.github.comments) {
          stmt.run(
            String(c.owner ?? "acme"),
            String(c.repo ?? "app"),
            Number(c.issue_number ?? 1),
            String(c.body ?? ""),
            String(c.author ?? "octocat"),
            String(c.created_at ?? now),
          );
        }
        counts.github_comments = payload.github.comments.length;
      }

      if (payload.github?.pulls) {
        const stmt = this.db.prepare(`
          INSERT OR REPLACE INTO github_pulls (owner, repo, number, title, body, head, base, state, merged, merged_at, author, created_at, updated_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);
        let idx = 1;
        for (const pr of payload.github.pulls) {
          const num = Number(pr.number ?? idx++);
          stmt.run(
            String(pr.owner ?? "acme"),
            String(pr.repo ?? "app"),
            num,
            String(pr.title ?? `PR #${num}`),
            String(pr.body ?? ""),
            String(pr.head ?? "feature"),
            String(pr.base ?? "main"),
            String(pr.state ?? "open"),
            pr.merged ? 1 : 0,
            pr.merged_at ? String(pr.merged_at) : null,
            String(pr.author ?? "octocat"),
            String(pr.created_at ?? now),
            String(pr.updated_at ?? now),
          );
        }
        counts.github_pulls = payload.github.pulls.length;
      }

      if (payload.slack?.channels) {
        const stmt = this.db.prepare(`
          INSERT OR REPLACE INTO slack_channels (id, name, topic, is_private, created_at)
          VALUES (?, ?, ?, ?, ?)
        `);
        for (const ch of payload.slack.channels) {
          const name = String(ch.name ?? "general").replace(/^#/, "");
          const id = String(ch.id ?? `C_${name.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`);
          stmt.run(
            id,
            name,
            String(ch.topic ?? ""),
            ch.is_private ? 1 : 0,
            String(ch.created_at ?? now),
          );
        }
        counts.slack_channels = payload.slack.channels.length;
      }

      if (payload.slack?.messages) {
        const stmt = this.db.prepare(`
          INSERT OR REPLACE INTO slack_messages (channel_id, ts, user_id, text, thread_ts, created_at)
          VALUES (?, ?, ?, ?, ?, ?)
        `);
        let seq = 0;
        for (const m of payload.slack.messages) {
          const ts = String(m.ts ?? `${Math.floor(Date.now() / 1000)}.${String(++seq).padStart(6, "0")}`);
          stmt.run(
            String(m.channel_id ?? m.channel ?? "C_GENERAL"),
            ts,
            String(m.user_id ?? m.user ?? "U_SEED"),
            String(m.text ?? ""),
            m.thread_ts ? String(m.thread_ts) : null,
            String(m.created_at ?? now),
          );
        }
        counts.slack_messages = payload.slack.messages.length;
      }

      if (payload.stripe?.customers) {
        const stmt = this.db.prepare(`
          INSERT OR REPLACE INTO stripe_customers (id, email, name, metadata_json, created_at)
          VALUES (?, ?, ?, ?, ?)
        `);
        for (const cust of payload.stripe.customers) {
          const id = String(cust.id ?? `cus_${crypto.randomBytes(6).toString("hex")}`);
          const meta = typeof cust.metadata === "object" && cust.metadata !== null
            ? JSON.stringify(cust.metadata)
            : String(cust.metadata_json ?? "{}");
          stmt.run(
            id,
            String(cust.email ?? ""),
            String(cust.name ?? ""),
            meta,
            String(cust.created_at ?? now),
          );
        }
        counts.stripe_customers = payload.stripe.customers.length;
      }

      if (payload.stripe?.charges) {
        const stmt = this.db.prepare(`
          INSERT OR REPLACE INTO stripe_charges (id, customer_id, amount, amount_refunded, currency, status, description, metadata_json, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);
        for (const ch of payload.stripe.charges) {
          const id = String(ch.id ?? `ch_${crypto.randomBytes(6).toString("hex")}`);
          const meta = typeof ch.metadata === "object" && ch.metadata !== null
            ? JSON.stringify(ch.metadata)
            : String(ch.metadata_json ?? "{}");
          stmt.run(
            id,
            String(ch.customer_id ?? ch.customer ?? ""),
            Number(ch.amount ?? 0),
            Number(ch.amount_refunded ?? 0),
            String(ch.currency ?? "usd"),
            String(ch.status ?? "succeeded"),
            String(ch.description ?? ""),
            meta,
            String(ch.created_at ?? now),
          );
        }
        counts.stripe_charges = payload.stripe.charges.length;
      }

      if (payload.stripe?.refunds) {
        const stmt = this.db.prepare(`
          INSERT OR REPLACE INTO stripe_refunds (id, charge_id, amount, currency, reason, status, metadata_json, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `);
        for (const rf of payload.stripe.refunds) {
          const id = String(rf.id ?? `re_${crypto.randomBytes(6).toString("hex")}`);
          const meta = typeof rf.metadata === "object" && rf.metadata !== null
            ? JSON.stringify(rf.metadata)
            : String(rf.metadata_json ?? "{}");
          stmt.run(
            id,
            String(rf.charge_id ?? rf.charge ?? ""),
            Number(rf.amount ?? 0),
            String(rf.currency ?? "usd"),
            String(rf.reason ?? ""),
            String(rf.status ?? "succeeded"),
            meta,
            String(rf.created_at ?? now),
          );
        }
        counts.stripe_refunds = payload.stripe.refunds.length;
      }

      if (payload.linear?.issues) {
        const stmt = this.db.prepare(`
          INSERT OR REPLACE INTO linear_issues (id, identifier, team_key, title, description, state, priority, assignee, labels_json, created_at, updated_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);
        let idx = 1;
        for (const issue of payload.linear.issues) {
          const teamKey = String(issue.team_key ?? "ENG");
          const id = String(issue.id ?? `lin_${crypto.randomBytes(6).toString("hex")}`);
          const identifier = String(issue.identifier ?? `${teamKey}-${idx++}`);
          const labels = Array.isArray(issue.labels)
            ? JSON.stringify(issue.labels)
            : String(issue.labels_json ?? "[]");
          stmt.run(
            id,
            identifier,
            teamKey,
            String(issue.title ?? `Issue ${identifier}`),
            String(issue.description ?? ""),
            String(issue.state ?? "Todo"),
            Number(issue.priority ?? 2),
            String(issue.assignee ?? ""),
            labels,
            String(issue.created_at ?? now),
            String(issue.updated_at ?? now),
          );
        }
        counts.linear_issues = payload.linear.issues.length;
      }

      if (payload.custom) {
        const stmt = this.db.prepare(`
          INSERT OR REPLACE INTO custom_records (twin, entity, id, data_json, created_at, updated_at)
          VALUES (?, ?, ?, ?, ?, ?)
        `);
        let total = 0;
        if (Array.isArray(payload.custom)) {
          for (const rec of payload.custom) {
            const id = String(
              rec.id ?? rec.data?.id ?? `${rec.entity}_${crypto.randomBytes(4).toString("hex")}`,
            );
            const data = { ...(rec.data ?? {}), id };
            stmt.run(rec.twin, rec.entity, id, JSON.stringify(data), now, now);
            total++;
          }
        } else {
          for (const [twinName, entities] of Object.entries(payload.custom)) {
            for (const [entityName, rows] of Object.entries(entities)) {
              for (const row of rows) {
                const id = String(row.id ?? `${entityName}_${crypto.randomBytes(4).toString("hex")}`);
                const data = { ...row, id };
                stmt.run(twinName, entityName, id, JSON.stringify(data), now, now);
                total++;
              }
            }
          }
        }
        counts.custom_records = total;
      }

      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }

    return counts;
  }

  public static computeTraceHash(
    prevHash: string,
    trace: {
      run_id: string;
      timestamp_ms: number;
      protocol: string;
      twin: string;
      method: string;
      operation: string;
      request_json: string;
      response_json: string;
      status_code: number;
      policy_decision: string;
      policy_rule_id: string;
    },
  ): string {
    const canonical = [
      prevHash,
      trace.run_id ?? "",
      String(trace.timestamp_ms ?? 0),
      trace.protocol ?? "",
      trace.twin ?? "",
      trace.method ?? "",
      trace.operation ?? "",
      trace.request_json ?? "{}",
      trace.response_json ?? "{}",
      String(trace.status_code ?? 200),
      trace.policy_decision ?? "allow",
      trace.policy_rule_id ?? "",
    ].join("|");
    return crypto.createHash("sha256").update(canonical).digest("hex");
  }

  public insertTrace(trace: Omit<TraceRow, "seq">): TraceRow {
    const normalized = {
      run_id: trace.run_id ?? "",
      timestamp_ms: trace.timestamp_ms ?? Date.now(),
      protocol: trace.protocol,
      twin: trace.twin,
      method: trace.method,
      operation: trace.operation,
      request_json: trace.request_json ?? "{}",
      response_json: trace.response_json ?? "{}",
      status_code: trace.status_code ?? 200,
      latency_ms: trace.latency_ms ?? 0,
      chaos_applied: trace.chaos_applied ?? "",
      policy_decision: trace.policy_decision ?? "allow",
      policy_rule_id: trace.policy_rule_id ?? "",
      policy_message: trace.policy_message ?? "",
      agent_id: trace.agent_id ?? "default",
      agent_role: trace.agent_role ?? "",
      delegator_id: trace.delegator_id ?? "",
      delegator_role: trace.delegator_role ?? "",
      workflow_id: trace.workflow_id ?? "default",
    };
    const last = this.db
      .prepare("SELECT entry_hash FROM traces ORDER BY seq DESC LIMIT 1")
      .get() as { entry_hash?: string } | undefined;
    let prevHash = last?.entry_hash && last.entry_hash.length > 0 ? last.entry_hash : "";
    if (!prevHash) {
      const ckpt = this.db
        .prepare("SELECT last_purged_hash FROM retention_checkpoints ORDER BY id DESC LIMIT 1")
        .get() as { last_purged_hash?: string } | undefined;
      prevHash = ckpt?.last_purged_hash && ckpt.last_purged_hash.length > 0 ? ckpt.last_purged_hash : "GENESIS";
    }
    const entryHash = SqliteStore.computeTraceHash(prevHash, normalized);

    const stmt = this.db.prepare(`
      INSERT INTO traces (
        run_id, timestamp_ms, protocol, twin, method, operation,
        request_json, response_json, status_code, latency_ms,
        chaos_applied, policy_decision, policy_rule_id, policy_message,
        prev_hash, entry_hash, agent_id, agent_role, delegator_id, delegator_role, workflow_id
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const info = stmt.run(
      normalized.run_id,
      normalized.timestamp_ms,
      normalized.protocol,
      normalized.twin,
      normalized.method,
      normalized.operation,
      normalized.request_json,
      normalized.response_json,
      normalized.status_code,
      normalized.latency_ms,
      normalized.chaos_applied,
      normalized.policy_decision,
      normalized.policy_rule_id,
      normalized.policy_message,
      prevHash,
      entryHash,
      normalized.agent_id,
      normalized.agent_role,
      normalized.delegator_id,
      normalized.delegator_role,
      normalized.workflow_id,
    );
    return {
      ...normalized,
      seq: Number(info.lastInsertRowid),
      prev_hash: prevHash,
      entry_hash: entryHash,
    };
  }

  public static computeCheckpointSig(
    ckpt: Omit<RetentionCheckpoint, "id" | "sig_hmac">,
    secret?: string,
  ): string {
    const body = [
      String(ckpt.purged_through_seq),
      ckpt.last_purged_hash,
      String(ckpt.next_seq),
      String(ckpt.purged_count),
      String(ckpt.created_at_ms),
    ].join("|");
    if (secret && secret.trim().length > 0) {
      return `hmac-sha256:${crypto.createHmac("sha256", secret).update(body, "utf-8").digest("hex")}`;
    }
    return `sha256:${crypto.createHash("sha256").update(body, "utf-8").digest("hex")}`;
  }

  public verifyTraceChain(checkpointSecret?: string): TraceChainVerification {
    const checkpoints = this.db
      .prepare("SELECT * FROM retention_checkpoints ORDER BY id ASC")
      .all() as unknown as RetentionCheckpoint[];

    let latestCkpt: RetentionCheckpoint | undefined;
    for (const c of checkpoints) {
      if (checkpointSecret && !c.sig_hmac.startsWith("hmac-sha256:")) {
        return {
          valid: false,
          total: 0,
          tipHash: "GENESIS",
          checkpoint: c,
          reason: `Retention checkpoint #${c.id} lacks a trusted HMAC signature`,
        };
      }
      const expectedSig = SqliteStore.computeCheckpointSig(
        c,
        checkpointSecret || (c.sig_hmac.startsWith("hmac-sha256:") ? undefined : ""),
      );
      if (checkpointSecret || c.sig_hmac.startsWith("sha256:")) {
        const a = Buffer.from(c.sig_hmac, "utf-8");
        const b = Buffer.from(expectedSig, "utf-8");
        if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
          return {
            valid: false,
            total: 0,
            tipHash: "GENESIS",
            checkpoint: c,
            reason: `Retention checkpoint #${c.id} signature verification failed (tamper detected)`,
          };
        }
      }
      latestCkpt = c;
    }

    const rows = this.db
      .prepare("SELECT * FROM traces ORDER BY seq ASC")
      .all() as unknown as TraceRow[];
    let expectedPrev = latestCkpt ? latestCkpt.last_purged_hash : "GENESIS";
    let tipHash = expectedPrev;

    if (latestCkpt && rows.length > 0) {
      if ((rows[0].seq ?? 0) <= latestCkpt.purged_through_seq) {
        return {
          valid: false,
          total: rows.length,
          tipHash,
          checkpoint: latestCkpt,
          brokenAtSeq: rows[0].seq,
          reason: `Retained trace #${rows[0].seq} violates checkpoint sequence boundary (${latestCkpt.purged_through_seq})`,
        };
      }
    }

    for (const row of rows) {
      if (!row.entry_hash) {
        return {
          valid: false,
          total: rows.length,
          tipHash,
          checkpoint: latestCkpt,
          brokenAtSeq: row.seq,
          reason: `Trace #${row.seq} is missing entry_hash`,
        };
      }
      if ((row.prev_hash ?? "") !== expectedPrev) {
        return {
          valid: false,
          total: rows.length,
          tipHash,
          checkpoint: latestCkpt,
          brokenAtSeq: row.seq,
          reason: `Trace #${row.seq} prev_hash mismatch (expected ${expectedPrev.slice(0, 12)}, got ${(row.prev_hash ?? "").slice(0, 12)})`,
        };
      }
      const recomputed = SqliteStore.computeTraceHash(expectedPrev, row);
      if (recomputed !== row.entry_hash) {
        return {
          valid: false,
          total: rows.length,
          tipHash,
          checkpoint: latestCkpt,
          brokenAtSeq: row.seq,
          reason: `Trace #${row.seq} content tampered (hash mismatch)`,
        };
      }
      expectedPrev = row.entry_hash;
      tipHash = row.entry_hash;
    }
    return {
      valid: true,
      total: rows.length,
      tipHash,
      ...(latestCkpt ? { checkpoint: latestCkpt } : {}),
    };
  }

  public listTraces(filter?: {
    runId?: string;
    twin?: string;
    decision?: string;
    limit?: number;
  }): TraceRow[] {
    const clauses: string[] = [];
    const params: Array<string | number> = [];
    if (filter?.runId) {
      clauses.push("run_id = ?");
      params.push(filter.runId);
    }
    if (filter?.twin) {
      clauses.push("twin = ?");
      params.push(filter.twin);
    }
    if (filter?.decision) {
      clauses.push("policy_decision = ?");
      params.push(filter.decision);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const limit = filter?.limit ? `LIMIT ${Math.max(1, Math.min(5000, Number(filter.limit)))}` : "LIMIT 500";
    const rows = this.db
      .prepare(`SELECT * FROM traces ${where} ORDER BY seq ASC ${limit}`)
      .all(...params);
    return rows.map((r) => ({ ...(r as unknown as TraceRow) }));
  }

  public clearTraces(): void {
    this.db.exec("DELETE FROM traces");
  }

  public createRun(run: RunRow): RunRow {
    this.db
      .prepare(`
        INSERT OR REPLACE INTO runs (id, scenario_name, status, started_at, finished_at, summary_json)
        VALUES (?, ?, ?, ?, ?, ?)
      `)
      .run(
        run.id,
        run.scenario_name,
        run.status,
        run.started_at,
        run.finished_at,
        run.summary_json,
      );
    return run;
  }

  public updateRun(
    id: string,
    patch: { status?: RunRow["status"]; finished_at?: string; summary_json?: string },
  ): void {
    const existing = this.getRun(id);
    if (!existing) return;
    this.db
      .prepare(`
        UPDATE runs SET status = ?, finished_at = ?, summary_json = ? WHERE id = ?
      `)
      .run(
        patch.status ?? existing.status,
        patch.finished_at ?? existing.finished_at,
        patch.summary_json ?? existing.summary_json,
        id,
      );
  }

  public getRun(id: string): RunRow | undefined {
    const row = this.db.prepare("SELECT * FROM runs WHERE id = ?").get(id);
    return row ? ({ ...(row as unknown as RunRow) }) : undefined;
  }

  public listRuns(limit = 100): RunRow[] {
    const rows = this.db
      .prepare(`SELECT * FROM runs ORDER BY started_at DESC LIMIT ?`)
      .all(limit);
    return rows.map((r) => ({ ...(r as unknown as RunRow) }));
  }

  // Custom records CRUD helpers
  public listCustomRecords(twin: string, entity: string): Array<Record<string, unknown>> {
    const rows = this.db
      .prepare("SELECT * FROM custom_records WHERE twin = ? AND entity = ? ORDER BY created_at ASC")
      .all(twin, entity) as unknown as CustomRecordRow[];
    return rows.map((r) => {
      try {
        return { id: r.id, ...JSON.parse(r.data_json) };
      } catch {
        return { id: r.id, data_json: r.data_json };
      }
    });
  }

  public getCustomRecord(twin: string, entity: string, id: string): Record<string, unknown> | null {
    const row = this.db
      .prepare("SELECT * FROM custom_records WHERE twin = ? AND entity = ? AND id = ?")
      .get(twin, entity, id) as unknown as CustomRecordRow | undefined;
    if (!row) return null;
    try {
      return { id: row.id, ...JSON.parse(row.data_json) };
    } catch {
      return { id: row.id };
    }
  }

  public upsertCustomRecord(
    twin: string,
    entity: string,
    id: string,
    data: Record<string, unknown>,
  ): Record<string, unknown> {
    const now = new Date().toISOString();
    const existing = this.getCustomRecord(twin, entity, id);
    const merged = existing ? { ...existing, ...data, id } : { ...data, id };
    const createdAt = existing && typeof existing.created_at === "string" ? existing.created_at : now;
    this.db
      .prepare(`
        INSERT OR REPLACE INTO custom_records (twin, entity, id, data_json, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `)
      .run(twin, entity, id, JSON.stringify(merged), createdAt, now);
    return merged;
  }

  public deleteCustomRecord(twin: string, entity: string, id: string): boolean {
    const info = this.db
      .prepare("DELETE FROM custom_records WHERE twin = ? AND entity = ? AND id = ?")
      .run(twin, entity, id);
    return Number(info.changes) > 0;
  }

  // Persist compiled twin manifests on disk
  public saveCompiledTwin(manifest: CompiledTwinManifest): void {
    const safe = sanitizeLabel(manifest.name);
    fs.writeFileSync(
      path.join(this.twinsDir, `${safe}.json`),
      JSON.stringify(manifest, null, 2),
      "utf-8",
    );
  }

  public loadCompiledTwins(): CompiledTwinManifest[] {
    if (!fs.existsSync(this.twinsDir)) return [];
    const results: CompiledTwinManifest[] = [];
    for (const file of fs.readdirSync(this.twinsDir)) {
      if (!file.endsWith(".json")) continue;
      try {
        const raw = fs.readFileSync(path.join(this.twinsDir, file), "utf-8");
        results.push(JSON.parse(raw) as CompiledTwinManifest);
      } catch {
        // Skip corrupted manifest files
      }
    }
    return results;
  }

  public saveChaosConfig(config: unknown): void {
    fs.writeFileSync(
      path.join(this.sandboxDir, "chaos.json"),
      JSON.stringify(config, null, 2),
      "utf-8",
    );
  }

  public loadChaosConfig<T>(): T | null {
    const p = path.join(this.sandboxDir, "chaos.json");
    if (!fs.existsSync(p)) return null;
    try {
      return JSON.parse(fs.readFileSync(p, "utf-8")) as T;
    } catch {
      return null;
    }
  }

  public savePolicyYaml(yamlText: string): void {
    fs.writeFileSync(path.join(this.sandboxDir, "policy.yaml"), yamlText, "utf-8");
  }

  public loadPolicyYaml(): string | null {
    const p = path.join(this.sandboxDir, "policy.yaml");
    if (!fs.existsSync(p)) return null;
    try {
      return fs.readFileSync(p, "utf-8");
    } catch {
      return null;
    }
  }

  // --- Durable atomic SQLite spend-budget ledger ---

  public getBudgetUsage(
    ledgerKey: string,
    windowSeconds: number,
    nowMs: number,
  ): { used: number; callCount: number } {
    if (windowSeconds > 0) {
      const cutoff = nowMs - windowSeconds * 1000;
      const row = this.db
        .prepare(
          "SELECT COALESCE(SUM(amount), 0) AS used, COUNT(*) AS cnt FROM budget_ledger WHERE ledger_key = ? AND status IN ('reserved', 'committed', 'uncertain') AND ts_ms >= ?",
        )
        .get(ledgerKey, cutoff) as { used: number; cnt: number } | undefined;
      return { used: Number(row?.used ?? 0), callCount: Number(row?.cnt ?? 0) };
    }
    const row = this.db
      .prepare(
        "SELECT COALESCE(SUM(amount), 0) AS used, COUNT(*) AS cnt FROM budget_ledger WHERE ledger_key = ? AND status IN ('reserved', 'committed', 'uncertain')",
      )
      .get(ledgerKey) as { used: number; cnt: number } | undefined;
    return { used: Number(row?.used ?? 0), callCount: Number(row?.cnt ?? 0) };
  }

  public tryReserveBudgets(
    items: BudgetCheckItem[],
    nowMs: number,
    requestId = "",
    dryRun = false,
  ): BudgetReserveResult {
    if (items.length === 0) {
      return { allowed: true, deduplicated: false };
    }
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const cleanReqId = (requestId || "").trim();
      if (cleanReqId) {
        let allDedup = true;
        for (const item of items) {
          const existing = this.db
            .prepare(
              "SELECT id FROM budget_ledger WHERE ledger_key = ? AND request_id = ? AND status IN ('reserved', 'committed', 'uncertain') LIMIT 1",
            )
            .get(item.ledgerKey, cleanReqId);
          if (!existing) {
            allDedup = false;
            break;
          }
        }
        if (allDedup) {
          this.db.exec("COMMIT;");
          return { allowed: true, deduplicated: true };
        }
      }

      for (const item of items) {
        const { used } = this.getBudgetUsage(item.ledgerKey, item.windowSeconds, nowMs);
        const projected = used + item.delta;
        if (projected > item.maxTotal) {
          this.db.exec("ROLLBACK;");
          return {
            allowed: false,
            deduplicated: false,
            exceeded: {
              ruleId: item.ruleId,
              ledgerKey: item.ledgerKey,
              used,
              projected,
              maxTotal: item.maxTotal,
              remaining: Math.max(0, item.maxTotal - used),
              windowSeconds: item.windowSeconds,
            },
          };
        }
      }

      if (!dryRun) {
        const ins = this.db.prepare(
          "INSERT INTO budget_ledger (ledger_key, request_id, amount, ts_ms, status) VALUES (?, ?, ?, ?, 'committed')",
        );
        for (const item of items) {
          ins.run(item.ledgerKey, cleanReqId, item.delta, nowMs);
        }
      }
      this.db.exec("COMMIT;");
      return { allowed: true, deduplicated: false };
    } catch (err) {
      try {
        this.db.exec("ROLLBACK;");
      } catch {
        // Ignore rollback failure
      }
      throw err;
    }
  }

  public rollbackBudgetRequest(requestId: string): number {
    const clean = (requestId || "").trim();
    if (!clean) return 0;
    const info = this.db
      .prepare(
        "UPDATE budget_ledger SET status = 'rolled_back' WHERE request_id = ? AND status IN ('reserved', 'committed', 'uncertain')",
      )
      .run(clean);
    return Number(info.changes ?? 0);
  }

  public markBudgetUncertain(requestId: string): number {
    const clean = (requestId || "").trim();
    if (!clean) return 0;
    const info = this.db
      .prepare(
        "UPDATE budget_ledger SET status = 'uncertain' WHERE request_id = ? AND status IN ('reserved', 'committed')",
      )
      .run(clean);
    return Number(info.changes ?? 0);
  }

  public resetBudgets(): void {
    this.db.exec("DELETE FROM budget_ledger;");
  }

  // --- Durable token revocation list (TB-05) ---

  public revokeToken(jti: string, reason = "revoked"): void {
    const clean = jti.trim();
    if (!clean) return;
    this.db
      .prepare("INSERT OR REPLACE INTO revoked_tokens (jti, revoked_at_ms, reason) VALUES (?, ?, ?)")
      .run(clean, Date.now(), reason);
  }

  public isTokenRevoked(jti: string): boolean {
    const clean = jti.trim();
    if (!clean) return false;
    const row = this.db.prepare("SELECT jti FROM revoked_tokens WHERE jti = ? LIMIT 1").get(clean);
    return Boolean(row);
  }

  // --- Single-use JTI replay protection across instances (TB-14) ---

  public tryConsumeTokenJti(jti: string, expiresAtMs: number, nowMs = Date.now()): boolean {
    const clean = jti.trim();
    if (!clean) return false;
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      this.db.prepare("DELETE FROM consumed_token_jtis WHERE expires_at_ms <= ?").run(nowMs);
      const existing = this.db
        .prepare("SELECT jti FROM consumed_token_jtis WHERE jti = ? LIMIT 1")
        .get(clean);
      if (existing) {
        this.db.exec("ROLLBACK;");
        return false;
      }
      this.db
        .prepare("INSERT INTO consumed_token_jtis (jti, consumed_at_ms, expires_at_ms) VALUES (?, ?, ?)")
        .run(clean, nowMs, expiresAtMs);
      this.db.exec("COMMIT;");
      return true;
    } catch (err) {
      try {
        this.db.exec("ROLLBACK;");
      } catch {}
      throw err;
    }
  }

  // --- Durable execution idempotency registry (TB-09) ---

  public claimExecution(
    executionKey: string,
    principal: string,
    operation: string,
    payloadDigest: string,
    nowMs = Date.now(),
  ): ExecutionClaimResult {
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const existing = this.db
        .prepare(
          "SELECT principal, operation, payload_digest, status, response_json FROM execution_registry WHERE execution_key = ? LIMIT 1",
        )
        .get(executionKey) as
        | {
            principal: string;
            operation: string;
            payload_digest: string;
            status: string;
            response_json: string;
          }
        | undefined;

      if (!existing) {
        this.db
          .prepare(
            "INSERT INTO execution_registry (execution_key, principal, operation, payload_digest, status, response_json, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, 'in_flight', '', ?, ?)",
          )
          .run(executionKey, principal, operation, payloadDigest, nowMs, nowMs);
        this.db.exec("COMMIT;");
        return { action: "execute" };
      }

      if (
        existing.principal !== principal ||
        existing.operation !== operation ||
        existing.payload_digest !== payloadDigest
      ) {
        this.db.exec("ROLLBACK;");
        return {
          action: "conflict",
          reason: "Idempotency key reused with conflicting principal, operation, or payload digest",
        };
      }

      if (existing.status === "completed") {
        this.db.exec("COMMIT;");
        return { action: "replay", responseJson: existing.response_json };
      }
      if (existing.status === "in_flight") {
        this.db.exec("ROLLBACK;");
        return {
          action: "in_flight",
          reason: "Duplicate request rejected while identical execution is already in flight",
        };
      }
      if (existing.status === "uncertain") {
        this.db.exec("ROLLBACK;");
        return {
          action: "uncertain",
          reason: "Previous execution outcome is uncertain; reconcile before retrying",
        };
      }

      // Confirmed failed execution -> atomically reclaim as in_flight for safe retry
      this.db
        .prepare("UPDATE execution_registry SET status = 'in_flight', updated_at_ms = ? WHERE execution_key = ?")
        .run(nowMs, executionKey);
      this.db.exec("COMMIT;");
      return { action: "execute" };
    } catch (err) {
      try {
        this.db.exec("ROLLBACK;");
      } catch {}
      throw err;
    }
  }

  public completeExecution(
    executionKey: string,
    status: "completed" | "failed" | "uncertain",
    responseJson: string,
    nowMs = Date.now(),
  ): void {
    this.db
      .prepare(
        "UPDATE execution_registry SET status = ?, response_json = ?, updated_at_ms = ? WHERE execution_key = ?",
      )
      .run(status, responseJson, nowMs, executionKey);
  }

  public reconcileExecution(
    executionKey: string,
    status: "completed" | "failed",
    responseJson = "",
    nowMs = Date.now(),
  ): boolean {
    const info = this.db
      .prepare(
        "UPDATE execution_registry SET status = ?, response_json = ?, updated_at_ms = ? WHERE execution_key = ?",
      )
      .run(status, responseJson, nowMs, executionKey);
    return Number(info.changes ?? 0) > 0;
  }

  // --- Verifiable trace retention purge with atomic signed checkpoints (TB-07 & TB-10) ---

  public purgeExpiredTraces(
    retentionDays: number,
    nowMs = Date.now(),
    checkpointSecret?: string,
  ): { removed: number; kept: number; checkpoint?: RetentionCheckpoint } {
    const days = Number.isFinite(retentionDays) && retentionDays >= 0 ? retentionDays : 7;
    const cutoffMs = nowMs - Math.floor(days * 86_400_000);
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      // Only purge a contiguous prefix (up to first non-expired trace) so hash-chain continuity is preserved!
      const firstKept = this.db
        .prepare("SELECT seq FROM traces WHERE timestamp_ms >= ? ORDER BY seq ASC LIMIT 1")
        .get(cutoffMs) as { seq?: number } | undefined;

      let lastExpired: { seq: number; entry_hash: string } | undefined;
      let removed = 0;

      if (firstKept?.seq !== undefined) {
        lastExpired = this.db
          .prepare("SELECT seq, entry_hash FROM traces WHERE seq < ? ORDER BY seq DESC LIMIT 1")
          .get(firstKept.seq) as { seq: number; entry_hash: string } | undefined;
        if (lastExpired) {
          const info = this.db.prepare("DELETE FROM traces WHERE seq <= ?").run(lastExpired.seq);
          removed = Number(info.changes ?? 0);
        }
      } else {
        // Complete purge: all existing traces are expired
        lastExpired = this.db
          .prepare("SELECT seq, entry_hash FROM traces ORDER BY seq DESC LIMIT 1")
          .get() as { seq: number; entry_hash: string } | undefined;
        if (lastExpired) {
          const info = this.db.prepare("DELETE FROM traces").run();
          removed = Number(info.changes ?? 0);
        }
      }

      let checkpoint: RetentionCheckpoint | undefined;
      if (lastExpired && removed > 0) {
        const nextSeq = firstKept?.seq ?? 0;
        const base = {
          purged_through_seq: lastExpired.seq,
          last_purged_hash: lastExpired.entry_hash,
          next_seq: nextSeq,
          purged_count: removed,
          created_at_ms: nowMs,
        };
        const sig = SqliteStore.computeCheckpointSig(base, checkpointSecret);
        const ins = this.db
          .prepare(
            "INSERT INTO retention_checkpoints (purged_through_seq, last_purged_hash, next_seq, purged_count, created_at_ms, sig_hmac) VALUES (?, ?, ?, ?, ?, ?)",
          )
          .run(
            base.purged_through_seq,
            base.last_purged_hash,
            base.next_seq,
            base.purged_count,
            base.created_at_ms,
            sig,
          );
        checkpoint = { id: Number(ins.lastInsertRowid), ...base, sig_hmac: sig };
      }

      const keptRow = this.db.prepare("SELECT COUNT(*) AS cnt FROM traces").get() as { cnt: number } | undefined;
      this.db.exec("COMMIT;");
      return { removed, kept: Number(keptRow?.cnt ?? 0), ...(checkpoint ? { checkpoint } : {}) };
    } catch (err) {
      try {
        this.db.exec("ROLLBACK;");
      } catch {}
      throw err;
    }
  }
}
