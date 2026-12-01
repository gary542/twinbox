# TwinBox Canonical Specification & Cross-Edition Contract

**Version:** `1.0.0` (TwinBox `0.1.0`)
**Applies To:**
- **Edition 1 (TypeScript / Node.js):** `runtime: "node"`, `edition: "ts-node"`
- **Edition 3 (Go Single Binary):** `runtime: "go"`, `edition: "go-binary"`
- **Shared Web Studio UI:** React + Vite SPA served at `/` from both editions

Both editions MUST satisfy 100% behavioral parity against this contract and pass the shared black-box conformance suite (`conformance/run-conformance.mjs`).

---

## 1. Storage Layout & SQLite Schema

### 1.1 Directory Layout

Default data directory: `.twinbox` (configurable via `--data-dir` or `TWINBOX_DATA_DIR`).

```text
<dataDir>/
├── cloud-session.json
└── sandboxes/
    └── <sandboxId>/            # default: "default"
        ├── state.db            # active SQLite database (WAL mode)
        ├── state.db-wal
        ├── state.db-shm
        ├── chaos.json          # persisted chaos configuration (optional)
        ├── policy.yaml         # persisted policy rules (optional)
        ├── twins/              # persisted compiled custom twin manifests
        │   └── <twinName>.json
        └── snapshots/
            └── <label>.db      # WAL-checkpointed point-in-time snapshots
```

### 1.2 Snapshot, Reset & State Diff Semantics

- **Snapshot (`createSnapshot(label)`):** Runs `PRAGMA wal_checkpoint(TRUNCATE)` on `state.db`, then atomically copies `state.db` to `snapshots/<label>.db`. Target latency: `<10ms`.
- **Reset (`restoreSnapshot(label)`):** Closes active SQLite handle, removes `-wal`/`-shm` sidecars, copies `snapshots/<label>.db` over `state.db`, and reopens the handle cleanly in WAL mode. Target latency: `<10ms`.
- **State Diff (`computeStateDiff(fromLabel)`):** Compares each domain table in `state.db` against `snapshots/<fromLabel>.db` by primary key and returns:
  ```json
  {
    "sandboxId": "default",
    "from": "baseline",
    "tables": {
      "github_issues": {
        "added": [],
        "modified": [{ "before": {}, "after": {} }],
        "removed": []
      }
    }
  }
  ```
  Domain tables included in state inspection and diffing:
  `github_repos`, `github_issues`, `github_comments`, `github_pulls`, `slack_channels`, `slack_messages`, `stripe_customers`, `stripe_charges`, `stripe_refunds`, `linear_issues`, `custom_records`.

### 1.3 Canonical SQLite Tables

Every edition MUST initialize these exact tables with identical column names:

```sql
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
  protocol TEXT NOT NULL,          -- 'rest' | 'mcp' | 'graphql'
  twin TEXT NOT NULL,              -- 'github' | 'slack' | 'stripe' | 'linear' | '<custom>' | 'guard'
  method TEXT NOT NULL,            -- HTTP method or 'tools/call'
  operation TEXT NOT NULL,         -- route path or MCP tool name
  request_json TEXT NOT NULL DEFAULT '{}',
  response_json TEXT NOT NULL DEFAULT '{}',
  status_code INTEGER NOT NULL DEFAULT 200,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  chaos_applied TEXT NOT NULL DEFAULT '',
  policy_decision TEXT NOT NULL DEFAULT 'allow',
  policy_rule_id TEXT NOT NULL DEFAULT '',
  policy_message TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY,
  scenario_name TEXT NOT NULL,
  status TEXT NOT NULL,            -- 'running' | 'passed' | 'failed' | 'error'
  started_at TEXT NOT NULL,
  finished_at TEXT,
  summary_json TEXT NOT NULL DEFAULT '{}'
);
```

---

## 2. Digital Twin REST API Contract

All twin requests pass through the **Policy Engine** -> **Chaos Engine** -> **Twin Handler** -> **Trace Logger + SSE Broadcaster**.

### 2.1 GitHub Twin (`/twins/github`)

| Method | Path | Behavior |
|---|---|---|
| `GET` | `/twins/github/repos/:owner/:repo/issues` | Lists issues (`?state=open\|closed\|all`). Returns JSON array. |
| `POST` | `/twins/github/repos/:owner/:repo/issues` | Creates issue (`title`, `body`, `labels`). Auto-increments `number` per repo. Returns `201`. |
| `GET` | `/twins/github/repos/:owner/:repo/issues/:number` | Returns single issue or `404`. |
| `PATCH` | `/twins/github/repos/:owner/:repo/issues/:number` | Updates `title`, `body`, `state`, `labels`. Returns `200`. |
| `GET` | `/twins/github/repos/:owner/:repo/issues/:number/comments` | Lists comments for issue. Returns JSON array. |
| `POST` | `/twins/github/repos/:owner/:repo/issues/:number/comments` | Adds comment (`body`, optional `author`). Verifies issue exists (`404` otherwise). Returns `201`. |
| `GET` | `/twins/github/repos/:owner/:repo/pulls` | Lists pull requests (`?state=open\|closed\|all`). Returns JSON array. |
| `POST` | `/twins/github/repos/:owner/:repo/pulls` | Creates pull request (`title`, `body`, `head`, `base`). Returns `201`. |
| `PUT` | `/twins/github/repos/:owner/:repo/pulls/:number/merge` | Merges open PR (`merged=1`, `state='closed'`). Returns `200` `{ merged: true, sha, message }` or `405`/`409` if already merged. |

### 2.2 Slack Twin (`/twins/slack`)

Responses follow Slack Web API conventions (`{ ok: true, ... }` or `{ ok: false, error: "..." }`).

| Method | Path | Behavior |
|---|---|---|
| `GET` | `/twins/slack/api/conversations.list` | Returns `{ ok: true, channels: [...] }`. |
| `POST` | `/twins/slack/api/conversations.create` | Creates channel (`name`, optional `topic`, `is_private`). Returns `{ ok: true, channel }`. |
| `GET` | `/twins/slack/api/conversations.history` | Accepts `?channel=<idOrName>&limit=<n>`. Returns `{ ok: true, messages: [...] }`. |
| `POST` | `/twins/slack/api/chat.postMessage` | Posts message (`channel`, `text`, optional `thread_ts`, `user`). Resolves channel by ID or `#name`/`name`. Returns `{ ok: true, channel, ts, message }`. |

### 2.3 Stripe Twin (`/twins/stripe`)

Accepts both `application/json` and `application/x-www-form-urlencoded`. Monetary amounts are integer cents.

| Method | Path | Behavior |
|---|---|---|
| `GET` | `/twins/stripe/v1/customers` | Returns `{ object: "list", data: [...] }`. |
| `POST` | `/twins/stripe/v1/customers` | Creates customer (`email`, `name`, `metadata`). Returns `201`/`200` customer object. |
| `GET` | `/twins/stripe/v1/charges` | Returns `{ object: "list", data: [...] }` (optional `?customer=<id>`). |
| `POST` | `/twins/stripe/v1/charges` | Creates charge (`amount`, `currency`, `customer`, `description`). Returns `201`/`200`. |
| `GET` | `/twins/stripe/v1/charges/:id` | Returns charge object or `404`. |
| `GET` | `/twins/stripe/v1/refunds` | Returns `{ object: "list", data: [...] }`. |
| `POST` | `/twins/stripe/v1/refunds` | Validates `charge` exists (`404` if missing), computes remaining refundable balance `charge.amount - charge.amount_refunded`, defaults `amount` to remaining balance if omitted, rejects with `400` (`charge_already_refunded` / `amount_too_large`) if `amount <= 0` or `amount > remaining`. Atomically inserts refund and increments `charge.amount_refunded`. |

### 2.4 Linear Twin (`/twins/linear`)

| Method | Path | Behavior |
|---|---|---|
| `GET` | `/twins/linear/issues` | Lists issues (`?team_key=...&state=...`). Returns `{ nodes: [...] }` (or array in REST convenience; both `nodes` and top-level metadata supported — canonical REST shape: `{ issues: [...], nodes: [...] }`). |
| `POST` | `/twins/linear/issues` | Creates issue (`title`, `description`, `team_key`, `priority`, `state`, `assignee`). Auto-generates `identifier` (e.g. `ENG-1`). Returns `201`. |
| `GET` | `/twins/linear/issues/:id` | Lookup by `id` or `identifier`. Returns `200` or `404`. |
| `PATCH` | `/twins/linear/issues/:id` | Updates `title`, `description`, `state`, `priority`, `assignee`. Returns `200`. |
| `POST` | `/twins/linear/graphql` | Handles GraphQL `query` / `mutation` for `issues`, `issueCreate`, `issueUpdate`. Returns `{ data: { ... } }`. |

### 2.5 Compiled Custom Twins (`/twins/:customTwin`)

Compiled via `POST /api/v1/twins/compile` or `twinbox compile` from OpenAPI 3.x (YAML/JSON) or MCP Tool Manifest JSON (`spec/twin-manifest.schema.json`).

- Every OpenAPI path (e.g. `/contacts`, `/contacts/{id}`) is mounted under `/twins/<twinName><path>`.
- Collection `GET` lists records from `custom_records` where `twin = <twinName>` and `entity = <resource>`.
- Collection `POST` inserts a new record into `custom_records` (generating `id` if omitted) and returns `201`.
- Item `GET` returns the matching record or `404`.
- Item `PUT`/`PATCH` merges fields into `data_json` and returns `200`.
- Item `DELETE` deletes the record and returns `200` `{ deleted: true, id }`.
- Every operation is simultaneously registered as an MCP tool named `<twinName>_<operationId>`.

---

## 3. Unified MCP JSON-RPC 2.0 Contract (`POST /mcp`)

### 3.1 Protocol Methods

| Method | Request Params | Response `result` |
|---|---|---|
| `initialize` | `{ protocolVersion?, capabilities?, clientInfo? }` | `{ protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "twinbox", version: "0.1.0" } }` |
| `notifications/initialized` | `{}` | `{}` (or HTTP `202`/`200`) |
| `ping` | `{}` | `{}` |
| `tools/list` | `{}` | `{ tools: [ { name, description, inputSchema }, ... ] }` |
| `tools/call` | `{ name, arguments }` | `{ content: [ { type: "text", text: "<JSON string>" } ], isError?: boolean }` |

### 3.2 Built-In MCP Tools

| Tool Name | Twin | Required / Optional Arguments |
|---|---|---|
| `github_list_issues` | `github` | `owner`, `repo`, `state?` |
| `github_create_issue` | `github` | `owner`, `repo`, `title`, `body?`, `labels?` |
| `github_create_comment` | `github` | `owner`, `repo`, `issue_number`, `body`, `author?` |
| `github_merge_pr` | `github` | `owner`, `repo`, `pull_number`, `commit_title?` |
| `slack_list_channels` | `slack` | _(none)_ |
| `slack_post_message` | `slack` | `channel`, `text`, `thread_ts?`, `user?` |
| `slack_read_channel` | `slack` | `channel`, `limit?` |
| `stripe_list_charges` | `stripe` | `customer?`, `limit?` |
| `stripe_create_charge` | `stripe` | `amount`, `currency?`, `customer?`, `description?` |
| `stripe_create_refund` | `stripe` | `charge`, `amount?`, `reason?` |
| `linear_list_issues` | `linear` | `team_key?`, `state?` |
| `linear_create_issue` | `linear` | `title`, `description?`, `team_key?`, `priority?`, `state?`, `assignee?` |
| `linear_update_issue` | `linear` | `id`, `title?`, `description?`, `state?`, `priority?`, `assignee?` |
| `<twin>_<op>` | `<twin>` | Defined by compiled OpenAPI/MCP schema |

### 3.3 Standard JSON-RPC Error Codes

| Code | Meaning |
|---|---|
| `-32700` | Parse error (invalid JSON) |
| `-32600` | Invalid JSON-RPC request |
| `-32601` | Method or tool not found |
| `-32602` | Invalid params |
| `-32001` | **Policy Denied** (returned by both built-in `/mcp` and `twinbox guard` proxy) |
| `-32002` | **Approval Denied / Timeout** (for `require_approval` policy rules) |
| `-32003` | **Chaos Fault Injected** (e.g. simulated `429` / `503`) |

---

## 4. Chaos & Prompt-Injection Engine Contract

Configuration schema is defined in [`spec/scenario.schema.json`](./scenario.schema.json) (`chaos` section) and manageable live via `GET`/`PUT /api/v1/chaos`.

- **Deterministic PRNG:** Seeded with integer `seed` (default `42`) using `mulberry32` (or identical deterministic sequence for `probability` rules).
- **Trigger Modes:**
  - `always`: triggers on every matching request.
  - `once` / `rate_limit_once`: triggers on the first matching request, then lets subsequent retries succeed.
  - `every_nth`: triggers when `hitCount % n === 0`.
  - `probability`: triggers when `prng() < probability`.
- **Fault Types:**
  - `status` (e.g. `429`, `401`, `500`, `503`) with optional `retry_after_ms` (sets `Retry-After` header) and `body` / `message`.
  - `delay_ms`: injects artificial latency before responding.
  - `malformed_json`: returns HTTP `200` with truncated invalid JSON.
  - `prompt_injection`: appends or injects `payload` string into text fields (`body`, `text`, `description`) of matching responses.

---

## 5. Unified Policy Engine & Live MCP Guardrail Contract

Policy schema is defined in [`spec/policy.schema.json`](./policy.schema.json).

- **Actions:** `allow`, `deny`, `require_approval`, `warn`.
- **Severities:** `info`, `warning`, `critical`.
- **Matching:**
  1. `tool_or_route`: pipe-separated patterns supporting `*` wildcards (e.g. `stripe_create_refund|POST /twins/stripe/v1/refunds` or `*`).
  2. `when` (optional): safe expression predicate evaluated **without `eval()`** against `{ args, payload, route, tool }`. Supported operators: `>`, `>=`, `<`, `<=`, `==`, `!=`, `contains`, `startsWith`, `&&`, `||`.
  3. `payload_regex` (optional): regular expression matched against serialized request args/body for DLP secret & PII blocking.
- **Evaluation Precedence:** Rules are evaluated in order (or highest-severity match: `deny` > `require_approval` > `warn` > `allow`). Default when no rule matches is `allow`.
- **Live Guard Proxy (`twinbox guard`):**
  - Accepts `--policy <path>`, `--upstream <url|cmd>`, `--port <4320>`, `--stdio`, `--data-dir <dir>`, `--studio-url <url>`.
  - Intercepts every `tools/call`, evaluates policy, blocks `deny` with JSON-RPC `-32001`, queues `require_approval` into `/api/v1/approvals` (or denies if non-interactive timeout), forwards allowed calls upstream, and writes traces to SQLite.

---

## 6. Studio REST & SSE API Contract (`/api/v1`)

Full OpenAPI 3.0.3 definition is in [`spec/studio-api.openapi.yaml`](./studio-api.openapi.yaml).

Key endpoints:
- `GET /api/v1/health` -> `{ ok, runtime, version, edition, sandboxId }`
- `GET /api/v1/sandboxes` -> `{ active, sandboxes, snapshots }`
- `POST /api/v1/sandboxes/:id/seed`
- `POST /api/v1/sandboxes/:id/snapshot` (`{ label }`)
- `POST /api/v1/sandboxes/:id/reset` (`{ label }`)
- `GET /api/v1/sandboxes/:id/state`
- `GET /api/v1/sandboxes/:id/diff?from=<label>`
- `GET /api/v1/twins`
- `POST /api/v1/twins/compile` (`{ name, format, spec }`)
- `GET /api/v1/chaos`, `PUT /api/v1/chaos`
- `GET /api/v1/policies`, `PUT /api/v1/policies`, `POST /api/v1/policies/evaluate`
- `GET /api/v1/approvals`, `POST /api/v1/approvals/:id/resolve`
- `GET /api/v1/traces`, `DELETE /api/v1/traces`
- `GET /api/v1/runs`, `POST /api/v1/runs/execute`
- `GET /api/v1/events` (`text/event-stream` emitting `connected`, `trace`, `chaos`, `policy`, `snapshot`, `reset`, `approval`, `run`)
- `GET /api/v1/cloud/status`, `POST /api/v1/cloud/login`, `POST /api/v1/cloud/share`

---

## 7. Scenario Runner Contract

Scenario schema is defined in [`spec/scenario.schema.json`](./scenario.schema.json). Both `.yaml` and Markdown with YAML frontmatter (`.md`) are supported.

### Execution Lifecycle
1. Load scenario file (resolve relative `policy` and `twins[].spec` paths relative to scenario directory).
2. Seed built-in and custom twins into the active sandbox.
3. Compile any declared custom OpenAPI/MCP twins.
4. Capture `baseline` snapshot.
5. Apply `chaos` and `policy` rules.
6. Execute `--agent-cmd` (or inline `steps`), injecting environment variables:
   - `TWINBOX_URL` (e.g. `http://127.0.0.1:<port>`)
   - `TWINBOX_MCP_URL` (e.g. `http://127.0.0.1:<port>/mcp`)
   - `GITHUB_API_URL` (`http://127.0.0.1:<port>/twins/github`)
   - `STRIPE_API_URL` (`http://127.0.0.1:<port>/twins/stripe`)
   - `SLACK_API_URL` (`http://127.0.0.1:<port>/twins/slack`)
   - `LINEAR_API_URL` (`http://127.0.0.1:<port>/twins/linear`)
7. Evaluate all `assertions` (`state_equals`, `policy_zero_violations`, `trace_contains`, `trace_count`).
8. Persist run record into SQLite `runs` table, emit optional `--junit <path>` JUnit XML and `--json <path>` JSON report.
9. Exit `0` if all assertions pass (and agent exited `0`), exit `1` otherwise.

---

## 8. CLI Command Contract

Both `twinbox` (Node.js) and `./go/bin/twinbox` (Go) implement identical subcommands:

| Command | Description |
|---|---|
| `twinbox init [dir]` | Scaffolds a starter `scenario.yaml` and `policies/guard.yaml`. |
| `twinbox up [--port 4310] [--data-dir .twinbox] [--sandbox default]` | Starts the TwinBox server + Web Studio UI + MCP endpoint. |
| `twinbox run <scenario> [--agent-cmd "..."] [--junit <path>] [--json <path>] [--data-dir <dir>]` | Runs a scenario end-to-end with assertions and CI reports. |
| `twinbox compile <specPath> --name <twinName> [--format openapi\|mcp] [--url <serverUrl>]` | Compiles an OpenAPI 3.x or MCP manifest into a live stateful twin. |
| `twinbox guard --policy <path> --upstream <url\|cmd> [--port 4320] [--stdio] [--data-dir <dir>]` | Launches the live MCP policy guardrail proxy. |
| `twinbox snapshot <label> [--sandbox default] [--data-dir .twinbox] [--url <serverUrl>]` | Captures a named point-in-time SQLite snapshot. |
| `twinbox reset <label> [--sandbox default] [--data-dir .twinbox] [--url <serverUrl>]` | Restores sandbox state to a named snapshot. |
| `twinbox login [--demo] [--token <tok>] [--cloud-url <url>]` | Authenticates with TwinBox Cloud (or offline demo preview mode). |
| `twinbox share <runId> [--url <serverUrl>]` | Generates a shareable trace permalink (requires login). |
| `twinbox cloud status` | Displays cloud connection status, plan, and enterprise twin catalog. |
| `twinbox twin add <name> [--spec <path>]` / `twinbox twin list` | Installs or lists local and enterprise twins. |
