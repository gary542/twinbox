import crypto from "node:crypto";
import type { SqliteStore } from "../storage/sqlite-store.js";
import type { LinearIssueRow, McpToolDefinition } from "../types.js";

function formatLinearIssue(row: LinearIssueRow) {
  let labels: string[] = [];
  try {
    labels = JSON.parse(row.labels_json);
  } catch {
    labels = [];
  }
  return {
    id: row.id,
    identifier: row.identifier,
    team_key: row.team_key,
    teamKey: row.team_key,
    title: row.title,
    description: row.description,
    state: row.state,
    priority: row.priority,
    assignee: row.assignee,
    labels,
    created_at: row.created_at,
    updated_at: row.updated_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class LinearTwin {
  constructor(private readonly store: SqliteStore) {}

  public listIssues(filter?: { team_key?: string; state?: string }) {
    const clauses: string[] = [];
    const params: string[] = [];
    if (filter?.team_key) {
      clauses.push("team_key = ?");
      params.push(filter.team_key);
    }
    if (filter?.state) {
      clauses.push("state = ?");
      params.push(filter.state);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const rows = this.store.connection
      .prepare(`SELECT * FROM linear_issues ${where} ORDER BY created_at ASC`)
      .all(...params) as unknown as LinearIssueRow[];
    const items = rows.map(formatLinearIssue);
    return { issues: items, nodes: items };
  }

  public getIssue(idOrIdentifier: string) {
    const row = this.store.connection
      .prepare("SELECT * FROM linear_issues WHERE id = ? OR identifier = ?")
      .get(idOrIdentifier, idOrIdentifier) as unknown as LinearIssueRow | undefined;
    return row ? formatLinearIssue(row) : null;
  }

  private nextIdentifier(teamKey: string): string {
    const rows = this.store.connection
      .prepare("SELECT identifier FROM linear_issues WHERE team_key = ?")
      .all(teamKey) as Array<{ identifier: string }>;
    let maxNum = 0;
    for (const r of rows) {
      const m = r.identifier.match(/-(\d+)$/);
      if (m) {
        maxNum = Math.max(maxNum, Number(m[1]));
      }
    }
    return `${teamKey}-${maxNum + 1}`;
  }

  public createIssue(input: {
    title: string;
    description?: string;
    team_key?: string;
    teamKey?: string;
    priority?: number;
    state?: string;
    assignee?: string;
    labels?: string[];
  }) {
    const teamKey = String(input.team_key ?? input.teamKey ?? "ENG").toUpperCase();
    const id = `lin_${crypto.randomBytes(6).toString("hex")}`;
    const identifier = this.nextIdentifier(teamKey);
    const now = new Date().toISOString();
    const labels = Array.isArray(input.labels) ? input.labels : [];

    this.store.connection
      .prepare(`
        INSERT INTO linear_issues (id, identifier, team_key, title, description, state, priority, assignee, labels_json, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        id,
        identifier,
        teamKey,
        String(input.title),
        String(input.description ?? ""),
        String(input.state ?? "Todo"),
        Number(input.priority ?? 2),
        String(input.assignee ?? ""),
        JSON.stringify(labels),
        now,
        now,
      );

    return this.getIssue(id)!;
  }

  public updateIssue(
    idOrIdentifier: string,
    patch: {
      title?: string;
      description?: string;
      state?: string;
      priority?: number;
      assignee?: string;
      labels?: string[];
    },
  ) {
    const existing = this.store.connection
      .prepare("SELECT * FROM linear_issues WHERE id = ? OR identifier = ?")
      .get(idOrIdentifier, idOrIdentifier) as unknown as LinearIssueRow | undefined;
    if (!existing) return null;

    const now = new Date().toISOString();
    this.store.connection
      .prepare(`
        UPDATE linear_issues
        SET title = ?, description = ?, state = ?, priority = ?, assignee = ?, labels_json = ?, updated_at = ?
        WHERE id = ?
      `)
      .run(
        patch.title !== undefined ? String(patch.title) : existing.title,
        patch.description !== undefined ? String(patch.description) : existing.description,
        patch.state !== undefined ? String(patch.state) : existing.state,
        patch.priority !== undefined ? Number(patch.priority) : existing.priority,
        patch.assignee !== undefined ? String(patch.assignee) : existing.assignee,
        patch.labels !== undefined ? JSON.stringify(patch.labels) : existing.labels_json,
        now,
        existing.id,
      );

    return this.getIssue(existing.id)!;
  }

  public executeGraphQL(query: string, variables: Record<string, unknown> = {}) {
    const q = String(query ?? "");

    if (/\bissueCreate\b/.test(q)) {
      const input = (variables.input as Record<string, unknown>) ?? {
        title: extractGraphqlStringArg(q, "title") ?? String(variables.title ?? "Untitled Issue"),
        description: extractGraphqlStringArg(q, "description") ?? String(variables.description ?? ""),
        team_key: extractGraphqlStringArg(q, "teamKey") ?? extractGraphqlStringArg(q, "team_key") ?? String(variables.teamKey ?? variables.team_key ?? "ENG"),
        state: extractGraphqlStringArg(q, "state") ?? (variables.state as string | undefined),
        priority: extractGraphqlIntArg(q, "priority") ?? (variables.priority as number | undefined),
        assignee: extractGraphqlStringArg(q, "assignee") ?? (variables.assignee as string | undefined),
      };
      const issue = this.createIssue({
        title: String(input.title ?? "Untitled Issue"),
        description: input.description !== undefined ? String(input.description) : undefined,
        team_key: (input.team_key ?? input.teamKey) as string | undefined,
        state: input.state as string | undefined,
        priority: input.priority !== undefined ? Number(input.priority) : undefined,
        assignee: input.assignee as string | undefined,
      });
      return { data: { issueCreate: { success: true, issue } } };
    }

    if (/\bissueUpdate\b/.test(q)) {
      const id =
        String(variables.id ?? extractGraphqlStringArg(q, "id") ?? "");
      const input = (variables.input as Record<string, unknown>) ?? {
        title: extractGraphqlStringArg(q, "title") ?? (variables.title as string | undefined),
        description: extractGraphqlStringArg(q, "description") ?? (variables.description as string | undefined),
        state: extractGraphqlStringArg(q, "state") ?? (variables.state as string | undefined),
        priority: extractGraphqlIntArg(q, "priority") ?? (variables.priority as number | undefined),
        assignee: extractGraphqlStringArg(q, "assignee") ?? (variables.assignee as string | undefined),
      };
      const issue = this.updateIssue(id, {
        title: input.title as string | undefined,
        description: input.description as string | undefined,
        state: input.state as string | undefined,
        priority: input.priority !== undefined ? Number(input.priority) : undefined,
        assignee: input.assignee as string | undefined,
      });
      if (!issue) {
        return { data: { issueUpdate: { success: false, issue: null } }, errors: [{ message: `Issue ${id} not found` }] };
      }
      return { data: { issueUpdate: { success: true, issue } } };
    }

    if (/\bissues\b/.test(q)) {
      const teamKey = (variables.teamKey ?? variables.team_key ?? extractGraphqlStringArg(q, "teamKey")) as string | undefined;
      const state = (variables.state ?? extractGraphqlStringArg(q, "state")) as string | undefined;
      const listed = this.listIssues({ team_key: teamKey, state });
      return { data: { issues: { nodes: listed.nodes } } };
    }

    return {
      data: null,
      errors: [{ message: "Unsupported GraphQL operation. Supported: issues, issueCreate, issueUpdate." }],
    };
  }

  public static mcpTools(): McpToolDefinition[] {
    return [
      {
        name: "linear_list_issues",
        description: "List Linear issues (optionally filtered by team_key or state)",
        inputSchema: {
          type: "object",
          properties: {
            team_key: { type: "string" },
            state: { type: "string" },
          },
        },
      },
      {
        name: "linear_create_issue",
        description: "Create a new Linear issue",
        inputSchema: {
          type: "object",
          required: ["title"],
          properties: {
            title: { type: "string" },
            description: { type: "string" },
            team_key: { type: "string", default: "ENG" },
            priority: { type: "integer", default: 2 },
            state: { type: "string", default: "Todo" },
            assignee: { type: "string" },
          },
        },
      },
      {
        name: "linear_update_issue",
        description: "Update an existing Linear issue by ID or identifier (e.g. ENG-1)",
        inputSchema: {
          type: "object",
          required: ["id"],
          properties: {
            id: { type: "string" },
            title: { type: "string" },
            description: { type: "string" },
            state: { type: "string" },
            priority: { type: "integer" },
            assignee: { type: "string" },
          },
        },
      },
    ];
  }
}

function extractGraphqlStringArg(query: string, key: string): string | undefined {
  const re = new RegExp(`\\b${key}\\s*:\\s*"([^"]*)"`);
  const m = query.match(re);
  return m ? m[1] : undefined;
}

function extractGraphqlIntArg(query: string, key: string): number | undefined {
  const re = new RegExp(`\\b${key}\\s*:\\s*(-?\\d+)`);
  const m = query.match(re);
  return m ? Number(m[1]) : undefined;
}
