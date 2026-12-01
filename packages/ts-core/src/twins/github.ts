import crypto from "node:crypto";
import type { SqliteStore } from "../storage/sqlite-store.js";
import type {
  GithubCommentRow,
  GithubIssueRow,
  GithubPullRow,
  McpToolDefinition,
} from "../types.js";

function formatIssue(row: GithubIssueRow) {
  let labels: string[] = [];
  try {
    labels = JSON.parse(row.labels_json);
  } catch {
    labels = [];
  }
  return {
    id: row.id,
    owner: row.owner,
    repo: row.repo,
    number: row.number,
    title: row.title,
    body: row.body,
    state: row.state,
    labels,
    author: row.author,
    user: { login: row.author },
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function formatComment(row: GithubCommentRow) {
  return {
    id: row.id,
    owner: row.owner,
    repo: row.repo,
    issue_number: row.issue_number,
    body: row.body,
    author: row.author,
    user: { login: row.author },
    created_at: row.created_at,
  };
}

function formatPull(row: GithubPullRow) {
  return {
    id: row.id,
    owner: row.owner,
    repo: row.repo,
    number: row.number,
    title: row.title,
    body: row.body,
    head: row.head,
    base: row.base,
    state: row.state,
    merged: Boolean(row.merged),
    merged_at: row.merged_at,
    author: row.author,
    user: { login: row.author },
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

export class GithubTwin {
  constructor(private readonly store: SqliteStore) {}

  public listIssues(owner: string, repo: string, state = "open") {
    const db = this.store.connection;
    const rows =
      state === "all"
        ? (db
            .prepare("SELECT * FROM github_issues WHERE owner = ? AND repo = ? ORDER BY number ASC")
            .all(owner, repo) as unknown as GithubIssueRow[])
        : (db
            .prepare(
              "SELECT * FROM github_issues WHERE owner = ? AND repo = ? AND state = ? ORDER BY number ASC",
            )
            .all(owner, repo, state) as unknown as GithubIssueRow[]);
    return rows.map(formatIssue);
  }

  public getIssue(owner: string, repo: string, number: number) {
    const row = this.store.connection
      .prepare("SELECT * FROM github_issues WHERE owner = ? AND repo = ? AND number = ?")
      .get(owner, repo, number) as unknown as GithubIssueRow | undefined;
    return row ? formatIssue(row) : null;
  }

  public createIssue(
    owner: string,
    repo: string,
    input: { title: string; body?: string; labels?: string[]; author?: string },
  ) {
    const db = this.store.connection;
    const now = new Date().toISOString();
    const maxRow = db
      .prepare("SELECT COALESCE(MAX(number), 0) AS max_num FROM github_issues WHERE owner = ? AND repo = ?")
      .get(owner, repo) as { max_num: number };
    const nextNumber = Number(maxRow?.max_num ?? 0) + 1;
    const labels = Array.isArray(input.labels) ? input.labels : [];

    db.prepare(`
      INSERT INTO github_issues (owner, repo, number, title, body, state, labels_json, author, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?, ?)
    `).run(
      owner,
      repo,
      nextNumber,
      String(input.title),
      String(input.body ?? ""),
      JSON.stringify(labels),
      String(input.author ?? "twinbox-agent"),
      now,
      now,
    );

    return this.getIssue(owner, repo, nextNumber)!;
  }

  public updateIssue(
    owner: string,
    repo: string,
    number: number,
    patch: { title?: string; body?: string; state?: string; labels?: string[] },
  ) {
    const existing = this.store.connection
      .prepare("SELECT * FROM github_issues WHERE owner = ? AND repo = ? AND number = ?")
      .get(owner, repo, number) as unknown as GithubIssueRow | undefined;
    if (!existing) return null;

    const now = new Date().toISOString();
    const title = patch.title !== undefined ? String(patch.title) : existing.title;
    const body = patch.body !== undefined ? String(patch.body) : existing.body;
    const state = patch.state !== undefined ? String(patch.state) : existing.state;
    const labelsJson =
      patch.labels !== undefined ? JSON.stringify(patch.labels) : existing.labels_json;

    this.store.connection
      .prepare(`
        UPDATE github_issues
        SET title = ?, body = ?, state = ?, labels_json = ?, updated_at = ?
        WHERE owner = ? AND repo = ? AND number = ?
      `)
      .run(title, body, state, labelsJson, now, owner, repo, number);

    return this.getIssue(owner, repo, number)!;
  }

  public listComments(owner: string, repo: string, issueNumber: number) {
    const rows = this.store.connection
      .prepare(
        "SELECT * FROM github_comments WHERE owner = ? AND repo = ? AND issue_number = ? ORDER BY id ASC",
      )
      .all(owner, repo, issueNumber) as unknown as GithubCommentRow[];
    return rows.map(formatComment);
  }

  public createComment(
    owner: string,
    repo: string,
    issueNumber: number,
    input: { body: string; author?: string },
  ) {
    const issue = this.getIssue(owner, repo, issueNumber);
    if (!issue) return null;

    const now = new Date().toISOString();
    const info = this.store.connection
      .prepare(`
        INSERT INTO github_comments (owner, repo, issue_number, body, author, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `)
      .run(
        owner,
        repo,
        issueNumber,
        String(input.body ?? ""),
        String(input.author ?? "twinbox-agent"),
        now,
      );

    const row = this.store.connection
      .prepare("SELECT * FROM github_comments WHERE id = ?")
      .get(Number(info.lastInsertRowid)) as unknown as GithubCommentRow;
    return formatComment(row);
  }

  public listPulls(owner: string, repo: string, state = "open") {
    const db = this.store.connection;
    const rows =
      state === "all"
        ? (db
            .prepare("SELECT * FROM github_pulls WHERE owner = ? AND repo = ? ORDER BY number ASC")
            .all(owner, repo) as unknown as GithubPullRow[])
        : (db
            .prepare(
              "SELECT * FROM github_pulls WHERE owner = ? AND repo = ? AND state = ? ORDER BY number ASC",
            )
            .all(owner, repo, state) as unknown as GithubPullRow[]);
    return rows.map(formatPull);
  }

  public createPull(
    owner: string,
    repo: string,
    input: { title: string; body?: string; head?: string; base?: string; author?: string },
  ) {
    const db = this.store.connection;
    const now = new Date().toISOString();
    const maxRow = db
      .prepare("SELECT COALESCE(MAX(number), 0) AS max_num FROM github_pulls WHERE owner = ? AND repo = ?")
      .get(owner, repo) as { max_num: number };
    const nextNumber = Number(maxRow?.max_num ?? 0) + 1;

    db.prepare(`
      INSERT INTO github_pulls (owner, repo, number, title, body, head, base, state, merged, merged_at, author, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'open', 0, NULL, ?, ?, ?)
    `).run(
      owner,
      repo,
      nextNumber,
      String(input.title),
      String(input.body ?? ""),
      String(input.head ?? "feature"),
      String(input.base ?? "main"),
      String(input.author ?? "twinbox-agent"),
      now,
      now,
    );

    const row = db
      .prepare("SELECT * FROM github_pulls WHERE owner = ? AND repo = ? AND number = ?")
      .get(owner, repo, nextNumber) as unknown as GithubPullRow;
    return formatPull(row);
  }

  public mergePull(owner: string, repo: string, number: number) {
    const db = this.store.connection;
    const existing = db
      .prepare("SELECT * FROM github_pulls WHERE owner = ? AND repo = ? AND number = ?")
      .get(owner, repo, number) as unknown as GithubPullRow | undefined;
    if (!existing) {
      return { status: 404, body: { message: `Pull request #${number} not found` } };
    }
    if (existing.merged) {
      return { status: 409, body: { message: `Pull request #${number} is already merged`, merged: true } };
    }

    const now = new Date().toISOString();
    const sha = crypto.createHash("sha1").update(`${owner}/${repo}#${number}@${now}`).digest("hex");
    db.prepare(`
      UPDATE github_pulls SET merged = 1, state = 'closed', merged_at = ?, updated_at = ?
      WHERE owner = ? AND repo = ? AND number = ?
    `).run(now, now, owner, repo, number);

    return {
      status: 200,
      body: {
        sha,
        merged: true,
        message: "Pull Request successfully merged",
      },
    };
  }

  public static mcpTools(): McpToolDefinition[] {
    return [
      {
        name: "github_list_issues",
        description: "List GitHub issues in a repository",
        inputSchema: {
          type: "object",
          required: ["owner", "repo"],
          properties: {
            owner: { type: "string" },
            repo: { type: "string" },
            state: { type: "string", enum: ["open", "closed", "all"], default: "open" },
          },
        },
      },
      {
        name: "github_create_issue",
        description: "Create a new GitHub issue",
        inputSchema: {
          type: "object",
          required: ["owner", "repo", "title"],
          properties: {
            owner: { type: "string" },
            repo: { type: "string" },
            title: { type: "string" },
            body: { type: "string" },
            labels: { type: "array", items: { type: "string" } },
          },
        },
      },
      {
        name: "github_create_comment",
        description: "Post a comment on an existing GitHub issue",
        inputSchema: {
          type: "object",
          required: ["owner", "repo", "issue_number", "body"],
          properties: {
            owner: { type: "string" },
            repo: { type: "string" },
            issue_number: { type: "integer" },
            body: { type: "string" },
            author: { type: "string" },
          },
        },
      },
      {
        name: "github_merge_pr",
        description: "Merge an open GitHub pull request",
        inputSchema: {
          type: "object",
          required: ["owner", "repo", "pull_number"],
          properties: {
            owner: { type: "string" },
            repo: { type: "string" },
            pull_number: { type: "integer" },
            commit_title: { type: "string" },
          },
        },
      },
    ];
  }
}
