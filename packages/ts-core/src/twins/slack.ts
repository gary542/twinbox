import crypto from "node:crypto";
import type { SqliteStore } from "../storage/sqlite-store.js";
import type { McpToolDefinition, SlackChannelRow, SlackMessageRow } from "../types.js";

let tsCounter = 0;

function nextSlackTs(): string {
  tsCounter = (tsCounter + 1) % 999999;
  return `${Math.floor(Date.now() / 1000)}.${String(tsCounter).padStart(6, "0")}`;
}

export class SlackTwin {
  constructor(private readonly store: SqliteStore) {}

  private resolveChannel(idOrName: string): SlackChannelRow | undefined {
    const cleaned = idOrName.replace(/^#/, "").trim();
    return this.store.connection
      .prepare("SELECT * FROM slack_channels WHERE id = ? OR name = ?")
      .get(cleaned, cleaned) as unknown as SlackChannelRow | undefined;
  }

  public listChannels() {
    const rows = this.store.connection
      .prepare("SELECT * FROM slack_channels ORDER BY name ASC")
      .all() as unknown as SlackChannelRow[];
    return {
      ok: true,
      channels: rows.map((r) => ({
        id: r.id,
        name: r.name,
        topic: { value: r.topic },
        is_private: Boolean(r.is_private),
        created_at: r.created_at,
      })),
    };
  }

  public createChannel(input: { name: string; topic?: string; is_private?: boolean }) {
    const name = String(input.name ?? "").replace(/^#/, "").trim();
    if (!name) {
      return { status: 400, body: { ok: false, error: "invalid_name" } };
    }
    const existing = this.resolveChannel(name);
    if (existing) {
      return { status: 409, body: { ok: false, error: "name_taken" } };
    }

    const id = `C_${crypto.randomBytes(4).toString("hex").toUpperCase()}`;
    const now = new Date().toISOString();
    this.store.connection
      .prepare(`
        INSERT INTO slack_channels (id, name, topic, is_private, created_at)
        VALUES (?, ?, ?, ?, ?)
      `)
      .run(id, name, String(input.topic ?? ""), input.is_private ? 1 : 0, now);

    return {
      status: 200,
      body: {
        ok: true,
        channel: {
          id,
          name,
          topic: { value: String(input.topic ?? "") },
          is_private: Boolean(input.is_private),
          created_at: now,
        },
      },
    };
  }

  public getHistory(channelIdOrName: string, limit = 50) {
    const ch = this.resolveChannel(channelIdOrName);
    if (!ch) {
      return { status: 404, body: { ok: false, error: "channel_not_found" } };
    }
    const safeLimit = Math.max(1, Math.min(500, Number(limit || 50)));
    const rows = this.store.connection
      .prepare(
        "SELECT * FROM slack_messages WHERE channel_id = ? ORDER BY id DESC LIMIT ?",
      )
      .all(ch.id, safeLimit) as unknown as SlackMessageRow[];

    return {
      status: 200,
      body: {
        ok: true,
        channel: ch.id,
        messages: rows.reverse().map((m) => ({
          type: "message",
          ts: m.ts,
          user: m.user_id,
          text: m.text,
          thread_ts: m.thread_ts,
          channel: m.channel_id,
          created_at: m.created_at,
        })),
      },
    };
  }

  public postMessage(input: {
    channel: string;
    text: string;
    thread_ts?: string;
    user?: string;
  }) {
    const ch = this.resolveChannel(String(input.channel ?? ""));
    if (!ch) {
      return { status: 404, body: { ok: false, error: "channel_not_found" } };
    }

    const ts = nextSlackTs();
    const now = new Date().toISOString();
    const userId = String(input.user ?? "U_AGENT");
    const text = String(input.text ?? "");
    const threadTs = input.thread_ts ? String(input.thread_ts) : null;

    this.store.connection
      .prepare(`
        INSERT INTO slack_messages (channel_id, ts, user_id, text, thread_ts, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `)
      .run(ch.id, ts, userId, text, threadTs, now);

    return {
      status: 200,
      body: {
        ok: true,
        channel: ch.id,
        ts,
        message: {
          type: "message",
          ts,
          user: userId,
          text,
          thread_ts: threadTs,
          channel: ch.id,
        },
      },
    };
  }

  public static mcpTools(): McpToolDefinition[] {
    return [
      {
        name: "slack_list_channels",
        description: "List all Slack channels in the workspace",
        inputSchema: { type: "object", properties: {} },
      },
      {
        name: "slack_post_message",
        description: "Post a message to a Slack channel (by channel ID or name)",
        inputSchema: {
          type: "object",
          required: ["channel", "text"],
          properties: {
            channel: { type: "string" },
            text: { type: "string" },
            thread_ts: { type: "string" },
            user: { type: "string" },
          },
        },
      },
      {
        name: "slack_read_channel",
        description: "Read recent messages from a Slack channel",
        inputSchema: {
          type: "object",
          required: ["channel"],
          properties: {
            channel: { type: "string" },
            limit: { type: "integer", default: 50 },
          },
        },
      },
    ];
  }
}
