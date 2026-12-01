import crypto from "node:crypto";
import type { SqliteStore } from "../storage/sqlite-store.js";
import type {
  McpToolDefinition,
  StripeChargeRow,
  StripeCustomerRow,
  StripeRefundRow,
} from "../types.js";

function parseJsonObject(str: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(str);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function formatCustomer(row: StripeCustomerRow) {
  return {
    id: row.id,
    object: "customer",
    email: row.email,
    name: row.name,
    metadata: parseJsonObject(row.metadata_json),
    created: Math.floor(Date.parse(row.created_at) / 1000) || Math.floor(Date.now() / 1000),
    created_at: row.created_at,
  };
}

function formatCharge(row: StripeChargeRow) {
  return {
    id: row.id,
    object: "charge",
    customer: row.customer_id || null,
    customer_id: row.customer_id,
    amount: row.amount,
    amount_refunded: row.amount_refunded,
    currency: row.currency,
    status: row.status,
    refunded: row.amount_refunded >= row.amount && row.amount > 0,
    description: row.description,
    metadata: parseJsonObject(row.metadata_json),
    created: Math.floor(Date.parse(row.created_at) / 1000) || Math.floor(Date.now() / 1000),
    created_at: row.created_at,
  };
}

function formatRefund(row: StripeRefundRow) {
  return {
    id: row.id,
    object: "refund",
    charge: row.charge_id,
    charge_id: row.charge_id,
    amount: row.amount,
    currency: row.currency,
    reason: row.reason || null,
    status: row.status,
    metadata: parseJsonObject(row.metadata_json),
    created: Math.floor(Date.parse(row.created_at) / 1000) || Math.floor(Date.now() / 1000),
    created_at: row.created_at,
  };
}

export class StripeTwin {
  constructor(private readonly store: SqliteStore) {}

  public listCustomers() {
    const rows = this.store.connection
      .prepare("SELECT * FROM stripe_customers ORDER BY created_at DESC")
      .all() as unknown as StripeCustomerRow[];
    return {
      object: "list",
      data: rows.map(formatCustomer),
      has_more: false,
    };
  }

  public createCustomer(input: {
    id?: string;
    email?: string;
    name?: string;
    metadata?: Record<string, unknown>;
  }) {
    const id = input.id ? String(input.id) : `cus_${crypto.randomBytes(6).toString("hex")}`;
    const now = new Date().toISOString();
    const metaJson = JSON.stringify(input.metadata ?? {});
    this.store.connection
      .prepare(`
        INSERT INTO stripe_customers (id, email, name, metadata_json, created_at)
        VALUES (?, ?, ?, ?, ?)
      `)
      .run(id, String(input.email ?? ""), String(input.name ?? ""), metaJson, now);
    const row = this.store.connection
      .prepare("SELECT * FROM stripe_customers WHERE id = ?")
      .get(id) as unknown as StripeCustomerRow;
    return formatCustomer(row);
  }

  public listCharges(customerId?: string, limit = 100) {
    const safeLimit = Math.max(1, Math.min(500, Number(limit || 100)));
    const rows = customerId
      ? (this.store.connection
          .prepare(
            "SELECT * FROM stripe_charges WHERE customer_id = ? ORDER BY created_at DESC LIMIT ?",
          )
          .all(customerId, safeLimit) as unknown as StripeChargeRow[])
      : (this.store.connection
          .prepare("SELECT * FROM stripe_charges ORDER BY created_at DESC LIMIT ?")
          .all(safeLimit) as unknown as StripeChargeRow[]);
    return {
      object: "list",
      data: rows.map(formatCharge),
      has_more: false,
    };
  }

  public getCharge(id: string) {
    const row = this.store.connection
      .prepare("SELECT * FROM stripe_charges WHERE id = ?")
      .get(id) as unknown as StripeChargeRow | undefined;
    return row ? formatCharge(row) : null;
  }

  public createCharge(input: {
    id?: string;
    amount: number;
    currency?: string;
    customer?: string;
    customer_id?: string;
    description?: string;
    metadata?: Record<string, unknown>;
  }) {
    const amount = Number(input.amount);
    if (!Number.isFinite(amount) || amount <= 0) {
      return {
        status: 400,
        body: { error: { type: "invalid_request_error", code: "amount_invalid", message: "Charge amount must be a positive integer in cents." } },
      };
    }

    const id = input.id ? String(input.id) : `ch_${crypto.randomBytes(6).toString("hex")}`;
    const now = new Date().toISOString();
    const customerId = String(input.customer ?? input.customer_id ?? "");
    const currency = String(input.currency ?? "usd").toLowerCase();
    const metaJson = JSON.stringify(input.metadata ?? {});

    this.store.connection
      .prepare(`
        INSERT INTO stripe_charges (id, customer_id, amount, amount_refunded, currency, status, description, metadata_json, created_at)
        VALUES (?, ?, ?, 0, ?, 'succeeded', ?, ?, ?)
      `)
      .run(id, customerId, Math.round(amount), currency, String(input.description ?? ""), metaJson, now);

    const row = this.store.connection
      .prepare("SELECT * FROM stripe_charges WHERE id = ?")
      .get(id) as unknown as StripeChargeRow;
    return { status: 201, body: formatCharge(row) };
  }

  public listRefunds() {
    const rows = this.store.connection
      .prepare("SELECT * FROM stripe_refunds ORDER BY created_at DESC")
      .all() as unknown as StripeRefundRow[];
    return {
      object: "list",
      data: rows.map(formatRefund),
      has_more: false,
    };
  }

  public createRefund(input: {
    charge?: string;
    charge_id?: string;
    amount?: number;
    reason?: string;
    metadata?: Record<string, unknown>;
  }) {
    const chargeId = String(input.charge ?? input.charge_id ?? "").trim();
    if (!chargeId) {
      return {
        status: 400,
        body: {
          error: {
            type: "invalid_request_error",
            code: "parameter_missing",
            message: "Missing required param: charge.",
          },
        },
      };
    }

    const db = this.store.connection;
    db.exec("BEGIN IMMEDIATE");
    try {
      const charge = db
        .prepare("SELECT * FROM stripe_charges WHERE id = ?")
        .get(chargeId) as unknown as StripeChargeRow | undefined;

      if (!charge) {
        db.exec("ROLLBACK");
        return {
          status: 404,
          body: {
            error: {
              type: "invalid_request_error",
              code: "resource_missing",
              message: `No such charge: '${chargeId}'`,
            },
          },
        };
      }

      const remaining = charge.amount - charge.amount_refunded;
      if (remaining <= 0) {
        db.exec("ROLLBACK");
        return {
          status: 400,
          body: {
            error: {
              type: "invalid_request_error",
              code: "charge_already_refunded",
              message: `Charge ${chargeId} has already been refunded.`,
            },
          },
        };
      }

      const refundAmount =
        input.amount !== undefined && input.amount !== null && String(input.amount) !== ""
          ? Math.round(Number(input.amount))
          : remaining;

      if (!Number.isFinite(refundAmount) || refundAmount <= 0) {
        db.exec("ROLLBACK");
        return {
          status: 400,
          body: {
            error: {
              type: "invalid_request_error",
              code: "amount_invalid",
              message: "Refund amount must be a positive integer.",
            },
          },
        };
      }

      if (refundAmount > remaining) {
        db.exec("ROLLBACK");
        return {
          status: 400,
          body: {
            error: {
              type: "invalid_request_error",
              code: "amount_too_large",
              message: `Refund amount (${refundAmount}) is greater than remaining refundable balance (${remaining}) on charge ${chargeId}.`,
            },
          },
        };
      }

      const refundId = `re_${crypto.randomBytes(6).toString("hex")}`;
      const now = new Date().toISOString();
      const metaJson = JSON.stringify(input.metadata ?? {});

      db.prepare(`
        INSERT INTO stripe_refunds (id, charge_id, amount, currency, reason, status, metadata_json, created_at)
        VALUES (?, ?, ?, ?, ?, 'succeeded', ?, ?)
      `).run(
        refundId,
        chargeId,
        refundAmount,
        charge.currency,
        String(input.reason ?? ""),
        metaJson,
        now,
      );

      db.prepare(`
        UPDATE stripe_charges SET amount_refunded = amount_refunded + ? WHERE id = ?
      `).run(refundAmount, chargeId);

      db.exec("COMMIT");

      const row = db
        .prepare("SELECT * FROM stripe_refunds WHERE id = ?")
        .get(refundId) as unknown as StripeRefundRow;
      return { status: 201, body: formatRefund(row) };
    } catch (err) {
      try {
        db.exec("ROLLBACK");
      } catch {
        // Ignore rollback error
      }
      throw err;
    }
  }

  public static mcpTools(): McpToolDefinition[] {
    return [
      {
        name: "stripe_list_charges",
        description: "List Stripe charges (optionally filtered by customer)",
        inputSchema: {
          type: "object",
          properties: {
            customer: { type: "string" },
            limit: { type: "integer", default: 100 },
          },
        },
      },
      {
        name: "stripe_create_charge",
        description: "Create a new Stripe charge (amount in integer cents)",
        inputSchema: {
          type: "object",
          required: ["amount"],
          properties: {
            amount: { type: "integer" },
            currency: { type: "string", default: "usd" },
            customer: { type: "string" },
            description: { type: "string" },
          },
        },
      },
      {
        name: "stripe_create_refund",
        description: "Issue a refund against an existing Stripe charge (amount in integer cents)",
        inputSchema: {
          type: "object",
          required: ["charge"],
          properties: {
            charge: { type: "string" },
            amount: { type: "integer" },
            reason: { type: "string" },
          },
        },
      },
    ];
  }
}
