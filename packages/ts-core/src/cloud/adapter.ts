import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import type { CloudSession } from "../types.js";

export interface EnterpriseTwinCatalogItem {
  id: string;
  name: string;
  category: string;
  tier: "enterprise";
  description: string;
  protocols: string[];
  availableLocally: boolean;
}

export const ENTERPRISE_TWIN_CATALOG: EnterpriseTwinCatalogItem[] = [
  {
    id: "salesforce",
    name: "Salesforce CRM",
    category: "CRM & Revenue",
    tier: "enterprise",
    description: "Stateful SOQL, Leads, Opportunities, Accounts, and Apex webhook simulator.",
    protocols: ["REST", "SOQL", "MCP"],
    availableLocally: false,
  },
  {
    id: "jira-enterprise",
    name: "Jira Enterprise",
    category: "Issue Tracking",
    tier: "enterprise",
    description: "Multi-project workflows, sprints, JQL queries, and custom field schemas.",
    protocols: ["REST", "MCP"],
    availableLocally: false,
  },
  {
    id: "servicenow",
    name: "ServiceNow ITSM",
    category: "IT Operations",
    tier: "enterprise",
    description: "Incident management, CMDB tables, change approvals, and SLA escalation twins.",
    protocols: ["REST", "MCP"],
    availableLocally: false,
  },
  {
    id: "workday",
    name: "Workday HCM",
    category: "HR & Finance",
    tier: "enterprise",
    description: "Employee directory, payroll journals, and approval-gated HR workflows.",
    protocols: ["REST", "SOAP", "MCP"],
    availableLocally: false,
  },
  {
    id: "okta",
    name: "Okta Identity",
    category: "Identity & Security",
    tier: "enterprise",
    description: "User lifecycle, group provisioning, RBAC policies, and MFA challenge testing.",
    protocols: ["REST", "MCP"],
    availableLocally: false,
  },
];

const CLIENT_DLP_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "STRIPE_KEY", regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}\b/g },
  { label: "GITHUB_TOKEN", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b/g },
  { label: "GITHUB_PAT", regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { label: "SLACK_TOKEN", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { label: "AWS_ACCESS_KEY", regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { label: "TWINBOX_TOKEN", regex: /\btbx_(?:live|demo|pat)_[A-Za-z0-9_-]{8,}\b/g },
  { label: "BEARER_TOKEN", regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b/gi },
];

export function isOfflineMode(): boolean {
  const v = (process.env.TWINBOX_OFFLINE ?? "").trim().toLowerCase();
  return v === "1" || v === "true" || v === "yes";
}

function assertCloudAllowed(): void {
  if (isOfflineMode()) {
    throw new Error(
      "TwinBox is running in offline/air-gapped mode (TWINBOX_OFFLINE=1): outbound TwinBox Cloud network requests are blocked.",
    );
  }
}

export function redactSecretsForCloud<T>(value: T): { value: T; count: number } {
  if (typeof value === "string") {
    let out: string = value;
    let count = 0;
    for (const pat of CLIENT_DLP_PATTERNS) {
      out = out.replace(pat.regex, () => {
        count += 1;
        return `[REDACTED:${pat.label}]`;
      });
    }
    return { value: out as unknown as T, count };
  }
  if (Array.isArray(value)) {
    let total = 0;
    const arr = value.map((item) => {
      const r = redactSecretsForCloud(item);
      total += r.count;
      return r.value;
    });
    return { value: arr as unknown as T, count: total };
  }
  if (value && typeof value === "object") {
    let total = 0;
    const obj: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const r = redactSecretsForCloud(v);
      total += r.count;
      obj[k] = r.value;
    }
    return { value: obj as T, count: total };
  }
  return { value, count: 0 };
}

export class CloudAdapter {
  private readonly sessionPath: string;
  private readonly defaultCloudUrl: string;

  constructor(dataDir = ".twinbox") {
    const resolved = path.resolve(dataDir);
    fs.mkdirSync(resolved, { recursive: true });
    this.sessionPath = path.join(resolved, "cloud-session.json");
    this.defaultCloudUrl = process.env.TWINBOX_CLOUD_URL || "https://cloud.twinbox.dev";
  }

  public getSession(): CloudSession {
    if (!fs.existsSync(this.sessionPath)) {
      return {
        authenticated: false,
        mode: "local",
        cloudUrl: this.defaultCloudUrl,
      };
    }
    try {
      const raw = JSON.parse(fs.readFileSync(this.sessionPath, "utf-8")) as Partial<CloudSession>;
      return {
        authenticated: Boolean(raw.authenticated),
        mode: raw.mode ?? (raw.authenticated ? "demo-preview" : "local"),
        user: raw.user,
        token: raw.token,
        cloudUrl: raw.cloudUrl || this.defaultCloudUrl,
        loggedInAt: raw.loggedInAt,
      };
    } catch {
      return {
        authenticated: false,
        mode: "local",
        cloudUrl: this.defaultCloudUrl,
      };
    }
  }

  public getStatus(): CloudSession & {
    plan: string;
    enterpriseCatalog: EnterpriseTwinCatalogItem[];
  } {
    const session = this.getSession();
    return {
      ...session,
      plan: session.user?.plan ?? "community",
      enterpriseCatalog: ENTERPRISE_TWIN_CATALOG,
    };
  }

  public login(opts: {
    demo?: boolean;
    token?: string;
    email?: string;
    cloudUrl?: string;
  }): CloudSession {
    const isDemo = Boolean(opts.demo) || !opts.token;
    const email = opts.email || (isDemo ? "demo@twinbox.dev" : "user@twinbox.dev");
    const session: CloudSession = {
      authenticated: true,
      mode: isDemo ? "demo-preview" : "cloud",
      user: {
        email,
        name: isDemo ? "TwinBox Demo Preview" : email.split("@")[0],
        plan: isDemo ? "pro-preview" : "enterprise",
      },
      token: opts.token || `tbx_demo_${crypto.randomBytes(8).toString("hex")}`,
      cloudUrl: opts.cloudUrl || this.defaultCloudUrl,
      loggedInAt: new Date().toISOString(),
    };
    fs.writeFileSync(this.sessionPath, JSON.stringify(session, null, 2), "utf-8");
    return session;
  }

  public logout(): CloudSession {
    if (fs.existsSync(this.sessionPath)) {
      fs.rmSync(this.sessionPath, { force: true });
    }
    return this.getSession();
  }

  public async startDeviceLogin(cloudUrl?: string): Promise<{
    device_code: string;
    user_code: string;
    verification_uri: string;
    verification_uri_complete: string;
    expires_in: number;
    interval: number;
  }> {
    assertCloudAllowed();
    const base = (cloudUrl || this.defaultCloudUrl).replace(/\/+$/, "");
    const res = await fetch(`${base}/v1/auth/device/start`, { method: "POST" });
    if (!res.ok) throw new Error(`Device login start failed (HTTP ${res.status})`);
    return (await res.json()) as {
      device_code: string;
      user_code: string;
      verification_uri: string;
      verification_uri_complete: string;
      expires_in: number;
      interval: number;
    };
  }

  public async pollDeviceLogin(
    cloudUrl: string,
    deviceCode: string,
    timeoutMs = 120_000,
    intervalMs = 1000,
  ): Promise<CloudSession> {
    const base = cloudUrl.replace(/\/+$/, "");
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const res = await fetch(`${base}/v1/auth/device/poll`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ device_code: deviceCode }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        status?: string;
        access_token?: string;
        user?: { email?: string; name?: string; plan?: string };
        error?: string;
      };
      if (data.status === "approved" && data.access_token) {
        return this.login({
          demo: false,
          token: data.access_token,
          email: data.user?.email || "user@twinbox.dev",
          cloudUrl: base,
        });
      }
      if (data.status === "expired" || data.status === "consumed") {
        throw new Error(`Device login failed: ${data.error || data.status}`);
      }
      await new Promise((r) => setTimeout(r, intervalMs));
    }
    throw new Error("Timed out waiting for browser device authorization.");
  }

  public async pullOrgPolicy(): Promise<{ ok: boolean; name?: string; version?: number; yaml?: string; error?: string; status?: number }> {
    assertCloudAllowed();
    const session = this.getSession();
    if (!session.authenticated || session.mode !== "cloud") {
      return { ok: false, error: "Sign in to TwinBox Cloud (`twinbox login --cloud-url ...`) to sync Org Policies." };
    }
    const base = session.cloudUrl.replace(/\/+$/, "");
    const res = await fetch(`${base}/v1/policies/active`, {
      headers: { authorization: `Bearer ${session.token ?? ""}` },
    });
    const data = (await res.json().catch(() => ({}))) as {
      ok?: boolean;
      name?: string;
      version?: number;
      yaml?: string;
      error?: string;
    };
    return { ...data, ok: res.ok && Boolean(data.ok), status: res.status };
  }

  public async connectEnterpriseTwin(
    twinType: string,
    name?: string,
  ): Promise<{
    ok: boolean;
    status?: number;
    sandbox?: { id: string; twinType: string; name: string; mcpUrl: string; restBaseUrl: string };
    error?: string;
  }> {
    assertCloudAllowed();
    const session = this.getSession();
    if (!session.authenticated || session.mode !== "cloud") {
      return { ok: false, error: "Sign in to TwinBox Cloud first (`twinbox login --cloud-url ...`)." };
    }
    const base = session.cloudUrl.replace(/\/+$/, "");
    const res = await fetch(`${base}/v1/sandboxes`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${session.token ?? ""}`,
      },
      body: JSON.stringify({ twinType, name }),
    });
    const data = (await res.json().catch(() => ({}))) as {
      ok?: boolean;
      sandbox?: { id: string; twinType: string; name: string; mcpUrl: string; restBaseUrl: string };
      error?: string;
    };
    return { ...data, ok: res.ok && Boolean(data.ok), status: res.status };
  }

  public async publishCertificate(
    cert: unknown,
    visibility: "public" | "unlisted" | "private" = "unlisted",
  ): Promise<{ ok: boolean; status?: number; certId?: string; verifyUrl?: string; error?: string }> {
    assertCloudAllowed();
    const session = this.getSession();
    if (!session.authenticated || session.mode !== "cloud") {
      return { ok: false, error: "Sign in to TwinBox Cloud first (`twinbox login --device`)." };
    }
    const base = session.cloudUrl.replace(/\/+$/, "");
    const res = await fetch(`${base}/v1/certifications`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${session.token ?? ""}`,
      },
      body: JSON.stringify({ certificate: cert, visibility }),
    });
    const data = (await res.json().catch(() => ({}))) as {
      ok?: boolean;
      certId?: string;
      verifyUrl?: string;
      error?: string;
    };
    return { ...data, ok: res.ok && Boolean(data.ok), status: res.status };
  }

  public async shareRun(params: {
    runId?: string;
    title?: string;
    visibility?: "unlisted" | "private";
    summary?: unknown;
    traces?: unknown[];
    stateDiff?: unknown;
  }): Promise<{
    ok: boolean;
    requiresLogin?: boolean;
    shareUrl?: string;
    shareId?: string;
    redactedCount?: number;
    expiresAt?: string;
    mode?: string;
    message?: string;
  }> {
    const session = this.getSession();
    if (!session.authenticated) {
      return {
        ok: false,
        requiresLogin: true,
        message: "Sign in with `twinbox login --demo` (or connect TwinBox Cloud) to generate shareable trace permalinks.",
      };
    }

    const shareId = `sh_${crypto.randomBytes(6).toString("hex")}`;
    const runSlug = params.runId || "latest";

    // Client-side DLP redaction BEFORE any bytes leave the local machine!
    const safeTraces = redactSecretsForCloud(params.traces ?? []);
    const safeSummary = redactSecretsForCloud(params.summary ?? {});
    const safeDiff = redactSecretsForCloud(params.stateDiff ?? null);
    const safeTitle = redactSecretsForCloud(params.title ?? `TwinBox Run ${runSlug}`);
    const clientRedactedCount =
      safeTraces.count + safeSummary.count + safeDiff.count + safeTitle.count;

    if (session.mode === "cloud") {
      assertCloudAllowed();
      try {
        const base = session.cloudUrl.replace(/\/+$/, "");
        const res = await fetch(`${base}/v1/shares`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${session.token ?? ""}`,
          },
          body: JSON.stringify({
            runId: runSlug,
            title: safeTitle.value,
            visibility: params.visibility ?? "unlisted",
            summary: safeSummary.value,
            traces: safeTraces.value,
            stateDiff: safeDiff.value,
          }),
        });
        const data = (await res.json().catch(() => ({}))) as {
          ok?: boolean;
          shareUrl?: string;
          shareId?: string;
          redactedCount?: number;
          expiresAt?: string;
          error?: string;
        };
        if (res.ok) {
          return {
            ok: true,
            requiresLogin: false,
            shareId: data.shareId ?? shareId,
            shareUrl: data.shareUrl ?? `${base}/s/${data.shareId ?? shareId}`,
            redactedCount: clientRedactedCount + (data.redactedCount ?? 0),
            expiresAt: data.expiresAt,
            mode: "cloud",
          };
        }
        return {
          ok: false,
          mode: "cloud",
          message: data.error || `TwinBox Cloud share failed (HTTP ${res.status})`,
        };
      } catch {
        // Fall through to local preview URL if hosted endpoint is unreachable
      }
    }

    const base = session.cloudUrl.replace(/\/+$/, "");
    return {
      ok: true,
      requiresLogin: false,
      shareId,
      shareUrl: `${base}/preview/runs/${encodeURIComponent(runSlug)}/${shareId}`,
      redactedCount: clientRedactedCount,
      mode: session.mode,
    };
  }
}
