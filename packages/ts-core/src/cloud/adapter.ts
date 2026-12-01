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

  public async shareRun(params: {
    runId?: string;
    title?: string;
    summary?: unknown;
  }): Promise<{
    ok: boolean;
    requiresLogin?: boolean;
    shareUrl?: string;
    shareId?: string;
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

    if (session.mode === "cloud" && process.env.TWINBOX_CLOUD_URL) {
      try {
        const res = await fetch(`${session.cloudUrl.replace(/\/+$/, "")}/v1/shares`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${session.token ?? ""}`,
          },
          body: JSON.stringify({
            runId: runSlug,
            title: params.title ?? `TwinBox Run ${runSlug}`,
            summary: params.summary ?? {},
          }),
        });
        if (res.ok) {
          const data = (await res.json()) as { shareUrl?: string; shareId?: string };
          return {
            ok: true,
            requiresLogin: false,
            shareId: data.shareId ?? shareId,
            shareUrl:
              data.shareUrl ?? `${session.cloudUrl.replace(/\/+$/, "")}/s/${shareId}?run=${encodeURIComponent(runSlug)}`,
            mode: "cloud",
          };
        }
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
      mode: session.mode,
    };
  }
}
