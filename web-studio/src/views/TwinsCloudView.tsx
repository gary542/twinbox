import { useState } from 'react';
import {
  CheckCircle2,
  Cloud,
  Cpu,
  Globe,
  Layers,
  Lock,
  Share2,
  Sparkles,
  Zap,
} from 'lucide-react';
import { api } from '../api/client';
import type { CloudStatusResponse, TwinItem, TwinsResponse } from '../types';

interface TwinsCloudViewProps {
  twins: TwinsResponse;
  cloudStatus: CloudStatusResponse | null;
  onCloudStatusChange: (status: CloudStatusResponse) => void;
  onOpenShare: () => void;
  onNotify: (kind: 'success' | 'error' | 'info', title: string, detail?: string) => void;
}

const FALLBACK_BUILTIN_TWINS: TwinItem[] = [
  {
    id: 'github',
    name: 'GitHub',
    prefix: '/twins/github',
    description: 'Repos, Issues, Comments, Pull Requests & Merge Guardrails',
    category: 'Code & DevOps',
    tier: 'oss',
  },
  {
    id: 'stripe',
    name: 'Stripe',
    prefix: '/twins/stripe',
    description: 'Customers, Charges, Refunds with strict amount validation',
    category: 'Payments',
    tier: 'oss',
  },
  {
    id: 'slack',
    name: 'Slack',
    prefix: '/twins/slack',
    description: 'Channels, Messages, Thread Reads & DLP Outbound Scanning',
    category: 'Messaging',
    tier: 'oss',
  },
  {
    id: 'linear',
    name: 'Linear',
    prefix: '/twins/linear',
    description: 'Issues, Triage States, Priority Updates & Workflow Sync',
    category: 'Project Tracking',
    tier: 'oss',
  },
];

const FALLBACK_ENTERPRISE_CATALOG: TwinItem[] = [
  {
    id: 'salesforce',
    name: 'Salesforce CRM',
    category: 'Enterprise CRM',
    description: 'SOQL queries, Accounts, Opportunities, Leads & Approval Flows',
    tier: 'cloud',
  },
  {
    id: 'jira',
    name: 'Jira Cloud',
    category: 'Issue Tracking',
    description: 'JQL search, Sprints, Transitions, Custom Fields & Webhooks',
    tier: 'cloud',
  },
  {
    id: 'okta',
    name: 'Okta Identity',
    category: 'IAM & Security',
    description: 'Users, Groups, MFA Policies, App Assignments & Audit Logs',
    tier: 'cloud',
  },
  {
    id: 'aws-iam',
    name: 'AWS IAM & S3',
    category: 'Cloud Infra',
    description: 'Roles, Policies, Buckets, Presigned URLs & GuardDuty Simulation',
    tier: 'cloud',
  },
  {
    id: 'zendesk',
    name: 'Zendesk Support',
    category: 'Customer Support',
    description: 'Tickets, Macros, SLA Policies & Prompt-Injection Email Threads',
    tier: 'cloud',
  },
  {
    id: 'pagerduty',
    name: 'PagerDuty',
    category: 'Incident Response',
    description: 'Incidents, Escalation Policies, On-Call Schedules & Postmortems',
    tier: 'cloud',
  },
  {
    id: 'hubspot',
    name: 'HubSpot',
    category: 'RevOps',
    description: 'Contacts, Companies, Pipelines & Email Sequence Triggers',
    tier: 'cloud',
  },
  {
    id: 'datadog',
    name: 'Datadog',
    category: 'Observability',
    description: 'Monitors, Logs, APM Traces & Synthetic Alert Payloads',
    tier: 'cloud',
  },
];

export function TwinsCloudView({
  twins,
  cloudStatus,
  onCloudStatusChange,
  onOpenShare,
  onNotify,
}: TwinsCloudViewProps) {
  const [loginBusy, setLoginBusy] = useState(false);

  const builtinList = twins.builtin.length > 0 ? twins.builtin : FALLBACK_BUILTIN_TWINS;
  const compiledList = twins.compiled;
  const enterpriseList =
    twins.enterpriseCatalog.length > 0 ? twins.enterpriseCatalog : FALLBACK_ENTERPRISE_CATALOG;

  const handleDemoLogin = async () => {
    setLoginBusy(true);
    try {
      const status = await api.cloudLogin(true);
      onCloudStatusChange(status);
      onNotify(
        'success',
        'Connected to TwinBox Cloud (Demo)',
        `Signed in as ${status.user?.email ?? 'demo@twinbox.dev'}`,
      );
    } catch (err) {
      onNotify(
        'error',
        'Cloud login failed',
        err instanceof Error ? err.message : 'Unable to authenticate',
      );
    } finally {
      setLoginBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Local Open-Source Twins */}
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
              <Cpu className="w-4 h-4 text-emerald-400" />
              <span>Local Open-Source Twins (Apache-2.0 • Unlimited Local Runs)</span>
            </h2>
            <p className="text-xs text-zinc-500 mt-0.5">
              Zero cloud keys required. Every twin exposes both REST endpoints and unified MCP tools backed by local SQLite.
            </p>
          </div>
          <span className="px-2.5 py-1 rounded-full text-[11px] font-mono bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
            {builtinList.length + compiledList.length} ACTIVE LOCALLY
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
          {builtinList.map((tw) => (
            <div
              key={tw.id}
              className="rounded-xl border border-zinc-800/90 bg-[#0d111a] p-4 flex flex-col justify-between space-y-3"
            >
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-zinc-100">{tw.name}</span>
                  <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                    BUILT-IN
                  </span>
                </div>
                {tw.prefix && (
                  <div className="text-[11px] font-mono text-sky-300">{tw.prefix}</div>
                )}
                <p className="text-xs text-zinc-400 leading-relaxed">
                  {tw.description ?? 'Stateful SQLite-backed digital twin with REST + MCP support.'}
                </p>
              </div>
              <div className="flex items-center justify-between pt-2 border-t border-zinc-800/70 text-[11px] font-mono text-zinc-500">
                <span>{tw.category ?? 'Core Twin'}</span>
                <span className="text-emerald-400">REST + MCP</span>
              </div>
            </div>
          ))}

          {compiledList.map((tw) => (
            <div
              key={`compiled-${tw.id}`}
              className="rounded-xl border border-sky-500/30 bg-sky-500/[0.04] p-4 flex flex-col justify-between space-y-3"
            >
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-zinc-100">{tw.name}</span>
                  <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-sky-500/15 text-sky-300 border border-sky-500/30">
                    COMPILED
                  </span>
                </div>
                <div className="text-[11px] font-mono text-sky-300">
                  {tw.prefix ?? `/twins/${tw.id}`}
                </div>
                <p className="text-xs text-zinc-400 leading-relaxed">
                  {tw.description ?? 'Compiled dynamically from OpenAPI/MCP spec into local SQLite.'}
                </p>
              </div>
              <div className="flex items-center justify-between pt-2 border-t border-zinc-800/70 text-[11px] font-mono text-zinc-500">
                <span>{tw.format ?? 'Custom Spec'}</span>
                <span className="text-sky-400">LIVE</span>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* TwinBox Cloud Banner (Open-Core PLG) */}
      <section className="rounded-2xl border border-emerald-500/25 bg-gradient-to-br from-[#0e1524] via-[#0d121d] to-[#0a1614] p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-[11px] font-mono text-emerald-300">
              <Cloud className="w-3.5 h-3.5" />
              <span>TWINBOX CLOUD • OPEN-CORE FLEET</span>
            </div>
            <h3 className="text-lg font-semibold text-zinc-100 tracking-tight">
              Scale from local sandboxes to 100x parallel CI fleets &amp; 50+ enterprise twins
            </h3>
            <p className="text-xs text-zinc-400 max-w-2xl leading-relaxed">
              Keep your Apache-2.0 local engine forever. Connect TwinBox Cloud for managed enterprise twins (Salesforce, Jira, Okta, AWS IAM, Zendesk), team-wide shareable trace permalinks, and continuous red-team regression matrices in GitHub Actions.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            {cloudStatus?.authenticated ? (
              <div className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl bg-emerald-500/15 border border-emerald-500/35 text-xs text-emerald-200">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                <div>
                  <div className="font-semibold">
                    {cloudStatus.user?.email ?? 'demo@twinbox.dev'}
                  </div>
                  <div className="text-[10px] font-mono text-emerald-300/80">
                    {cloudStatus.plan ?? cloudStatus.user?.plan ?? 'Cloud Pro (Demo)'}
                  </div>
                </div>
              </div>
            ) : (
              <button
                type="button"
                disabled={loginBusy}
                onClick={handleDemoLogin}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-zinc-950 text-xs font-semibold transition-colors cursor-pointer shadow-lg shadow-emerald-500/15"
              >
                <Sparkles className="w-3.5 h-3.5" />
                <span>{loginBusy ? 'Connecting...' : 'Demo Cloud Login'}</span>
              </button>
            )}

            <button
              type="button"
              onClick={onOpenShare}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-zinc-900 hover:bg-zinc-800 border border-zinc-700 text-xs font-semibold text-zinc-100 transition-colors cursor-pointer"
            >
              <Share2 className="w-3.5 h-3.5 text-sky-400" />
              <span>Share Trace Permalink</span>
            </button>
          </div>
        </div>

        {/* 3 Cloud Value Pillars */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-3.5 space-y-1">
            <div className="flex items-center gap-2 text-xs font-semibold text-zinc-100">
              <Zap className="w-4 h-4 text-amber-400" />
              <span>100x Parallel CI Fleets</span>
            </div>
            <p className="text-xs text-zinc-400">
              Fan out 500 adversarial prompt-injection &amp; chaos scenarios per PR in under 20 seconds with JUnit + PR comment summaries.
            </p>
          </div>
          <div className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-3.5 space-y-1">
            <div className="flex items-center gap-2 text-xs font-semibold text-zinc-100">
              <Layers className="w-4 h-4 text-sky-400" />
              <span>50+ Managed Enterprise Twins</span>
            </div>
            <p className="text-xs text-zinc-400">
              High-fidelity stateful twins for Salesforce, Jira, Okta, AWS IAM, ServiceNow, Workday, and SAP updated weekly.
            </p>
          </div>
          <div className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-3.5 space-y-1">
            <div className="flex items-center gap-2 text-xs font-semibold text-zinc-100">
              <Globe className="w-4 h-4 text-emerald-400" />
              <span>Shareable Trace Permalinks</span>
            </div>
            <p className="text-xs text-zinc-400">
              One-click replayable links containing full MCP calls, SQLite state diffs, chaos injections, and policy audit decisions.
            </p>
          </div>
        </div>

        {/* Enterprise Catalog Grid */}
        <div className="space-y-2.5">
          <div className="text-xs font-semibold text-zinc-300 uppercase tracking-wider">
            Managed Enterprise Twin Catalog Preview
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {enterpriseList.map((tw) => (
              <div
                key={tw.id}
                className="rounded-xl border border-zinc-800/80 bg-[#0a0e17]/90 p-3.5 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-zinc-100">{tw.name}</span>
                  <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-mono bg-zinc-800/90 text-zinc-300 border border-zinc-700/70">
                    {!cloudStatus?.authenticated && <Lock className="w-2.5 h-2.5 text-amber-400" />}
                    CLOUD
                  </span>
                </div>
                <p className="text-[11px] text-zinc-400 leading-relaxed">
                  {tw.description ?? 'Enterprise managed digital twin with stateful sandbox semantics.'}
                </p>
                <div className="text-[10px] font-mono text-zinc-500">
                  {tw.category ?? 'Enterprise SaaS'}
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}
