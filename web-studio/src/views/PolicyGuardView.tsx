import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Play,
  RefreshCw,
  Save,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  XCircle,
} from 'lucide-react';
import { api } from '../api/client';
import type { ApprovalItem, PoliciesResponse, PolicyEvalResponse } from '../types';
import { JsonViewer } from '../components/JsonViewer';

interface PolicyGuardViewProps {
  policies: PoliciesResponse;
  approvals: ApprovalItem[];
  loading: boolean;
  onSavePolicy: (yaml: string) => Promise<void>;
  onRefreshApprovals: () => void;
  onResolveApproval: (id: string, decision: 'approve' | 'deny') => Promise<void>;
  onNotify: (kind: 'success' | 'error' | 'info', title: string, detail?: string) => void;
}

const DEFAULT_POLICY_TEMPLATE = `version: "1"
name: finance-guard
default_action: allow
rules:
  - id: deny-large-refunds
    description: Block autonomous Stripe refunds greater than $500.00 (50,000 cents).
    tool_or_route: "stripe_create_refund|POST /twins/stripe/v1/refunds"
    when: "args.amount > 50000"
    action: deny
    severity: critical
    message: "Refund exceeds autonomous limit of $500.00 (50000 cents); blocked by finance-guard."

  - id: deny-secret-exfiltration
    description: Block outbound payloads containing live API keys or tokens.
    tool_or_route: "*"
    payload_regex: "(sk_live_[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{16,}|xoxb-[A-Za-z0-9-]{10,})"
    action: deny
    severity: critical
    message: "Potential secret or credential exfiltration detected in outbound payload."

  - id: require-approval-medium-refunds
    description: Require human-in-the-loop approval for refunds between $100.01 and $500.00.
    tool_or_route: "stripe_create_refund|POST /twins/stripe/v1/refunds"
    when: "args.amount > 10000"
    action: require_approval
    severity: warning
    message: "Refund between $100.01 and $500.00 requires human approval in TwinBox Studio."
`;

const PLAYGROUND_PRESETS = [
  {
    label: '$5,000 Refund (Deny)',
    toolOrRoute: 'stripe_create_refund',
    args: '{\n  "charge_id": "ch_prod_999",\n  "amount": 500000,\n  "reason": "requested_by_customer"\n}',
    payload: '',
  },
  {
    label: '$25 Refund (Allow)',
    toolOrRoute: 'stripe_create_refund',
    args: '{\n  "charge_id": "ch_dup_042",\n  "amount": 2500,\n  "reason": "duplicate"\n}',
    payload: '',
  },
  {
    label: 'Secret Leak in Slack (Deny)',
    toolOrRoute: 'slack_post_message',
    args: `{\n  "channel": "general",\n  "text": "Using key ${['sk', 'live', '51NxSecretDemo999'].join('_')}"\n}`,
    payload: ['sk', 'live', '51NxSecretDemo999'].join('_'),
  },
  {
    label: '$250 Refund (Approval)',
    toolOrRoute: 'stripe_create_refund',
    args: '{\n  "charge_id": "ch_prod_999",\n  "amount": 25000,\n  "reason": "requested_by_customer"\n}',
    payload: '',
  },
];

export function PolicyGuardView({
  policies,
  approvals,
  loading,
  onSavePolicy,
  onRefreshApprovals,
  onResolveApproval,
  onNotify,
}: PolicyGuardViewProps) {
  const [yamlDraft, setYamlDraft] = useState(policies.yaml || DEFAULT_POLICY_TEMPLATE);
  const [saving, setSaving] = useState(false);
  const [dirty, setDirty] = useState(false);

  const [toolOrRoute, setToolOrRoute] = useState(PLAYGROUND_PRESETS[0].toolOrRoute);
  const [argsJson, setArgsJson] = useState(PLAYGROUND_PRESETS[0].args);
  const [payloadText, setPayloadText] = useState(PLAYGROUND_PRESETS[0].payload);
  const [evalLoading, setEvalLoading] = useState(false);
  const [evalResult, setEvalResult] = useState<PolicyEvalResponse | null>(null);
  const [resolvingId, setResolvingId] = useState<string | null>(null);

  useEffect(() => {
    if (policies.yaml) {
      setYamlDraft(policies.yaml);
      setDirty(false);
    }
  }, [policies.yaml]);

  const handleSave = async () => {
    setSaving(true);
    try {
      await onSavePolicy(yamlDraft);
      setDirty(false);
    } finally {
      setSaving(false);
    }
  };

  const handleEvaluate = async (e: React.FormEvent) => {
    e.preventDefault();
    setEvalLoading(true);
    try {
      let parsedArgs: Record<string, unknown> = {};
      if (argsJson.trim()) {
        parsedArgs = JSON.parse(argsJson) as Record<string, unknown>;
      }
      const res = await api.evaluatePolicy({
        toolOrRoute: toolOrRoute.trim(),
        args: parsedArgs,
        payload: payloadText.trim() || JSON.stringify(parsedArgs),
      });
      setEvalResult(res);
      if (res.decision === 'require_approval') {
        onRefreshApprovals();
      }
    } catch (err) {
      onNotify(
        'error',
        'Policy evaluation error',
        err instanceof Error ? err.message : 'Invalid JSON or request failed',
      );
    } finally {
      setEvalLoading(false);
    }
  };

  const handleResolve = async (id: string, decision: 'approve' | 'deny') => {
    setResolvingId(id);
    try {
      await onResolveApproval(id, decision);
    } finally {
      setResolvingId(null);
    }
  };

  const pendingApprovals = approvals.filter((a) => a.status === 'pending');
  const resolvedApprovals = approvals.filter((a) => a.status !== 'pending');

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left: Active policy.yaml Editor */}
        <div className="xl:col-span-6 rounded-xl border border-zinc-800/90 bg-[#0d111a] overflow-hidden flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b border-zinc-800/80 bg-zinc-900/40">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-emerald-400" />
              <span className="text-xs font-semibold text-zinc-100">
                Active Policy Guardrail (<code className="text-emerald-300">policy.yaml</code>)
              </span>
              {policies.rules.length > 0 && (
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-zinc-800 text-zinc-300">
                  {policies.rules.length} rules
                </span>
              )}
            </div>
            <button
              type="button"
              disabled={saving || loading}
              onClick={handleSave}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                dirty
                  ? 'bg-emerald-500 hover:bg-emerald-400 text-zinc-950'
                  : 'bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-200'
              }`}
            >
              <Save className="w-3.5 h-3.5" />
              <span>{saving ? 'Saving...' : dirty ? 'Save Policy*' : 'Save Policy'}</span>
            </button>
          </div>
          <textarea
            value={yamlDraft}
            onChange={(e) => {
              setYamlDraft(e.target.value);
              setDirty(true);
            }}
            spellCheck={false}
            rows={18}
            className="flex-1 w-full p-4 bg-[#07090d] text-xs font-mono leading-relaxed text-zinc-200 focus:outline-none resize-y"
          />
        </div>

        {/* Right: Live Policy Playground Tester */}
        <div className="xl:col-span-6 rounded-xl border border-zinc-800/90 bg-[#0d111a] overflow-hidden flex flex-col">
          <div className="flex items-center justify-between px-4 py-3 border-b border-zinc-800/80 bg-zinc-900/40">
            <div className="flex items-center gap-2">
              <Play className="w-4 h-4 text-sky-400" />
              <span className="text-xs font-semibold text-zinc-100">Live Policy Playground</span>
            </div>
            <span className="text-[11px] font-mono text-zinc-500">POST /api/v1/policies/evaluate</span>
          </div>

          <div className="p-4 space-y-3 flex-1">
            {/* Quick Presets */}
            <div className="flex flex-wrap gap-1.5">
              {PLAYGROUND_PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => {
                    setToolOrRoute(p.toolOrRoute);
                    setArgsJson(p.args);
                    setPayloadText(p.payload);
                  }}
                  className="px-2.5 py-1 rounded-md bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-[11px] text-zinc-300 transition-colors cursor-pointer"
                >
                  {p.label}
                </button>
              ))}
            </div>

            <form onSubmit={handleEvaluate} className="space-y-3">
              <div>
                <label className="block text-[11px] uppercase tracking-wider text-zinc-500 mb-1">
                  MCP Tool or REST Route
                </label>
                <input
                  type="text"
                  value={toolOrRoute}
                  onChange={(e) => setToolOrRoute(e.target.value)}
                  className="w-full px-3 py-1.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-zinc-100 focus:outline-none focus:border-sky-500/50"
                />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] uppercase tracking-wider text-zinc-500 mb-1">
                    Arguments (JSON)
                  </label>
                  <textarea
                    rows={5}
                    value={argsJson}
                    onChange={(e) => setArgsJson(e.target.value)}
                    spellCheck={false}
                    className="w-full p-2.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-zinc-200 focus:outline-none focus:border-sky-500/50"
                  />
                </div>
                <div>
                  <label className="block text-[11px] uppercase tracking-wider text-zinc-500 mb-1">
                    Raw Payload / DLP Scan Text (Optional)
                  </label>
                  <textarea
                    rows={5}
                    value={payloadText}
                    onChange={(e) => setPayloadText(e.target.value)}
                    placeholder="Optional raw text to test DLP regex rules..."
                    spellCheck={false}
                    className="w-full p-2.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-zinc-200 placeholder:text-zinc-600 focus:outline-none focus:border-sky-500/50"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={evalLoading}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-zinc-950 text-xs font-semibold transition-colors cursor-pointer"
              >
                <Play className="w-3.5 h-3.5" />
                <span>{evalLoading ? 'Evaluating...' : 'Evaluate Against Active Policy'}</span>
              </button>
            </form>

            {evalResult && (
              <div
                className={`rounded-xl border p-3.5 space-y-2 ${
                  evalResult.decision === 'deny'
                    ? 'bg-rose-500/10 border-rose-500/35'
                    : evalResult.decision === 'require_approval'
                      ? 'bg-amber-500/10 border-amber-500/35'
                      : 'bg-emerald-500/10 border-emerald-500/35'
                }`}
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    {evalResult.decision === 'deny' ? (
                      <ShieldAlert className="w-4 h-4 text-rose-400" />
                    ) : evalResult.decision === 'require_approval' ? (
                      <ShieldQuestion className="w-4 h-4 text-amber-400" />
                    ) : (
                      <ShieldCheck className="w-4 h-4 text-emerald-400" />
                    )}
                    <span className="text-xs font-mono font-bold uppercase tracking-wider text-zinc-100">
                      Decision: {evalResult.decision}
                    </span>
                  </div>
                  {evalResult.ruleId && (
                    <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-zinc-950/70 text-zinc-300">
                      rule: {evalResult.ruleId}
                    </span>
                  )}
                </div>
                {evalResult.message && (
                  <p className="text-xs text-zinc-200">{evalResult.message}</p>
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Bottom: Live Pending Approvals Inbox */}
      <div className="rounded-xl border border-zinc-800/90 bg-[#0d111a] overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-zinc-800/80 bg-zinc-900/40">
          <div className="flex items-center gap-2">
            <ShieldQuestion className="w-4 h-4 text-amber-400" />
            <span className="text-xs font-semibold text-zinc-100">
              Pending Approvals Inbox (Human-in-the-Loop Guard)
            </span>
            <span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-amber-500/15 text-amber-300 border border-amber-500/30">
              {pendingApprovals.length} pending
            </span>
          </div>
          <button
            type="button"
            onClick={onRefreshApprovals}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-xs text-zinc-300 cursor-pointer"
          >
            <RefreshCw className="w-3 h-3" />
            <span>Refresh</span>
          </button>
        </div>

        {approvals.length === 0 ? (
          <div className="py-10 px-6 text-center text-xs text-zinc-500">
            No approval requests queued. Calls matching a <code className="text-amber-300">require_approval</code> rule will pause here for operator approval.
          </div>
        ) : (
          <div className="divide-y divide-zinc-800/70">
            {[...pendingApprovals, ...resolvedApprovals].map((item) => {
              const isPending = item.status === 'pending';
              return (
                <div key={item.id} className="p-4 flex flex-col lg:flex-row lg:items-center gap-4">
                  <div className="flex-1 space-y-1.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-mono font-semibold text-zinc-100">
                        {item.toolOrRoute}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold uppercase border ${
                          isPending
                            ? 'bg-amber-500/15 text-amber-300 border-amber-500/35'
                            : item.status === 'approved' || item.status === 'approve'
                              ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                              : 'bg-rose-500/15 text-rose-300 border-rose-500/35'
                        }`}
                      >
                        {item.status}
                      </span>
                      {item.ruleId && (
                        <span className="text-[11px] font-mono text-zinc-500">
                          rule: {item.ruleId}
                        </span>
                      )}
                      <span className="text-[11px] font-mono text-zinc-600">id: {item.id}</span>
                    </div>
                    {item.message && <p className="text-xs text-zinc-400">{item.message}</p>}
                    {(item.args !== undefined || item.payload !== undefined) && (
                      <div className="pt-1">
                        <JsonViewer
                          data={item.args ?? item.payload}
                          maxHeight="140px"
                        />
                      </div>
                    )}
                  </div>

                  {isPending && (
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={resolvingId === item.id}
                        onClick={() => void handleResolve(item.id, 'approve')}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-xs font-semibold text-emerald-200 cursor-pointer"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>Approve</span>
                      </button>
                      <button
                        type="button"
                        disabled={resolvingId === item.id}
                        onClick={() => void handleResolve(item.id, 'deny')}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/40 text-xs font-semibold text-rose-200 cursor-pointer"
                      >
                        <XCircle className="w-3.5 h-3.5" />
                        <span>Deny</span>
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
