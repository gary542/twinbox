import { useEffect, useState } from 'react';
import {
  Check,
  Cloud,
  Copy,
  ExternalLink,
  Lock,
  Share2,
  Sparkles,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import type { CloudShareResponse, CloudStatusResponse, RunEntry } from '../types';

interface ShareModalProps {
  open: boolean;
  onClose: () => void;
  cloudStatus: CloudStatusResponse | null;
  runs: RunEntry[];
  onCloudStatusChange: (status: CloudStatusResponse) => void;
  onNotify: (kind: 'success' | 'error' | 'info', title: string, detail?: string) => void;
}

export function ShareModal({
  open,
  onClose,
  cloudStatus,
  runs,
  onCloudStatusChange,
  onNotify,
}: ShareModalProps) {
  const [selectedRunId, setSelectedRunId] = useState<string>('latest');
  const [loading, setLoading] = useState(false);
  const [loginLoading, setLoginLoading] = useState(false);
  const [shareResult, setShareResult] = useState<CloudShareResponse | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setShareResult(null);
      setError(null);
      if (runs.length > 0) {
        setSelectedRunId(runs[0].id);
      } else {
        setSelectedRunId('latest');
      }
    }
  }, [open, runs]);

  if (!open) return null;

  const shareUrl = shareResult?.url ?? shareResult?.shareUrl ?? shareResult?.permalink;

  const handleShare = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.cloudShare(selectedRunId);
      setShareResult(res);
      if (!res.requiresLogin && (res.url || res.shareUrl || res.permalink)) {
        onNotify('success', 'Trace permalink generated', res.url ?? res.shareUrl ?? res.permalink);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate share link');
    } finally {
      setLoading(false);
    }
  };

  const handleDemoLogin = async () => {
    setLoginLoading(true);
    setError(null);
    try {
      const status = await api.cloudLogin(true);
      onCloudStatusChange(status);
      onNotify('success', 'Connected to TwinBox Cloud (Demo)', status.user?.email);
      const res = await api.cloudShare(selectedRunId);
      setShareResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cloud login failed');
    } finally {
      setLoginLoading(false);
    }
  };

  const handleCopy = async () => {
    if (!shareUrl) return;
    try {
      await navigator.clipboard.writeText(shareUrl);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
      <div className="w-full max-w-lg rounded-2xl border border-zinc-800 bg-[#0d111a] shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-zinc-800/90 bg-zinc-900/40">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-emerald-500/15 border border-emerald-500/35 flex items-center justify-center">
              <Share2 className="w-4 h-4 text-emerald-400" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-zinc-100">Share Trace Permalink</h3>
              <p className="text-xs text-zinc-400">
                Publish a read-only interactive replay to TwinBox Cloud
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="p-5 space-y-4">
          {/* Cloud auth status */}
          <div className="flex items-center justify-between p-3 rounded-xl bg-zinc-900/80 border border-zinc-800">
            <div className="flex items-center gap-2.5">
              <Cloud
                className={`w-4 h-4 ${
                  cloudStatus?.authenticated ? 'text-emerald-400' : 'text-zinc-500'
                }`}
              />
              <div>
                <div className="text-xs font-medium text-zinc-200">
                  {cloudStatus?.authenticated
                    ? `Signed in as ${cloudStatus.user?.email ?? 'demo@twinbox.dev'}`
                    : 'Not connected to TwinBox Cloud'}
                </div>
                <div className="text-[11px] text-zinc-500">
                  {cloudStatus?.authenticated
                    ? `${cloudStatus.user?.org ?? 'acme-agents'} • ${cloudStatus.plan ?? cloudStatus.user?.plan ?? 'Cloud Pro'}`
                    : 'Free local OSS mode • Sign in to mint shareable trace links'}
                </div>
              </div>
            </div>
            {!cloudStatus?.authenticated && (
              <button
                type="button"
                disabled={loginLoading}
                onClick={handleDemoLogin}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/40 text-xs font-medium text-sky-200 transition-colors cursor-pointer"
              >
                <Sparkles className="w-3.5 h-3.5" />
                <span>{loginLoading ? 'Signing in...' : 'Demo Cloud Login'}</span>
              </button>
            )}
          </div>

          {/* Run selector */}
          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-zinc-300">
              Select Trace Bundle / Run
            </label>
            <select
              value={selectedRunId}
              onChange={(e) => setSelectedRunId(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-zinc-200 focus:outline-none focus:border-emerald-500/50"
            >
              <option value="latest">latest — Current Sandbox Session Traces</option>
              {runs.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.id} — {r.scenarioName} ({r.status})
                </option>
              ))}
            </select>
          </div>

          {error && (
            <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
              {error}
            </div>
          )}

          {/* Requires login prompt */}
          {shareResult?.requiresLogin && !cloudStatus?.authenticated && (
            <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 space-y-3">
              <div className="flex items-start gap-2.5">
                <Lock className="w-4 h-4 text-amber-400 mt-0.5 shrink-0" />
                <div className="text-xs text-amber-200 leading-relaxed">
                  <div className="font-semibold mb-0.5">TwinBox Cloud Login Required</div>
                  {shareResult.message ??
                    'Authenticate with TwinBox Cloud (or click Demo Cloud Login below) to generate a hosted trace permalink.'}
                </div>
              </div>
              <button
                type="button"
                disabled={loginLoading}
                onClick={handleDemoLogin}
                className="w-full py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 text-xs font-semibold transition-colors cursor-pointer"
              >
                {loginLoading ? 'Authenticating Demo Account...' : 'Continue with Demo Cloud Login & Share'}
              </button>
            </div>
          )}

          {/* Share URL result */}
          {shareUrl && !shareResult?.requiresLogin && (
            <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/30 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-emerald-300">
                  Shareable Trace Permalink Ready
                </span>
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300">
                  PUBLIC READ-ONLY
                </span>
              </div>
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  readOnly
                  value={shareUrl}
                  className="flex-1 px-2.5 py-1.5 rounded-lg bg-zinc-950 border border-emerald-500/30 text-xs font-mono text-emerald-200 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={handleCopy}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-700 text-xs text-zinc-200 cursor-pointer"
                >
                  {copied ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
                <a
                  href={shareUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="p-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-700 text-zinc-300"
                  title="Open link"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                </a>
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end gap-2 px-5 py-3.5 border-t border-zinc-800/90 bg-zinc-900/30">
          <button
            type="button"
            onClick={onClose}
            className="px-3 py-1.5 rounded-lg text-xs font-medium text-zinc-400 hover:text-zinc-200 cursor-pointer"
          >
            Close
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={handleShare}
            className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-zinc-950 text-xs font-semibold transition-colors cursor-pointer"
          >
            <Share2 className="w-3.5 h-3.5" />
            <span>{loading ? 'Publishing...' : 'Generate Permalink'}</span>
          </button>
        </div>
      </div>
    </div>
  );
}
