import { useState } from 'react';
import {
  Camera,
  Check,
  Copy,
  Cpu,
  RotateCcw,
  Share2,
  Terminal,
  Wifi,
  WifiOff,
  Box,
} from 'lucide-react';
import type { HealthResponse, SandboxInfo, SnapshotInfo } from '../types';

interface HeaderProps {
  health: HealthResponse | null;
  sseStatus: 'connecting' | 'connected' | 'disconnected';
  offline: boolean;
  sandboxes: SandboxInfo[];
  activeSandbox: string;
  snapshots: SnapshotInfo[];
  onSelectSandbox: (id: string) => void;
  onTakeSnapshot: (label: string) => Promise<void>;
  onResetSandbox: (label?: string) => Promise<void>;
  onOpenShare: () => void;
}

export function Header({
  health,
  sseStatus,
  offline,
  sandboxes,
  activeSandbox,
  snapshots,
  onSelectSandbox,
  onTakeSnapshot,
  onResetSandbox,
  onOpenShare,
}: HeaderProps) {
  const [copiedMcp, setCopiedMcp] = useState(false);
  const [snapBusy, setSnapBusy] = useState(false);
  const [resetBusy, setResetBusy] = useState(false);
  const [showSnapPopover, setShowSnapPopover] = useState(false);
  const [snapLabel, setSnapLabel] = useState('');

  const isGo =
    health?.runtime?.toLowerCase() === 'go' ||
    health?.edition?.toLowerCase().includes('go');

  const mcpEndpoint =
    typeof window !== 'undefined' ? `${window.location.origin}/mcp` : 'http://localhost:4310/mcp';

  const handleCopyMcp = async () => {
    try {
      await navigator.clipboard.writeText(mcpEndpoint);
      setCopiedMcp(true);
      setTimeout(() => setCopiedMcp(false), 1800);
    } catch {
      // fallback ignored
    }
  };

  const handleConfirmSnapshot = async (e: React.FormEvent) => {
    e.preventDefault();
    const label = snapLabel.trim() || `snap-${new Date().toISOString().slice(11, 19).replace(/:/g, '')}`;
    setSnapBusy(true);
    try {
      await onTakeSnapshot(label);
      setSnapLabel('');
      setShowSnapPopover(false);
    } finally {
      setSnapBusy(false);
    }
  };

  const handleInstantReset = async () => {
    setResetBusy(true);
    try {
      const target = snapshots[snapshots.length - 1]?.label;
      await onResetSandbox(target);
    } finally {
      setResetBusy(false);
    }
  };

  return (
    <header className="sticky top-0 z-30 border-b border-zinc-800/90 bg-[#0b0e15]/95 backdrop-blur-md">
      <div className="max-w-[1600px] mx-auto px-4 lg:px-6 h-14 flex items-center justify-between gap-3">
        {/* Left: Brand + Runtime Edition Badge */}
        <div className="flex items-center gap-3 min-w-0">
          <div className="flex items-center gap-2.5 shrink-0">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-emerald-500/20 to-sky-500/20 border border-emerald-500/40 flex items-center justify-center shadow-inner shadow-emerald-500/10">
              <Box className="w-4 h-4 text-emerald-400" />
            </div>
            <div className="leading-tight">
              <div className="flex items-center gap-2">
                <span className="font-semibold tracking-tight text-zinc-100 text-sm">
                  TwinBox
                </span>
                <span className="text-[10px] font-mono uppercase tracking-wider px-1.5 py-0.5 rounded bg-zinc-800/90 text-zinc-400 border border-zinc-700/70">
                  Studio
                </span>
              </div>
              <div className="text-[11px] text-zinc-500 hidden sm:block">
                Digital-Twin Sandbox &amp; MCP Policy Guardrail
              </div>
            </div>
          </div>

          <div className="h-5 w-px bg-zinc-800 hidden md:block" />

          {/* Dynamic Runtime Edition Badge */}
          <div
            title={
              health
                ? `Edition: ${health.edition} • Runtime: ${health.runtime} • v${health.version}`
                : 'Connecting to TwinBox engine...'
            }
            className={`hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium border ${
              offline
                ? 'bg-rose-500/10 border-rose-500/30 text-rose-300'
                : isGo
                  ? 'bg-sky-500/10 border-sky-500/35 text-sky-300'
                  : 'bg-emerald-500/10 border-emerald-500/35 text-emerald-300'
            }`}
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>
              {offline
                ? 'Engine Offline'
                : isGo
                  ? 'Go Single Binary'
                  : 'Node.js TS'}
            </span>
            {health?.version && !offline && (
              <span className="font-mono text-[10px] opacity-75">
                v{health.version}
              </span>
            )}
          </div>

          {/* SSE Live Indicator */}
          <div
            className={`hidden xl:inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-mono border ${
              sseStatus === 'connected'
                ? 'bg-emerald-500/10 border-emerald-500/25 text-emerald-400'
                : sseStatus === 'connecting'
                  ? 'bg-amber-500/10 border-amber-500/25 text-amber-300'
                  : 'bg-zinc-800/70 border-zinc-700 text-zinc-400'
            }`}
          >
            {sseStatus === 'connected' ? (
              <>
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse-dot" />
                <Wifi className="w-3 h-3" />
                <span>LIVE SSE</span>
              </>
            ) : (
              <>
                <WifiOff className="w-3 h-3" />
                <span>{sseStatus === 'connecting' ? 'SYNCING' : 'PAUSED'}</span>
              </>
            )}
          </div>
        </div>

        {/* Right: Sandbox Selector + Snapshot + Reset + MCP Endpoint + Share */}
        <div className="flex items-center gap-2">
          {/* Copyable MCP Endpoint */}
          <button
            type="button"
            onClick={handleCopyMcp}
            title={`Copy unified MCP endpoint: POST ${mcpEndpoint}`}
            className="hidden lg:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-zinc-900/90 hover:bg-zinc-800 border border-zinc-800 text-xs font-mono text-zinc-300 transition-colors cursor-pointer"
          >
            <Terminal className="w-3.5 h-3.5 text-emerald-400" />
            <span className="text-zinc-500">POST</span>
            <span className="text-zinc-200">/mcp</span>
            {copiedMcp ? (
              <Check className="w-3.5 h-3.5 text-emerald-400 ml-0.5" />
            ) : (
              <Copy className="w-3 h-3 text-zinc-500 ml-0.5" />
            )}
          </button>

          {/* Active Sandbox Selector */}
          <div className="flex items-center rounded-lg border border-zinc-800 bg-zinc-900/90 px-2 py-1">
            <span className="text-[10px] uppercase tracking-wider text-zinc-500 mr-1.5 hidden sm:inline">
              Sandbox
            </span>
            <select
              aria-label="Active Sandbox"
              value={activeSandbox}
              onChange={(e) => onSelectSandbox(e.target.value)}
              className="bg-transparent text-xs font-mono text-zinc-100 focus:outline-none cursor-pointer"
            >
              {(sandboxes.length > 0 ? sandboxes : [{ id: 'default', name: 'default' }]).map(
                (sb) => (
                  <option key={sb.id} value={sb.id} className="bg-zinc-900 text-zinc-100">
                    {sb.name}
                  </option>
                ),
              )}
            </select>
          </div>

          {/* Take Snapshot Popover Trigger */}
          <div className="relative">
            <button
              type="button"
              disabled={offline || snapBusy}
              onClick={() => setShowSnapPopover((v) => !v)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 disabled:opacity-40 border border-zinc-700/80 text-xs font-medium text-zinc-200 transition-colors cursor-pointer"
            >
              <Camera className="w-3.5 h-3.5 text-sky-400" />
              <span className="hidden sm:inline">Snapshot</span>
            </button>

            {showSnapPopover && (
              <div className="absolute right-0 mt-2 w-72 rounded-xl border border-zinc-700/90 bg-[#10141e] shadow-2xl p-3 z-50">
                <form onSubmit={handleConfirmSnapshot} className="space-y-2.5">
                  <div className="text-xs font-medium text-zinc-200">
                    Capture SQLite State Snapshot
                  </div>
                  <input
                    type="text"
                    value={snapLabel}
                    onChange={(e) => setSnapLabel(e.target.value)}
                    placeholder="e.g. baseline or pre-refund"
                    autoFocus
                    className="w-full px-2.5 py-1.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-sky-500/60"
                  />
                  <div className="flex items-center justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => setShowSnapPopover(false)}
                      className="px-2.5 py-1 text-xs text-zinc-400 hover:text-zinc-200 cursor-pointer"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={snapBusy}
                      className="px-3 py-1 rounded-md bg-sky-500/20 hover:bg-sky-500/30 border border-sky-500/40 text-xs font-medium text-sky-200 cursor-pointer"
                    >
                      {snapBusy ? 'Saving...' : 'Save Snapshot'}
                    </button>
                  </div>
                </form>
              </div>
            )}
          </div>

          {/* Instant Reset */}
          <button
            type="button"
            disabled={offline || resetBusy}
            onClick={handleInstantReset}
            title={
              snapshots.length > 0
                ? `Instant reset to latest snapshot (${snapshots[snapshots.length - 1].label})`
                : 'Reset sandbox to baseline'
            }
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-zinc-900 hover:bg-amber-500/15 disabled:opacity-40 border border-zinc-700/80 hover:border-amber-500/40 text-xs font-medium text-zinc-200 hover:text-amber-200 transition-colors cursor-pointer"
          >
            <RotateCcw className={`w-3.5 h-3.5 text-amber-400 ${resetBusy ? 'animate-spin' : ''}`} />
            <span className="hidden sm:inline">Reset</span>
          </button>

          {/* Share Trace (Open-Core Cloud flow) */}
          <button
            type="button"
            onClick={onOpenShare}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-xs font-medium text-emerald-200 transition-colors cursor-pointer shadow-sm shadow-emerald-500/10"
          >
            <Share2 className="w-3.5 h-3.5 text-emerald-400" />
            <span>Share Trace</span>
          </button>
        </div>
      </div>
    </header>
  );
}
