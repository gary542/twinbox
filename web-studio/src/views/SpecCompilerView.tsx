import { useState } from 'react';
import {
  Check,
  Code2,
  Copy,
  Cpu,
  FileCode2,
  Rocket,
  Terminal,
  Wrench,
} from 'lucide-react';
import { api } from '../api/client';
import type { CompileTwinResponse, TwinItem } from '../types';
import { JsonViewer } from '../components/JsonViewer';

interface SpecCompilerViewProps {
  compiledTwins: TwinItem[];
  onTwinCompiled: () => void;
  onNotify: (kind: 'success' | 'error' | 'info', title: string, detail?: string) => void;
}

const SAMPLE_OPENAPI_CRM = `openapi: 3.0.3
info:
  title: Acme CRM API
  version: 1.0.0
paths:
  /contacts:
    get:
      operationId: listContacts
      summary: List CRM contacts
      responses:
        '200':
          description: OK
    post:
      operationId: createContact
      summary: Create a CRM contact
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                name: { type: string }
                email: { type: string }
                tier: { type: string }
      responses:
        '201':
          description: Created
  /deals:
    get:
      operationId: listDeals
      summary: List active sales deals
      responses:
        '200':
          description: OK
    post:
      operationId: createDeal
      summary: Create a sales deal
      responses:
        '201':
          description: Created
`;

const SAMPLE_MCP_INVENTORY = `{
  "name": "warehouse",
  "description": "Stateful Warehouse Inventory MCP Twin",
  "tools": [
    {
      "name": "list_skus",
      "description": "List all warehouse SKUs and stock counts",
      "entity": "skus",
      "action": "list"
    },
    {
      "name": "create_sku",
      "description": "Create or restock a SKU item",
      "entity": "skus",
      "action": "create",
      "inputSchema": {
        "type": "object",
        "properties": {
          "sku": { "type": "string" },
          "quantity": { "type": "number" },
          "location": { "type": "string" }
        },
        "required": ["sku", "quantity"]
      }
    }
  ]
}`;

export function SpecCompilerView({
  compiledTwins,
  onTwinCompiled,
  onNotify,
}: SpecCompilerViewProps) {
  const [name, setName] = useState('crm');
  const [format, setFormat] = useState<'openapi' | 'mcp'>('openapi');
  const [spec, setSpec] = useState(SAMPLE_OPENAPI_CRM);
  const [compiling, setCompiling] = useState(false);
  const [result, setResult] = useState<CompileTwinResponse | null>(null);
  const [copiedCurl, setCopiedCurl] = useState(false);

  const handleLoadSample = (nextFormat: 'openapi' | 'mcp') => {
    setFormat(nextFormat);
    if (nextFormat === 'openapi') {
      setName('crm');
      setSpec(SAMPLE_OPENAPI_CRM);
    } else {
      setName('warehouse');
      setSpec(SAMPLE_MCP_INVENTORY);
    }
  };

  const handleCompile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !spec.trim()) {
      onNotify('error', 'Missing input', 'Provide both a twin name and a spec document.');
      return;
    }
    setCompiling(true);
    try {
      const res = await api.compileTwin({
        name: name.trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '-'),
        format,
        spec,
      });
      setResult(res);
      onTwinCompiled();
      onNotify(
        'success',
        `Compiled stateful twin "${name.trim()}"`,
        `Mounted live REST routes & MCP tools backed by SQLite.`,
      );
    } catch (err) {
      onNotify(
        'error',
        'Compilation failed',
        err instanceof Error ? err.message : 'Unable to compile spec',
      );
    } finally {
      setCompiling(false);
    }
  };

  const compiledTwinName = result?.twin?.name ?? result?.name ?? name;
  const compiledRoutes = result?.twin?.routes ?? result?.routes ?? [];
  const compiledTools = result?.twin?.tools ?? result?.tools ?? [];
  const compiledPrefix = result?.twin?.prefix ?? result?.prefix ?? `/twins/${compiledTwinName}`;

  const sampleCurl = `curl -s ${typeof window !== 'undefined' ? window.location.origin : 'http://localhost:4310'}${compiledPrefix}/contacts`;

  const handleCopyCurl = async () => {
    try {
      await navigator.clipboard.writeText(sampleCurl);
      setCopiedCurl(true);
      setTimeout(() => setCopiedCurl(false), 1600);
    } catch {
      // ignore
    }
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left: Spec Input Editor */}
        <form
          onSubmit={handleCompile}
          className="xl:col-span-7 rounded-xl border border-zinc-800/90 bg-[#0d111a] overflow-hidden flex flex-col"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b border-zinc-800/80 bg-zinc-900/40">
            <div className="flex items-center gap-2">
              <FileCode2 className="w-4 h-4 text-sky-400" />
              <span className="text-xs font-semibold text-zinc-100">
                Spec-to-Twin Compiler (OpenAPI 3.x / MCP Manifest)
              </span>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => handleLoadSample('openapi')}
                className="px-2.5 py-1 rounded-md bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-[11px] text-zinc-300 cursor-pointer"
              >
                Load OpenAPI CRM
              </button>
              <button
                type="button"
                onClick={() => handleLoadSample('mcp')}
                className="px-2.5 py-1 rounded-md bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-[11px] text-zinc-300 cursor-pointer"
              >
                Load MCP Manifest
              </button>
            </div>
          </div>

          <div className="p-4 space-y-3 flex-1 flex flex-col">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="sm:col-span-2">
                <label className="block text-[11px] uppercase tracking-wider text-zinc-500 mb-1">
                  Twin Name (mounted at /twins/&lt;name&gt;)
                </label>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g. crm, billing, helpdesk"
                  className="w-full px-3 py-1.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-zinc-100 focus:outline-none focus:border-sky-500/50"
                />
              </div>
              <div>
                <label className="block text-[11px] uppercase tracking-wider text-zinc-500 mb-1">
                  Spec Format
                </label>
                <select
                  value={format}
                  onChange={(e) => setFormat(e.target.value as 'openapi' | 'mcp')}
                  className="w-full px-3 py-1.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-zinc-100 focus:outline-none focus:border-sky-500/50"
                >
                  <option value="openapi">OpenAPI 3.x (YAML / JSON)</option>
                  <option value="mcp">MCP Tool Manifest (JSON)</option>
                </select>
              </div>
            </div>

            <div className="flex-1 flex flex-col">
              <label className="block text-[11px] uppercase tracking-wider text-zinc-500 mb-1">
                Specification Source
              </label>
              <textarea
                value={spec}
                onChange={(e) => setSpec(e.target.value)}
                rows={16}
                spellCheck={false}
                className="flex-1 w-full p-3 rounded-lg bg-[#07090d] border border-zinc-800 text-xs font-mono leading-relaxed text-zinc-200 focus:outline-none focus:border-sky-500/50"
              />
            </div>

            <div className="flex items-center justify-between pt-1">
              <span className="text-[11px] text-zinc-500">
                Persisted immediately in SQLite <code className="text-zinc-300">custom_records</code>
              </span>
              <button
                type="submit"
                disabled={compiling}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-zinc-950 text-xs font-semibold transition-colors cursor-pointer"
              >
                <Rocket className="w-3.5 h-3.5" />
                <span>{compiling ? 'Compiling & Mounting...' : 'Compile Live Twin'}</span>
              </button>
            </div>
          </div>
        </form>

        {/* Right: Generated REST Routes + MCP Tools Inspector */}
        <div className="xl:col-span-5 space-y-4">
          <div className="rounded-xl border border-zinc-800/90 bg-[#0d111a] overflow-hidden">
            <div className="flex items-center justify-between px-4 py-3 border-b border-zinc-800/80 bg-zinc-900/40">
              <div className="flex items-center gap-2">
                <Cpu className="w-4 h-4 text-emerald-400" />
                <span className="text-xs font-semibold text-zinc-100">
                  Generated Endpoints &amp; MCP Tools
                </span>
              </div>
              {result && (
                <span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                  MOUNTED LIVE
                </span>
              )}
            </div>

            {!result ? (
              <div className="p-8 text-center space-y-2">
                <Code2 className="w-6 h-6 text-zinc-600 mx-auto" />
                <div className="text-xs font-medium text-zinc-300">
                  Ready to compile a custom stateful twin
                </div>
                <p className="text-xs text-zinc-500">
                  Paste any OpenAPI 3.x spec or MCP manifest and click <strong>Compile Live Twin</strong> to immediately generate SQLite-backed CRUD routes and MCP JSON-RPC tools.
                </p>
              </div>
            ) : (
              <div className="p-4 space-y-4">
                <div className="flex items-center justify-between p-2.5 rounded-lg bg-zinc-950 border border-zinc-800">
                  <div className="text-xs font-mono text-zinc-200 truncate">{sampleCurl}</div>
                  <button
                    type="button"
                    onClick={handleCopyCurl}
                    className="inline-flex items-center gap-1 text-[11px] text-zinc-400 hover:text-zinc-200 ml-2 shrink-0 cursor-pointer"
                  >
                    {copiedCurl ? (
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                  </button>
                </div>

                {compiledRoutes.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-zinc-400">
                      <Terminal className="w-3.5 h-3.5 text-sky-400" />
                      <span>REST Routes ({compiledRoutes.length})</span>
                    </div>
                    <div className="space-y-1">
                      {compiledRoutes.map((r, i) => {
                        const text =
                          typeof r === 'string'
                            ? r
                            : `${r.method ?? 'ANY'} ${r.path ?? ''}`;
                        return (
                          <div
                            key={i}
                            className="px-2.5 py-1.5 rounded-md bg-zinc-950 border border-zinc-800/80 text-xs font-mono text-sky-200"
                          >
                            {text}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                {compiledTools.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-zinc-400">
                      <Wrench className="w-3.5 h-3.5 text-emerald-400" />
                      <span>MCP Tools ({compiledTools.length})</span>
                    </div>
                    <div className="space-y-1">
                      {compiledTools.map((t, i) => {
                        const label = typeof t === 'string' ? t : t.name ?? 'tool';
                        const desc = typeof t === 'string' ? undefined : t.description;
                        return (
                          <div
                            key={i}
                            className="px-2.5 py-1.5 rounded-md bg-zinc-950 border border-zinc-800/80"
                          >
                            <div className="text-xs font-mono text-emerald-300">{label}</div>
                            {desc && <div className="text-[11px] text-zinc-500">{desc}</div>}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                <JsonViewer title="Compiler Output" data={result} maxHeight="220px" />
              </div>
            )}
          </div>

          {/* Previously Compiled Twins */}
          <div className="rounded-xl border border-zinc-800/90 bg-[#0d111a] p-4 space-y-2.5">
            <div className="text-xs font-semibold text-zinc-200">
              Active Compiled Twins ({compiledTwins.length})
            </div>
            {compiledTwins.length === 0 ? (
              <div className="text-xs text-zinc-500">
                No custom twins compiled in this sandbox yet.
              </div>
            ) : (
              <div className="space-y-2">
                {compiledTwins.map((tw) => (
                  <div
                    key={tw.id}
                    className="p-2.5 rounded-lg bg-zinc-950 border border-zinc-800 flex items-center justify-between gap-2"
                  >
                    <div>
                      <div className="text-xs font-mono font-semibold text-zinc-100">
                        {tw.name}
                      </div>
                      <div className="text-[11px] font-mono text-zinc-500">
                        {tw.prefix ?? `/twins/${tw.id}`}
                      </div>
                    </div>
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-sky-500/15 text-sky-300 border border-sky-500/30">
                      {tw.format ?? 'custom'}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
