import { useState } from 'react';
import { Check, Copy } from 'lucide-react';

interface JsonViewerProps {
  data: unknown;
  title?: string;
  maxHeight?: string;
  emptyText?: string;
}

export function JsonViewer({
  data,
  title,
  maxHeight = '320px',
  emptyText = 'No payload',
}: JsonViewerProps) {
  const [copied, setCopied] = useState(false);

  const formatted =
    data === null || data === undefined || data === ''
      ? null
      : typeof data === 'string'
        ? data
        : JSON.stringify(data, null, 2);

  const handleCopy = async () => {
    if (!formatted) return;
    try {
      await navigator.clipboard.writeText(formatted);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // ignore clipboard restrictions
    }
  };

  return (
    <div className="rounded-lg border border-zinc-800/90 bg-[#07090d] overflow-hidden">
      {title && (
        <div className="flex items-center justify-between px-3 py-1.5 border-b border-zinc-800/80 bg-zinc-900/50">
          <span className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
            {title}
          </span>
          {formatted && (
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1 text-[11px] text-zinc-400 hover:text-zinc-200 transition-colors cursor-pointer"
            >
              {copied ? (
                <>
                  <Check className="w-3 h-3 text-emerald-400" />
                  <span className="text-emerald-400">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3 h-3" />
                  <span>Copy</span>
                </>
              )}
            </button>
          )}
        </div>
      )}
      <pre
        style={{ maxHeight }}
        className="p-3 text-xs font-mono leading-relaxed text-zinc-300 overflow-auto whitespace-pre-wrap break-words"
      >
        {formatted ?? <span className="text-zinc-600 italic">{emptyText}</span>}
      </pre>
    </div>
  );
}
