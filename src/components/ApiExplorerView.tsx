import { useEffect, useState } from 'react';
import { Check, Copy, Play } from 'lucide-react';
import type { WindowSnapshot } from '../../shared/types.ts';
import { fetchIntelWindow, fetchPrebuiltSnapshot, formatUtcShort } from '../lib/dataClient.ts';

interface ApiExplorerViewProps {
  mode: 'live' | 'static';
  prebuiltWindows: number[];
  defaultHours: number;
  retentionDays: number;
}

export function ApiExplorerView({
  mode,
  prebuiltWindows,
  defaultHours,
  retentionDays,
}: ApiExplorerViewProps) {
  const [sourceKind, setSourceKind] = useState<'dynamic' | 'snapshot'>('dynamic');
  const [hoursInput, setHoursInput] = useState(String(defaultHours));
  const [typeParam, setTypeParam] = useState<'all' | 'cve' | 'article'>('all');
  const [timeField, setTimeField] = useState<'updated' | 'published'>('updated');
  const [selectedWindow, setSelectedWindow] = useState<number>(12);
  const [payload, setPayload] = useState<WindowSnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const parsedHours = Math.max(0.5, Math.min(Number(hoursInput) || defaultHours, 720));

  const runPreview = async () => {
    setLoading(true);
    setError(null);
    try {
      if (sourceKind === 'snapshot') {
        const snap = await fetchPrebuiltSnapshot(selectedWindow, mode);
        setPayload(snap);
      } else {
        const snap = await fetchIntelWindow(parsedHours, mode, timeField);
        if (typeParam === 'cve') {
          setPayload({
            ...snap,
            articles: [],
            counts: { total: snap.cves.length, cves: snap.cves.length, articles: 0 },
          });
        } else if (typeParam === 'article') {
          setPayload({
            ...snap,
            cves: [],
            counts: { total: snap.articles.length, cves: 0, articles: snap.articles.length },
          });
        } else {
          setPayload(snap);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Query failed.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void runPreview();
  }, [sourceKind, selectedWindow]);

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://your-host.example';
  const liveEndpoint = `/api/intel?hours=${parsedHours}&type=${typeParam}&timeField=${timeField}`;
  const staticPath = `/data/windows/${selectedWindow}h.json`;
  const curlCmd =
    sourceKind === 'dynamic'
      ? `curl -s "${origin}${liveEndpoint}" | jq .`
      : `curl -s "https://<user>.github.io/<repo>${staticPath}" | jq .`;

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      setCopiedKey(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Mode selector + explanation */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-[#1D293B] bg-[#0E1522] p-5">
          <h2 className="font-display text-base font-semibold text-[#F1F5F9]">
            Live Current-Time Query
          </h2>
          <p className="mt-1.5 text-xs leading-relaxed text-[#94A3B8]">
            Evaluates <span className="font-mono text-[#CBD5E1]">cutoff = now - X hours</span> at
            request time using only the daily manifests overlapping your lookback window. Available
            on the Express server or via the included Cloudflare Worker proxy in front of GitHub
            Pages.
          </p>
          <div className="mt-3 font-mono text-xs text-[#06B6D4]">
            GET /api/intel?hours=12&amp;type=all&amp;timeField=updated
          </div>
        </div>

        <div className="rounded-lg border border-[#1D293B] bg-[#0E1522] p-5">
          <h2 className="font-display text-base font-semibold text-[#F1F5F9]">
            Prebuilt Static Snapshots (GitHub Pages)
          </h2>
          <p className="mt-1.5 text-xs leading-relaxed text-[#94A3B8]">
            GitHub Pages serves static JSON files directly (ignoring query strings like{' '}
            <span className="font-mono text-[#CBD5E1]">?hours=12</span>). Every cron run regenerates
            the snapshots below with explicit <span className="font-mono text-[#CBD5E1]">generatedAt</span>,{' '}
            <span className="font-mono text-[#CBD5E1]">windowStart</span>, and{' '}
            <span className="font-mono text-[#CBD5E1]">windowEnd</span> timestamps. Retention:{' '}
            <span className="font-mono tabular-nums text-[#E2E8F0]">{retentionDays} days</span>.
          </p>
          <div className="mt-3 flex flex-wrap gap-x-3 gap-y-1 font-mono text-xs text-[#CBD5E1]">
            {prebuiltWindows.map((w) => (
              <span key={w}>{w}h.json</span>
            ))}
          </div>
        </div>
      </div>

      {/* Query tester */}
      <div className="rounded-lg border border-[#1D293B] bg-[#0E1522] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1 rounded-md bg-[#070B12] p-1">
            <button
              type="button"
              onClick={() => setSourceKind('dynamic')}
              className={`whitespace-nowrap rounded px-3 py-1.5 text-xs font-medium transition-colors ${
                sourceKind === 'dynamic'
                  ? 'bg-[#131C2E] text-[#F1F5F9]'
                  : 'text-[#94A3B8] hover:text-[#E2E8F0]'
              }`}
            >
              Dynamic ?hours=X
            </button>
            <button
              type="button"
              onClick={() => setSourceKind('snapshot')}
              className={`whitespace-nowrap rounded px-3 py-1.5 text-xs font-medium transition-colors ${
                sourceKind === 'snapshot'
                  ? 'bg-[#131C2E] text-[#F1F5F9]'
                  : 'text-[#94A3B8] hover:text-[#E2E8F0]'
              }`}
            >
              Static Snapshot
            </button>
          </div>

          <button
            type="button"
            onClick={() => void runPreview()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#06B6D4] px-3.5 py-1.5 text-xs font-semibold text-[#070B12] transition-colors hover:bg-[#22D3EE] disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            {loading ? 'Loading...' : 'Test Query'}
          </button>
        </div>

        {sourceKind === 'dynamic' ? (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <label className="space-y-1">
              <span className="text-xs text-[#94A3B8]">hours (X)</span>
              <input
                type="number"
                min={0.5}
                max={720}
                step={0.5}
                value={hoursInput}
                onChange={(e) => setHoursInput(e.target.value)}
                className="w-full rounded-md border border-[#1D293B] bg-[#070B12] px-3 py-2 font-mono text-xs tabular-nums text-[#E2E8F0] focus:border-[#06B6D4] focus:outline-none"
              />
            </label>
            <label className="space-y-1">
              <span className="text-xs text-[#94A3B8]">type</span>
              <select
                value={typeParam}
                onChange={(e) => setTypeParam(e.target.value as 'all' | 'cve' | 'article')}
                className="w-full rounded-md border border-[#1D293B] bg-[#070B12] px-3 py-2 text-xs text-[#E2E8F0] focus:border-[#06B6D4] focus:outline-none"
              >
                <option value="all">all (CVEs + News Articles)</option>
                <option value="cve">cve (CVEs only)</option>
                <option value="article">article (News only)</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-xs text-[#94A3B8]">timeField</span>
              <select
                value={timeField}
                onChange={(e) => setTimeField(e.target.value as 'updated' | 'published')}
                className="w-full rounded-md border border-[#1D293B] bg-[#070B12] px-3 py-2 text-xs text-[#E2E8F0] focus:border-[#06B6D4] focus:outline-none"
              >
                <option value="updated">updated (includes revised CVEs)</option>
                <option value="published">published (initial release time)</option>
              </select>
            </label>
          </div>
        ) : (
          <div className="flex flex-wrap gap-2">
            {prebuiltWindows.map((w) => (
              <button
                key={w}
                type="button"
                onClick={() => setSelectedWindow(w)}
                className={`rounded-md border px-3 py-1.5 font-mono text-xs tabular-nums transition-colors ${
                  selectedWindow === w
                    ? 'border-[#06B6D4]/60 bg-[#06B6D4]/15 text-[#06B6D4]'
                    : 'border-[#1D293B] bg-[#070B12] text-[#94A3B8] hover:text-[#E2E8F0]'
                }`}
              >
                data/windows/{w}h.json
              </button>
            ))}
          </div>
        )}

        {/* curl command */}
        <div className="flex items-center justify-between gap-3 rounded-md border border-[#1D293B] bg-[#070B12] px-3.5 py-2.5">
          <code className="overflow-x-auto font-mono text-xs text-[#CBD5E1]">{curlCmd}</code>
          <button
            type="button"
            onClick={() => void copyText('curl', curlCmd)}
            className="shrink-0 rounded p-1.5 text-[#94A3B8] transition-colors hover:bg-[#131C2E] hover:text-[#F1F5F9]"
            aria-label="Copy curl command"
          >
            {copiedKey === 'curl' ? (
              <Check className="h-3.5 w-3.5 text-[#10B981]" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
          </button>
        </div>

        {error && (
          <div className="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-3 py-2 text-xs text-[#FCA5A5]">
            {error}
          </div>
        )}

        {payload && (
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[#94A3B8]">
              <span className="font-mono tabular-nums">
                Generated: {formatUtcShort(payload.generatedAt)} · CVEs: {payload.counts.cves} ·
                Articles: {payload.counts.articles}
              </span>
              <button
                type="button"
                onClick={() => void copyText('json', JSON.stringify(payload, null, 2))}
                className="inline-flex items-center gap-1 text-xs text-[#06B6D4] hover:text-[#22D3EE]"
              >
                {copiedKey === 'json' ? (
                  <Check className="h-3.5 w-3.5" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {copiedKey === 'json' ? 'Copied JSON' : 'Copy Response'}
              </button>
            </div>
            <pre className="max-h-96 overflow-auto rounded-md border border-[#1D293B] bg-[#070B12] p-4 font-mono text-xs leading-relaxed text-[#CBD5E1]">
              {JSON.stringify(payload, null, 2)}
            </pre>
          </div>
        )}
      </div>

      {/* Sharded file layout summary */}
      <div className="rounded-lg border border-[#1D293B] bg-[#0E1522] p-5">
        <h3 className="font-display text-sm font-semibold text-[#F1F5F9]">
          GitHub-Friendly File Layout (30-Day Rolling Retention)
        </h3>
        <div className="mt-3 grid grid-cols-1 gap-3 text-xs text-[#94A3B8] sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-md border border-[#1D293B] bg-[#070B12] p-3">
            <div className="font-mono text-[#06B6D4]">data/cves/YYYY/</div>
            <p className="mt-1 leading-relaxed">
              One canonical JSON file per CVE ID, updated in place by AI when new reports arrive.
            </p>
          </div>
          <div className="rounded-md border border-[#1D293B] bg-[#070B12] p-3">
            <div className="font-mono text-[#06B6D4]">data/articles/YYYY/MM/</div>
            <p className="mt-1 leading-relaxed">
              Date-prefixed informational news articles in their separate non-CVE format.
            </p>
          </div>
          <div className="rounded-md border border-[#1D293B] bg-[#070B12] p-3">
            <div className="font-mono text-[#06B6D4]">data/index/by-day/</div>
            <p className="mt-1 leading-relaxed">
              Daily manifests listing created/updated CVEs and articles for fast time-window reads.
            </p>
          </div>
          <div className="rounded-md border border-[#1D293B] bg-[#070B12] p-3">
            <div className="font-mono text-[#06B6D4]">workers/api-proxy.ts</div>
            <p className="mt-1 leading-relaxed">
              Optional edge proxy template to serve live curl ?hours=X queries over GitHub Pages.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
