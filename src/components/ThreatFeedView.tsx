import { useMemo, useState } from 'react';
import { ChevronRight, RefreshCw, Search } from 'lucide-react';
import type {
  ArticleRecord,
  CveRecord,
  IntelRecord,
  WindowSnapshot,
} from '../../shared/types.ts';
import { formatRelativeTime } from '../lib/dataClient.ts';

interface ThreatFeedViewProps {
  snapshot: WindowSnapshot | null;
  loading: boolean;
  error: string | null;
  hours: number;
  timeField: 'updated' | 'published';
  prebuiltWindows: number[];
  mode: 'live' | 'static';
  isRunning: boolean;
  onHoursChange: (hrs: number) => void;
  onTimeFieldChange: (field: 'updated' | 'published') => void;
  onSelectRecord: (record: IntelRecord) => void;
  onRunPipeline: () => void;
}

export function ThreatFeedView({
  snapshot,
  loading,
  error,
  hours,
  timeField,
  prebuiltWindows,
  mode,
  isRunning,
  onHoursChange,
  onTimeFieldChange,
  onSelectRecord,
  onRunPipeline,
}: ThreatFeedViewProps) {
  const [typeTab, setTypeTab] = useState<'all' | 'cve' | 'article'>('all');
  const [query, setQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [onlyMerged, setOnlyMerged] = useState(false);

  const combined = useMemo<IntelRecord[]>(() => {
    if (!snapshot) return [];
    const list: IntelRecord[] = [];
    if (typeTab === 'all' || typeTab === 'cve') {
      list.push(...snapshot.cves);
    }
    if (typeTab === 'all' || typeTab === 'article') {
      list.push(...snapshot.articles);
    }
    return list
      .filter((item) => {
        if (onlyMerged && !item.wasDeduplicated && item.revision <= 1) return false;
        if (severityFilter !== 'ALL') {
          if (item.recordType === 'cve' && item.severity !== severityFilter) return false;
          if (item.recordType === 'article') return false;
        }
        if (query.trim()) {
          const q = query.trim().toLowerCase();
          const haystack =
            item.recordType === 'cve'
              ? `${item.cveId} ${item.title} ${item.summary} ${item.affectedVendors.join(' ')} ${item.affectedProducts.join(' ')}`.toLowerCase()
              : `${item.id} ${item.title} ${item.summary} ${item.category} ${item.threatActors.join(' ')} ${item.malwareFamilies.join(' ')}`.toLowerCase();
          if (!haystack.includes(q)) return false;
        }
        return true;
      })
      .sort((a, b) => Date.parse(b.lastUpdatedAt) - Date.parse(a.lastUpdatedAt));
  }, [snapshot, typeTab, query, severityFilter, onlyMerged]);

  const mergedOrUpdatedCount = useMemo(() => {
    if (!snapshot) return 0;
    return snapshot.cves.filter((c) => c.wasDeduplicated || c.revision > 1).length;
  }, [snapshot]);

  const exploitedCount = useMemo(() => {
    if (!snapshot) return 0;
    return snapshot.cves.filter((c) => c.activelyExploited || c.cisaKev).length;
  }, [snapshot]);

  return (
    <div className="space-y-6">
      {/* Compact metrics row */}
      <div className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-[#1D293B] bg-[#1D293B] lg:grid-cols-4">
        <div className="bg-[#0E1522] px-5 py-4">
          <div className="text-xs text-[#94A3B8]">CVEs in Last {hours}h</div>
          <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-[#F1F5F9]">
            {loading ? '—' : snapshot?.counts.cves ?? 0}
          </div>
        </div>
        <div className="bg-[#0E1522] px-5 py-4">
          <div className="text-xs text-[#94A3B8]">News Articles</div>
          <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-[#F1F5F9]">
            {loading ? '—' : snapshot?.counts.articles ?? 0}
          </div>
        </div>
        <div className="bg-[#0E1522] px-5 py-4">
          <div className="text-xs text-[#94A3B8]">Merged / Updated CVEs</div>
          <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-[#10B981]">
            {loading ? '—' : mergedOrUpdatedCount}
          </div>
        </div>
        <div className="bg-[#0E1522] px-5 py-4">
          <div className="text-xs text-[#94A3B8]">Exploited / KEV</div>
          <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-[#EF4444]">
            {loading ? '—' : exploitedCount}
          </div>
        </div>
      </div>

      {/* Filter toolbar */}
      <div className="flex flex-col gap-3 rounded-lg border border-[#1D293B] bg-[#0E1522] p-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-3">
          {/* Type segmented control */}
          <div className="flex items-center gap-1 rounded-md bg-[#070B12] p-1">
            {(
              [
                { id: 'all', label: 'All' },
                { id: 'cve', label: 'CVEs' },
                { id: 'article', label: 'News Articles' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setTypeTab(opt.id)}
                className={`whitespace-nowrap rounded px-3 py-1.5 text-xs font-medium transition-colors ${
                  typeTab === opt.id
                    ? 'bg-[#131C2E] text-[#F1F5F9]'
                    : 'text-[#94A3B8] hover:text-[#E2E8F0]'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {/* Prebuilt lookback window presets */}
          <div className="flex flex-wrap items-center gap-1 rounded-md bg-[#070B12] p-1">
            {prebuiltWindows.map((w) => (
              <button
                key={w}
                type="button"
                onClick={() => onHoursChange(w)}
                className={`whitespace-nowrap rounded px-2.5 py-1.5 font-mono text-xs tabular-nums transition-colors ${
                  hours === w
                    ? 'bg-[#06B6D4]/20 text-[#06B6D4]'
                    : 'text-[#94A3B8] hover:text-[#E2E8F0]'
                }`}
              >
                {w}h
              </button>
            ))}
          </div>

          {/* Timestamp basis toggle */}
          <button
            type="button"
            onClick={() => onTimeFieldChange(timeField === 'updated' ? 'published' : 'updated')}
            className="whitespace-nowrap rounded-md border border-[#1D293B] bg-[#070B12] px-3 py-1.5 text-xs text-[#CBD5E1] transition-colors hover:border-[#2A3A52]"
          >
            By: {timeField === 'updated' ? 'Last Updated' : 'Published'}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative flex-1 sm:w-56 sm:flex-none">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#64748B]" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search CVE, vendor, topic..."
              className="w-full rounded-md border border-[#1D293B] bg-[#070B12] py-1.5 pl-8 pr-3 text-xs text-[#E2E8F0] placeholder-[#64748B] focus:border-[#06B6D4] focus:outline-none"
            />
          </div>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter by severity"
            className="rounded-md border border-[#1D293B] bg-[#070B12] px-2.5 py-1.5 text-xs text-[#CBD5E1] focus:border-[#06B6D4] focus:outline-none"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          <button
            type="button"
            onClick={() => setOnlyMerged((v) => !v)}
            className={`whitespace-nowrap rounded-md border px-2.5 py-1.5 text-xs transition-colors ${
              onlyMerged
                ? 'border-[#06B6D4]/50 bg-[#06B6D4]/15 text-[#06B6D4]'
                : 'border-[#1D293B] bg-[#070B12] text-[#94A3B8] hover:text-[#E2E8F0]'
            }`}
          >
            Merged Only
          </button>
        </div>
      </div>

      {/* Error state */}
      {error && (
        <div className="rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-3 text-sm text-[#FCA5A5]">
          {error}
        </div>
      )}

      {/* Records table */}
      <div className="overflow-hidden rounded-lg border border-[#1D293B] bg-[#0E1522]">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-[#1D293B] bg-[#0B111C] text-xs font-medium text-[#94A3B8]">
                <th className="px-4 py-3">Identifier</th>
                <th className="px-4 py-3">Title &amp; Context</th>
                <th className="px-4 py-3">Classification</th>
                <th className="px-4 py-3 text-right">Sources</th>
                <th className="px-4 py-3 text-right">Updated</th>
                <th className="w-10 px-4 py-3" />
              </tr>
            </thead>
            <tbody>
              {loading ? (
                Array.from({ length: 5 }).map((_, idx) => (
                  <tr key={idx} className="border-b border-[#1D293B]/70">
                    <td className="px-4 py-3.5">
                      <div className="h-4 w-28 rounded bg-[#131C2E]" />
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="h-4 w-80 max-w-full rounded bg-[#131C2E]" />
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="h-4 w-20 rounded bg-[#131C2E]" />
                    </td>
                    <td className="px-4 py-3.5 text-right">
                      <div className="ml-auto h-4 w-8 rounded bg-[#131C2E]" />
                    </td>
                    <td className="px-4 py-3.5 text-right">
                      <div className="ml-auto h-4 w-16 rounded bg-[#131C2E]" />
                    </td>
                    <td className="px-4 py-3.5" />
                  </tr>
                ))
              ) : combined.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-6 py-14 text-center">
                    <div className="mx-auto max-w-md space-y-3">
                      <h3 className="font-display text-base font-semibold text-[#E2E8F0]">
                        No records in the last {hours} hours
                      </h3>
                      <p className="text-xs leading-relaxed text-[#94A3B8]">
                        {mode === 'live'
                          ? 'Run the Python RSS scraper and multi-agent extraction pipeline to fetch recent security advisories, deduplicate CVEs, and capture informational news.'
                          : 'No records matched this rolling window relative to your current time. Wait for the next scheduled GitHub Actions run or pick a wider lookback window.'}
                      </p>
                      {mode === 'live' && (
                        <button
                          type="button"
                          onClick={onRunPipeline}
                          disabled={isRunning}
                          className="mt-2 inline-flex items-center gap-2 rounded-md bg-[#06B6D4] px-4 py-2 text-xs font-semibold text-[#070B12] transition-colors hover:bg-[#22D3EE] disabled:opacity-50"
                        >
                          <RefreshCw className={`h-3.5 w-3.5 ${isRunning ? 'animate-spin' : ''}`} />
                          {isRunning ? 'Scan in Progress...' : 'Run First Scan'}
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ) : (
                combined.map((record) => {
                  const isCve = record.recordType === 'cve';
                  const cve = record as CveRecord;
                  const art = record as ArticleRecord;
                  const sevText = isCve ? cve.severity : art.category;
                  const sevClass =
                    isCve && cve.severity === 'CRITICAL'
                      ? 'text-[#EF4444]'
                      : isCve && cve.severity === 'HIGH'
                        ? 'text-[#F59E0B]'
                        : isCve && cve.severity === 'MEDIUM'
                          ? 'text-[#06B6D4]'
                          : 'text-[#94A3B8]';

                  return (
                    <tr
                      key={isCve ? cve.cveId : art.id}
                      onClick={() => onSelectRecord(record)}
                      className="cursor-pointer border-b border-[#1D293B]/60 transition-colors last:border-b-0 hover:bg-[#131C2E]"
                    >
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-xs font-medium text-[#06B6D4]">
                        {isCve ? cve.cveId : art.id}
                      </td>
                      <td className="max-w-md px-4 py-3">
                        <div className="truncate text-sm font-medium text-[#F1F5F9]">
                          {record.title}
                        </div>
                        <div className="mt-0.5 truncate text-xs text-[#94A3B8]">
                          {record.sources.map((s) => s.sourceName).join(' · ')}
                          {isCve && cve.revision > 1 && ` · Updated (rev ${cve.revision})`}
                          {isCve && cve.activelyExploited && ' · Actively exploited'}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-xs">
                        <span className={`font-medium capitalize ${sevClass}`}>{sevText}</span>
                        {isCve && typeof cve.cvssScore === 'number' && cve.cvssScore > 0 && (
                          <span className="ml-2 font-mono tabular-nums text-[#94A3B8]">
                            {cve.cvssScore.toFixed(1)}
                          </span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-xs tabular-nums text-[#CBD5E1]">
                        {record.sourceCount}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-xs tabular-nums text-[#94A3B8]">
                        {formatRelativeTime(
                          timeField === 'published' ? record.publishedAt : record.lastUpdatedAt
                        )}
                      </td>
                      <td className="px-4 py-3 text-right text-[#64748B]">
                        <ChevronRight className="inline h-4 w-4" />
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Subtle footer metadata line */}
      {snapshot && (
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[#64748B]">
          <span className="font-mono tabular-nums">
            Showing {combined.length} of {snapshot.counts.total} items · Window:{' '}
            {snapshot.windowStart.slice(0, 16).replace('T', ' ')} →{' '}
            {snapshot.windowEnd.slice(0, 16).replace('T', ' ')} UTC
          </span>
          <span>
            Mode: {mode === 'live' ? 'Live server time query' : 'Client-side GitHub Pages manifest query'}
          </span>
        </div>
      )}
    </div>
  );
}
