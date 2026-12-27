import { useEffect, useMemo, useState } from 'react';
import type {
  AppStatusResponse,
  AttemptEntry,
  RunLog,
  RunSummary,
} from '../../shared/types.ts';
import { fetchRunDetail, formatDuration } from '../lib/dataClient.ts';

interface DebugViewProps {
  status: AppStatusResponse | null;
  runs: RunSummary[];
  selectedRunId: string | null;
  onSelectRunId: (runId: string) => void;
}

export function DebugView({
  status,
  runs,
  selectedRunId,
  onSelectRunId,
}: DebugViewProps) {
  const [runLog, setRunLog] = useState<RunLog | null>(null);
  const [loading, setLoading] = useState(false);
  const [passFilter, setPassFilter] = useState<'all' | 'initial' | 'rerun'>('all');
  const [error, setError] = useState<string | null>(null);

  const activeRunId = selectedRunId || runs[0]?.runId || null;

  useEffect(() => {
    if (!activeRunId || status?.mode === 'static') {
      setRunLog(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    fetchRunDetail(activeRunId)
      .then((log) => {
        if (!cancelled) setRunLog(log);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Unable to load debug log.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeRunId, status?.mode]);

  const models = runLog?.configSnapshot.fallbackModels || status?.fallbackModels || [];
  const keySlots = runLog?.configSnapshot.keySlots || status?.keySlots || [];

  const filteredAttempts = useMemo(() => {
    if (!runLog) return [];
    if (passFilter === 'all') return runLog.attempts;
    return runLog.attempts.filter((a) => a.pass === passFilter);
  }, [runLog, passFilter]);

  const matrixCellStats = useMemo(() => {
    const map = new Map<
      string,
      { succeeded: number; failed: number; quota: number; skipped: number; rerunHits: number }
    >();
    const attempts = runLog?.attempts || [];
    for (const a of attempts) {
      const k = `${a.model}__${a.keySlot}`;
      const cur = map.get(k) || { succeeded: 0, failed: 0, quota: 0, skipped: 0, rerunHits: 0 };
      if (a.pass === 'rerun') cur.rerunHits += 1;
      if (a.status === 'succeeded') cur.succeeded += 1;
      else if (a.status === 'quota_exhausted') cur.quota += 1;
      else if (a.status === 'skipped_unconfigured') cur.skipped += 1;
      else cur.failed += 1;
      map.set(k, cur);
    }
    return map;
  }, [runLog]);

  const statusTone = (st: AttemptEntry['status']) => {
    if (st === 'succeeded') return 'text-[#10B981]';
    if (st === 'quota_exhausted' || st === 'rate_limited') return 'text-[#F59E0B]';
    if (st === 'skipped_unconfigured') return 'text-[#64748B]';
    return 'text-[#EF4444]';
  };

  return (
    <div className="space-y-6">
      {/* Header selector */}
      <div className="flex flex-col gap-3 rounded-lg border border-[#1D293B] bg-[#0E1522] p-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="font-display text-base font-semibold text-[#F1F5F9]">
            3×3 Model &amp; Key Fallback Matrix
          </h2>
          <p className="mt-0.5 text-xs text-[#94A3B8]">
            Order: {runLog?.configSnapshot.fallbackOrder || status?.fallbackOrder || 'key-first'} ·
            Final rerun on exhaustion:{' '}
            {(runLog?.configSnapshot.rerunOnExhaustion ?? status?.rerunOnExhaustion)
              ? 'Enabled (1 full pass)'
              : 'Disabled'}
          </p>
        </div>

        {runs.length > 0 && (
          <select
            value={activeRunId || ''}
            onChange={(e) => onSelectRunId(e.target.value)}
            aria-label="Select run trace"
            className="rounded-md border border-[#1D293B] bg-[#070B12] px-3 py-1.5 font-mono text-xs text-[#E2E8F0] focus:border-[#06B6D4] focus:outline-none"
          >
            {runs.map((r) => (
              <option key={r.runId} value={r.runId}>
                {r.runId} ({r.status})
              </option>
            ))}
          </select>
        )}
      </div>

      {/* 3x3 Matrix Grid */}
      <div className="overflow-x-auto rounded-lg border border-[#1D293B] bg-[#0E1522]">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-[#1D293B] bg-[#0B111C] text-[#94A3B8]">
              <th className="px-4 py-3 font-medium">Model Tier</th>
              {keySlots.map((ks) => (
                <th key={ks.slot} className="px-4 py-3 font-mono font-medium">
                  {ks.slot} ·{' '}
                  <span className={ks.configured ? 'text-[#10B981]' : 'text-[#64748B]'}>
                    {ks.configured ? 'Configured' : 'Not set'}
                  </span>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {models.map((model, mIdx) => (
              <tr key={model} className="border-b border-[#1D293B]/60 last:border-b-0">
                <td className="whitespace-nowrap px-4 py-3.5 font-mono font-medium text-[#E2E8F0]">
                  <span className="mr-2 text-[#64748B]">M{mIdx + 1}</span>
                  {model}
                </td>
                {keySlots.map((ks) => {
                  const stats = matrixCellStats.get(`${model}__${ks.slot}`);
                  const hasData = stats && stats.succeeded + stats.failed + stats.quota + stats.skipped > 0;
                  return (
                    <td key={`${model}-${ks.slot}`} className="px-4 py-3.5">
                      <div className="rounded-md border border-[#1D293B] bg-[#070B12] px-3 py-2 font-mono text-[11px] tabular-nums">
                        {!ks.configured ? (
                          <span className="text-[#64748B]">Key slot empty</span>
                        ) : !hasData ? (
                          <span className="text-[#94A3B8]">Standby</span>
                        ) : (
                          <div className="space-y-0.5">
                            <div className="flex items-center gap-2">
                              {stats.succeeded > 0 && (
                                <span className="text-[#10B981]">OK {stats.succeeded}</span>
                              )}
                              {stats.quota > 0 && (
                                <span className="text-[#F59E0B]">429 {stats.quota}</span>
                              )}
                              {stats.failed > 0 && (
                                <span className="text-[#EF4444]">ERR {stats.failed}</span>
                              )}
                              {stats.succeeded === 0 && stats.quota === 0 && stats.failed === 0 && (
                                <span className="text-[#64748B]">Idle</span>
                              )}
                            </div>
                            {stats.rerunHits > 0 && (
                              <div className="text-[#F59E0B]">Rerun hits: {stats.rerunHits}</div>
                            )}
                          </div>
                        )}
                      </div>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {error && (
        <div className="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-3 text-xs text-[#FCA5A5]">
          {error}
        </div>
      )}

      {loading && (
        <div className="rounded-lg border border-[#1D293B] bg-[#0E1522] p-6 text-xs text-[#94A3B8]">
          Loading debug trace...
        </div>
      )}

      {runLog && !loading && (
        <>
          {/* Per-feed Python scraper log */}
          <div className="overflow-hidden rounded-lg border border-[#1D293B] bg-[#0E1522]">
            <div className="border-b border-[#1D293B] px-4 py-3">
              <h3 className="font-display text-sm font-semibold text-[#F1F5F9]">
                Python RSS Scraper Output
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1D293B] bg-[#0B111C] text-[#94A3B8]">
                    <th className="px-4 py-2.5">Feed</th>
                    <th className="px-4 py-2.5">Status</th>
                    <th className="px-4 py-2.5 text-right">HTTP</th>
                    <th className="px-4 py-2.5 text-right">In Feed</th>
                    <th className="px-4 py-2.5 text-right">Matched</th>
                    <th className="px-4 py-2.5 text-right">Time</th>
                    <th className="px-4 py-2.5">Note</th>
                  </tr>
                </thead>
                <tbody>
                  {runLog.feedResults.map((f) => (
                    <tr key={f.feedId} className="border-b border-[#1D293B]/60 last:border-b-0">
                      <td className="px-4 py-2.5 font-medium text-[#E2E8F0]">{f.feedName}</td>
                      <td
                        className={`px-4 py-2.5 capitalize ${
                          f.status === 'ok'
                            ? 'text-[#10B981]'
                            : f.status === 'error'
                              ? 'text-[#EF4444]'
                              : 'text-[#64748B]'
                        }`}
                      >
                        {f.status}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono tabular-nums text-[#94A3B8]">
                        {f.httpCode ?? '—'}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono tabular-nums text-[#CBD5E1]">
                        {f.totalItemsInFeed}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono tabular-nums text-[#06B6D4]">
                        {f.matchedInWindow}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono tabular-nums text-[#94A3B8]">
                        {formatDuration(f.durationMs)}
                      </td>
                      <td className="max-w-xs truncate px-4 py-2.5 text-[#94A3B8]">
                        {f.error || '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Deduplication & existing-CVE updates */}
          {runLog.dedupActions.length > 0 && (
            <div className="overflow-hidden rounded-lg border border-[#1D293B] bg-[#0E1522]">
              <div className="border-b border-[#1D293B] px-4 py-3">
                <h3 className="font-display text-sm font-semibold text-[#F1F5F9]">
                  Deduplication &amp; In-Place Update Decisions
                </h3>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#1D293B] bg-[#0B111C] text-[#94A3B8]">
                      <th className="px-4 py-2.5">Record</th>
                      <th className="px-4 py-2.5">Action</th>
                      <th className="px-4 py-2.5 text-right">Sources</th>
                      <th className="px-4 py-2.5">Slot Used</th>
                      <th className="px-4 py-2.5">Note</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runLog.dedupActions.map((d, idx) => (
                      <tr key={`${d.id}-${idx}`} className="border-b border-[#1D293B]/60 last:border-b-0">
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[#06B6D4]">
                          {d.id}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 capitalize text-[#E2E8F0]">
                          {d.action.replace('_', ' ')}
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono tabular-nums text-[#CBD5E1]">
                          {d.sourcesCount}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[#94A3B8]">
                          {d.usedModel ? `${d.usedModel} / ${d.usedKeySlot}${d.usedRerun ? ' (rerun)' : ''}` : '—'}
                        </td>
                        <td className="px-4 py-2.5 text-[#94A3B8]">{d.note}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Raw attempt trace */}
          <div className="overflow-hidden rounded-lg border border-[#1D293B] bg-[#0E1522]">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1D293B] px-4 py-3">
              <h3 className="font-display text-sm font-semibold text-[#F1F5F9]">
                Per-Attempt Fallback Log ({filteredAttempts.length})
              </h3>
              <div className="flex items-center gap-1 rounded-md bg-[#070B12] p-1">
                {(['all', 'initial', 'rerun'] as const).map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => setPassFilter(p)}
                    className={`rounded px-2.5 py-1 text-xs capitalize transition-colors ${
                      passFilter === p
                        ? 'bg-[#131C2E] text-[#F1F5F9]'
                        : 'text-[#94A3B8] hover:text-[#E2E8F0]'
                    }`}
                  >
                    {p}
                  </button>
                ))}
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1D293B] bg-[#0B111C] text-[#94A3B8]">
                    <th className="px-4 py-2.5">Pass</th>
                    <th className="px-4 py-2.5">Agent</th>
                    <th className="px-4 py-2.5">Model / Key</th>
                    <th className="px-4 py-2.5">Outcome</th>
                    <th className="px-4 py-2.5 text-right">Time</th>
                    <th className="px-4 py-2.5">Error Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredAttempts.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-[#94A3B8]">
                        No attempts recorded for this filter.
                      </td>
                    </tr>
                  ) : (
                    filteredAttempts.map((a) => (
                      <tr key={a.id} className="border-b border-[#1D293B]/60 last:border-b-0">
                        <td className="whitespace-nowrap px-4 py-2.5 capitalize text-[#CBD5E1]">
                          {a.pass}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[#CBD5E1]">
                          {a.agent}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[#94A3B8]">
                          {a.model} · {a.keySlot}
                        </td>
                        <td className={`whitespace-nowrap px-4 py-2.5 font-medium ${statusTone(a.status)}`}>
                          {a.status.replace('_', ' ')}
                          {a.httpCode ? ` (${a.httpCode})` : ''}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono tabular-nums text-[#94A3B8]">
                          {formatDuration(a.durationMs)}
                        </td>
                        <td className="max-w-sm truncate px-4 py-2.5 font-mono text-[11px] text-[#94A3B8]">
                          {a.error || '—'}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* 30-day retention pruning summary */}
          {runLog.pruneSummary && (
            <div className="rounded-lg border border-[#1D293B] bg-[#0E1522] px-4 py-3 text-xs text-[#94A3B8]">
              <span className="font-medium text-[#E2E8F0]">Retention Pruning ({runLog.pruneSummary.retentionDays}d):</span>{' '}
              CVEs deleted {runLog.pruneSummary.cvesDeleted} · Articles deleted{' '}
              {runLog.pruneSummary.articlesDeleted} · Manifests cleaned{' '}
              {runLog.pruneSummary.manifestsDeleted} · Runs pruned {runLog.pruneSummary.runsDeleted}
            </div>
          )}
        </>
      )}
    </div>
  );
}
