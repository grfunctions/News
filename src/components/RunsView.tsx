import { ArrowUpRight } from 'lucide-react';
import type { RunSummary } from '../../shared/types.ts';
import { formatDuration, formatUtcShort } from '../lib/dataClient.ts';

interface RunsViewProps {
  runs: RunSummary[];
  loading: boolean;
  mode: 'live' | 'static';
  onInspectDebug: (runId: string) => void;
}

export function RunsView({ runs, loading, mode, onInspectDebug }: RunsViewProps) {
  return (
    <div className="space-y-4">
      <div className="overflow-hidden rounded-lg border border-[#1D293B] bg-[#0E1522]">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-[#1D293B] bg-[#0B111C] text-xs font-medium text-[#94A3B8]">
                <th className="px-4 py-3">Run ID</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3 text-right">Window</th>
                <th className="px-4 py-3 text-right">Scanned</th>
                <th className="px-4 py-3 text-right">CVEs (+ / ~ )</th>
                <th className="px-4 py-3 text-right">News</th>
                <th className="px-4 py-3 text-right">Pruned</th>
                <th className="px-4 py-3 text-right">Duration</th>
                <th className="px-4 py-3 text-right">Trace</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                Array.from({ length: 4 }).map((_, idx) => (
                  <tr key={idx} className="border-b border-[#1D293B]/60">
                    <td colSpan={9} className="px-4 py-4">
                      <div className="h-4 w-full rounded bg-[#131C2E]" />
                    </td>
                  </tr>
                ))
              ) : runs.length === 0 ? (
                <tr>
                  <td colSpan={9} className="px-6 py-12 text-center text-xs text-[#94A3B8]">
                    {mode === 'static'
                      ? 'Run history traces are served in live mode or stored inside data/runs/YYYY/MM/ in your GitHub repository.'
                      : 'No pipeline runs recorded yet. Trigger a scan from the top bar to populate run history.'}
                  </td>
                </tr>
              ) : (
                runs.map((run) => {
                  const statusColor =
                    run.status === 'succeeded'
                      ? 'text-[#10B981]'
                      : run.status === 'partial'
                        ? 'text-[#F59E0B]'
                        : 'text-[#EF4444]';
                  return (
                    <tr
                      key={run.runId}
                      className="border-b border-[#1D293B]/60 transition-colors last:border-b-0 hover:bg-[#131C2E]"
                    >
                      <td className="whitespace-nowrap px-4 py-3">
                        <div className="font-mono text-xs font-medium text-[#E2E8F0]">
                          {run.runId}
                        </div>
                        <div className="text-[11px] text-[#64748B]">
                          {formatUtcShort(run.startedAt)} · {run.trigger}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-xs">
                        <span className={`font-medium capitalize ${statusColor}`}>
                          {run.status}
                        </span>
                        {run.counts.rerunTriggered && (
                          <span className="ml-2 text-[#F59E0B]">· Rerun used</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-xs tabular-nums text-[#CBD5E1]">
                        {run.hoursWindow}h
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-xs tabular-nums text-[#CBD5E1]">
                        {run.counts.articlesScanned}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-xs tabular-nums text-[#CBD5E1]">
                        +{run.counts.cvesCreated} / ~{run.counts.cvesUpdated}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-xs tabular-nums text-[#CBD5E1]">
                        {run.counts.articlesSaved}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-xs tabular-nums text-[#94A3B8]">
                        {run.counts.filesPruned}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-xs tabular-nums text-[#94A3B8]">
                        {formatDuration(run.durationMs)}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={() => onInspectDebug(run.runId)}
                          className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs text-[#06B6D4] transition-colors hover:bg-[#06B6D4]/15"
                        >
                          Debug
                          <ArrowUpRight className="h-3.5 w-3.5" />
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
