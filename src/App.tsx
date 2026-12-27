import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Bug,
  Code2,
  History,
  Menu,
  RefreshCw,
  ShieldAlert,
  X,
} from 'lucide-react';
import type {
  AppStatusResponse,
  IntelRecord,
  PipelineJobState,
  RunSummary,
  WindowSnapshot,
} from '../shared/types.ts';
import { ApiExplorerView } from './components/ApiExplorerView.tsx';
import { DebugView } from './components/DebugView.tsx';
import { DetailDrawer } from './components/DetailDrawer.tsx';
import { RunsView } from './components/RunsView.tsx';
import { ThreatFeedView } from './components/ThreatFeedView.tsx';
import {
  cancelPipelineRun,
  fetchAppStatus,
  fetchIntelWindow,
  fetchPipelineJob,
  fetchRunSummaries,
  triggerPipelineRun,
} from './lib/dataClient.ts';

type ActiveTab = 'feed' | 'api' | 'runs' | 'debug';

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('feed');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [status, setStatus] = useState<AppStatusResponse | null>(null);
  const [hours, setHours] = useState<number>(24);
  const [timeField, setTimeField] = useState<'updated' | 'published'>('updated');

  const [snapshot, setSnapshot] = useState<WindowSnapshot | null>(null);
  const [loadingFeed, setLoadingFeed] = useState<boolean>(true);
  const [feedError, setFeedError] = useState<string | null>(null);

  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [loadingRuns, setLoadingRuns] = useState<boolean>(false);
  const [debugRunId, setDebugRunId] = useState<string | null>(null);

  const [selectedRecord, setSelectedRecord] = useState<IntelRecord | null>(null);
  const [job, setJob] = useState<PipelineJobState | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [elapsedSeconds, setElapsedSeconds] = useState<number>(0);

  const mode = status?.mode ?? 'live';

  const loadFeed = useCallback(
    async (targetHours: number, targetMode: 'live' | 'static', field: 'updated' | 'published') => {
      setLoadingFeed(true);
      setFeedError(null);
      try {
        const data = await fetchIntelWindow(targetHours, targetMode, field);
        setSnapshot(data);
      } catch (err) {
        setFeedError(err instanceof Error ? err.message : 'Unable to load threat feed.');
      } finally {
        setLoadingFeed(false);
      }
    },
    []
  );

  const loadRuns = useCallback(async (targetMode: 'live' | 'static') => {
    setLoadingRuns(true);
    try {
      const list = await fetchRunSummaries(targetMode);
      setRuns(list);
    } catch {
      setRuns([]);
    } finally {
      setLoadingRuns(false);
    }
  }, []);

  useEffect(() => {
    let mounted = true;
    fetchAppStatus().then((st) => {
      if (!mounted) return;
      setStatus(st);
      setHours(st.defaultHours);
      setJob(st.activeJob);
      void loadFeed(st.defaultHours, st.mode, 'updated');
      void loadRuns(st.mode);
    });
    return () => {
      mounted = false;
    };
  }, [loadFeed, loadRuns]);

  // Reload feed when hours or timestamp field changes after status initializes
  const handleHoursChange = (nextHours: number) => {
    const clamped = Math.max(0.5, Math.min(nextHours, 720));
    setHours(clamped);
    if (status) {
      void loadFeed(clamped, status.mode, timeField);
    }
  };

  const handleTimeFieldChange = (nextField: 'updated' | 'published') => {
    setTimeField(nextField);
    if (status) {
      void loadFeed(hours, status.mode, nextField);
    }
  };

  // Poll active live pipeline job until complete
  useEffect(() => {
    if (!job?.running || mode !== 'live') return;
    const timer = window.setInterval(async () => {
      try {
        const latestJob = await fetchPipelineJob();
        setJob(latestJob);
        if (!latestJob.running) {
          const st = await fetchAppStatus();
          setStatus(st);
          await Promise.all([loadFeed(hours, st.mode, timeField), loadRuns(st.mode)]);
        }
      } catch {
        // Keep polling on brief network hiccup
      }
    }, 1500);
    return () => window.clearInterval(timer);
  }, [job?.running, mode, hours, timeField, loadFeed, loadRuns]);

  // Track elapsed runtime during active scan
  useEffect(() => {
    if (!job?.running || !job.startedAt) {
      setElapsedSeconds(0);
      return;
    }
    const startMs = Date.parse(job.startedAt);
    const update = () => setElapsedSeconds(Math.max(0, Math.floor((Date.now() - startMs) / 1000)));
    update();
    const t = window.setInterval(update, 1000);
    return () => window.clearInterval(t);
  }, [job?.running, job?.startedAt]);

  const handleRunPipeline = async () => {
    if (mode !== 'live') return;
    setActionError(null);
    try {
      const started = await triggerPipelineRun(hours);
      setJob(started);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Unable to start pipeline.');
    }
  };

  const handleCancelPipeline = async () => {
    try {
      const updated = await cancelPipelineRun();
      setJob(updated);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Unable to cancel pipeline.');
    }
  };

  const navItems: Array<{ id: ActiveTab; label: string; icon: typeof ShieldAlert }> = [
    { id: 'feed', label: 'Threat Feed', icon: ShieldAlert },
    { id: 'api', label: 'API & Windows', icon: Code2 },
    { id: 'runs', label: 'Runs', icon: History },
    { id: 'debug', label: 'Debug', icon: Bug },
  ];

  const pageMeta: Record<ActiveTab, { title: string; subtitle: string }> = {
    feed: {
      title: 'Threat Feed',
      subtitle: 'Deduplicated CVEs and informational security news articles',
    },
    api: {
      title: 'API & Windows',
      subtitle: 'Time-window JSON endpoints and GitHub Pages snapshots',
    },
    runs: {
      title: 'Runs',
      subtitle: 'Cron and manual execution summaries',
    },
    debug: {
      title: 'Debug',
      subtitle: '3×3 fallback matrix, final rerun status, scraper logs, and retention pruning',
    },
  };

  return (
    <div className="flex min-h-screen bg-[#070B12] text-[#E2E8F0]">
      {/* Desktop Sidebar */}
      <aside className="hidden w-60 shrink-0 flex-col border-r border-[#1D293B] bg-[#0B111C] lg:flex">
        <div className="flex h-16 items-center gap-2.5 border-b border-[#1D293B] px-5">
          <Activity className="h-5 w-5 text-[#06B6D4]" />
          <span className="whitespace-nowrap font-display text-base font-bold tracking-tight text-[#F1F5F9]">
            ThreatPulse RSS
          </span>
        </div>

        <nav className="flex-1 space-y-1 p-3">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`flex w-full items-center gap-2.5 whitespace-nowrap rounded-md px-3 py-2 text-left text-sm font-medium transition-colors ${
                  active
                    ? 'bg-[#06B6D4]/15 text-[#06B6D4]'
                    : 'text-[#94A3B8] hover:bg-[#131C2E] hover:text-[#E2E8F0]'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-[#1D293B] px-5 py-4 text-xs text-[#64748B]">
          <div className="font-mono tabular-nums text-[#94A3B8]">
            {status?.totals.cves ?? 0} CVEs · {status?.totals.articles ?? 0} News
          </div>
          <div className="mt-1">
            {status?.retentionDays ?? 30}-day rolling retention
          </div>
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div className="absolute inset-0 bg-black/60" onClick={() => setMobileNavOpen(false)} />
          <aside className="relative z-10 flex w-64 flex-col border-r border-[#1D293B] bg-[#0B111C]">
            <div className="flex h-16 items-center justify-between border-b border-[#1D293B] px-5">
              <span className="font-display text-base font-bold text-[#F1F5F9]">
                ThreatPulse RSS
              </span>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                aria-label="Close navigation"
                className="rounded p-1.5 text-[#94A3B8] hover:bg-[#131C2E]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <nav className="space-y-1 p-3">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveTab(item.id);
                      setMobileNavOpen(false);
                    }}
                    className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2.5 text-sm font-medium transition-colors ${
                      active
                        ? 'bg-[#06B6D4]/15 text-[#06B6D4]'
                        : 'text-[#94A3B8] hover:bg-[#131C2E] hover:text-[#E2E8F0]'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    {item.label}
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Bar */}
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-[#1D293B] bg-[#070B12]/95 px-4 backdrop-blur sm:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="rounded-md p-2 text-[#94A3B8] hover:bg-[#131C2E] hover:text-[#F1F5F9] lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="min-w-0 truncate">
              <span className="font-display text-base font-semibold text-[#F1F5F9]">
                {pageMeta[activeTab].title}
              </span>
              <span className="ml-3 hidden text-xs text-[#64748B] md:inline">
                {pageMeta[activeTab].subtitle}
              </span>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-3">
            <label className="hidden items-center gap-2 text-xs text-[#94A3B8] sm:flex">
              <span className="whitespace-nowrap">Hours (X)</span>
              <input
                type="number"
                min={0.5}
                max={720}
                step={0.5}
                value={hours}
                onChange={(e) => handleHoursChange(Number(e.target.value) || 24)}
                className="w-16 rounded-md border border-[#1D293B] bg-[#0E1522] px-2 py-1.5 text-center font-mono text-xs tabular-nums text-[#E2E8F0] focus:border-[#06B6D4] focus:outline-none"
              />
            </label>

            {mode === 'live' && (
              <button
                type="button"
                onClick={() => void handleRunPipeline()}
                disabled={Boolean(job?.running)}
                className="inline-flex items-center gap-2 whitespace-nowrap rounded-md bg-[#06B6D4] px-4 py-2 text-xs font-semibold text-[#070B12] transition-colors hover:bg-[#22D3EE] disabled:opacity-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${job?.running ? 'animate-spin' : ''}`} />
                {job?.running ? 'Scanning...' : 'Run Pipeline'}
              </button>
            )}
          </div>
        </header>

        {/* Active job progress banner */}
        {job && (job.running || job.phase === 'failed') && (
          <div
            className={`border-b px-4 py-2.5 text-xs sm:px-6 ${
              job.phase === 'failed'
                ? 'border-[#EF4444]/40 bg-[#EF4444]/10 text-[#FCA5A5]'
                : 'border-[#06B6D4]/30 bg-[#06B6D4]/10 text-[#67E8F9]'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="min-w-0 truncate">{job.message}</span>
              <div className="flex shrink-0 items-center gap-3">
                {job.running && (
                  <>
                    <span className="font-mono tabular-nums">
                      {elapsedSeconds}s · {job.progress}%
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleCancelPipeline()}
                      className="rounded border border-[#67E8F9]/40 px-2 py-0.5 text-[11px] font-medium hover:bg-[#06B6D4]/20"
                    >
                      Cancel
                    </button>
                  </>
                )}
                {job.phase === 'failed' && job.runId && (
                  <button
                    type="button"
                    onClick={() => {
                      setDebugRunId(job.runId);
                      setActiveTab('debug');
                    }}
                    className="underline hover:text-white"
                  >
                    Open Debug Trace
                  </button>
                )}
              </div>
            </div>
          </div>
        )}

        {actionError && (
          <div className="border-b border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-2.5 text-xs text-[#FCA5A5] sm:px-6">
            {actionError}
          </div>
        )}

        {/* Main Viewport */}
        <main className="mx-auto w-full max-w-[1360px] flex-1 p-4 sm:p-6">
          {activeTab === 'feed' && (
            <ThreatFeedView
              snapshot={snapshot}
              loading={loadingFeed}
              error={feedError}
              hours={hours}
              timeField={timeField}
              prebuiltWindows={status?.prebuiltWindows ?? [1, 3, 6, 12, 24, 72, 168]}
              mode={mode}
              isRunning={Boolean(job?.running)}
              onHoursChange={handleHoursChange}
              onTimeFieldChange={handleTimeFieldChange}
              onSelectRecord={setSelectedRecord}
              onRunPipeline={() => void handleRunPipeline()}
            />
          )}

          {activeTab === 'api' && (
            <ApiExplorerView
              mode={mode}
              prebuiltWindows={status?.prebuiltWindows ?? [1, 3, 6, 12, 24, 72, 168]}
              defaultHours={status?.defaultHours ?? 24}
              retentionDays={status?.retentionDays ?? 30}
            />
          )}

          {activeTab === 'runs' && (
            <RunsView
              runs={runs}
              loading={loadingRuns}
              mode={mode}
              onInspectDebug={(id) => {
                setDebugRunId(id);
                setActiveTab('debug');
              }}
            />
          )}

          {activeTab === 'debug' && (
            <DebugView
              status={status}
              runs={runs}
              selectedRunId={debugRunId}
              onSelectRunId={setDebugRunId}
            />
          )}
        </main>
      </div>

      {/* Record detail drawer */}
      <DetailDrawer record={selectedRecord} onClose={() => setSelectedRecord(null)} />
    </div>
  );
}
