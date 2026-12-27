import type {
  AppStatusResponse,
  ArticleRecord,
  CveRecord,
  DailyManifest,
  PipelineJobState,
  RunLog,
  RunSummary,
  WindowSnapshot,
} from '../../shared/types.ts';

function normalizeBase(pathStr: string): string {
  const base = import.meta.env.BASE_URL || '/';
  const cleanBase = base.endsWith('/') ? base.slice(0, -1) : base;
  const cleanPath = pathStr.startsWith('/') ? pathStr : `/${pathStr}`;
  return `${cleanBase}${cleanPath}`;
}

export function isSafeHttpUrl(url: string | undefined): boolean {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function formatRelativeTime(iso: string | undefined): string {
  if (!iso) return '—';
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return '—';
  const diffSec = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.round(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.round(diffMin / 60);
  if (diffHr < 48) return `${diffHr}h ago`;
  const diffDay = Math.round(diffHr / 24);
  return `${diffDay}d ago`;
}

export function formatUtcShort(iso: string | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return `${d.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

export function formatDuration(ms: number | undefined): string {
  if (!ms || ms <= 0) return '0ms';
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

export async function fetchAppStatus(): Promise<AppStatusResponse> {
  try {
    const res = await fetch('/api/status', { headers: { Accept: 'application/json' } });
    if (res.ok) {
      const contentType = res.headers.get('content-type') || '';
      if (contentType.includes('application/json')) {
        return (await res.json()) as AppStatusResponse;
      }
    }
  } catch {
    // Fall back to static GitHub Pages mode below
  }

  // Static mode (GitHub Pages): read data/index/latest.json
  const latestRes = await fetch(normalizeBase('/data/index/latest.json')).catch(() => null);
  const latest = latestRes && latestRes.ok ? await latestRes.json() : null;

  return {
    mode: 'static',
    defaultHours: 24,
    retentionDays: latest?.retentionDays ?? 30,
    prebuiltWindows: [1, 3, 6, 12, 24, 72, 168],
    fallbackModels: ['gemini-3.5-flash-lite', 'gemini-helium', 'gemini-4-hydrogen'],
    keySlots: [
      { slot: 'KEY_1', configured: false },
      { slot: 'KEY_2', configured: false },
      { slot: 'KEY_3', configured: false },
    ],
    fallbackOrder: 'key-first',
    rerunOnExhaustion: true,
    feeds: [],
    pythonAvailable: false,
    lastRun: null,
    activeJob: null,
    totals: {
      cves: latest?.counts?.cves ?? 0,
      articles: latest?.counts?.articles ?? 0,
      runs: 0,
    },
  };
}

export async function fetchIntelWindow(
  hours: number,
  mode: 'live' | 'static',
  timeField: 'updated' | 'published' = 'updated'
): Promise<WindowSnapshot> {
  if (mode === 'live') {
    const res = await fetch(
      `/api/intel?hours=${encodeURIComponent(String(hours))}&timeField=${encodeURIComponent(timeField)}`
    );
    if (!res.ok) {
      throw new Error(`API returned HTTP ${res.status}`);
    }
    return (await res.json()) as WindowSnapshot;
  }

  // Static GitHub Pages exact wall-clock filtering via daily manifests
  const now = new Date();
  const windowStartMs = now.getTime() - hours * 3600 * 1000;
  const daysNeeded = Math.ceil(hours / 24) + 1;
  const seen = new Set<string>();
  const cves: CveRecord[] = [];
  const articles: ArticleRecord[] = [];

  for (let i = 0; i <= daysNeeded; i += 1) {
    const d = new Date(now.getTime() - i * 86400 * 1000);
    const key = d.toISOString().slice(0, 10);
    const manifestRes = await fetch(normalizeBase(`/data/index/by-day/${key}.json`)).catch(() => null);
    if (!manifestRes || !manifestRes.ok) continue;
    const manifest = (await manifestRes.json()) as DailyManifest;

    await Promise.all(
      manifest.entries.map(async (entry) => {
        if (!entry.path || seen.has(entry.path)) return;
        seen.add(entry.path);
        const recTs = Date.parse(
          timeField === 'published' ? entry.publishedAt : entry.lastUpdatedAt || entry.publishedAt
        );
        if (!Number.isFinite(recTs) || recTs < windowStartMs) return;

        const fileRes = await fetch(normalizeBase(`/${entry.path}`)).catch(() => null);
        if (!fileRes || !fileRes.ok) return;
        const record = await fileRes.json();
        if (entry.recordType === 'cve') {
          cves.push(record as CveRecord);
        } else {
          articles.push(record as ArticleRecord);
        }
      })
    );
  }

  cves.sort((a, b) => Date.parse(b.lastUpdatedAt) - Date.parse(a.lastUpdatedAt));
  articles.sort((a, b) => Date.parse(b.lastUpdatedAt) - Date.parse(a.lastUpdatedAt));

  return {
    windowHours: hours,
    timeField,
    generatedAt: now.toISOString(),
    windowStart: new Date(windowStartMs).toISOString(),
    windowEnd: now.toISOString(),
    counts: { total: cves.length + articles.length, cves: cves.length, articles: articles.length },
    cves,
    articles,
  };
}

export async function fetchPrebuiltSnapshot(hours: number, mode: 'live' | 'static'): Promise<WindowSnapshot> {
  const url = mode === 'live' ? `/api/windows/${hours}` : normalizeBase(`/data/windows/${hours}h.json`);
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`Snapshot ${hours}h returned HTTP ${res.status}`);
  }
  return (await res.json()) as WindowSnapshot;
}

export async function fetchRunSummaries(mode: 'live' | 'static'): Promise<RunSummary[]> {
  if (mode === 'static') {
    return [];
  }
  const res = await fetch('/api/runs');
  if (!res.ok) {
    throw new Error(`Runs endpoint returned HTTP ${res.status}`);
  }
  const data = (await res.json()) as { runs: RunSummary[] };
  return data.runs || [];
}

export async function fetchRunDetail(runId: string): Promise<RunLog> {
  const res = await fetch(`/api/runs/${encodeURIComponent(runId)}`);
  if (!res.ok) {
    throw new Error(`Run ${runId} returned HTTP ${res.status}`);
  }
  return (await res.json()) as RunLog;
}

export async function triggerPipelineRun(hours: number): Promise<PipelineJobState> {
  const res = await fetch(`/api/pipeline/run?hours=${encodeURIComponent(String(hours))}`, {
    method: 'POST',
  });
  const body = await res.json();
  if (!res.ok) {
    throw new Error(body?.error || `Failed to start run (HTTP ${res.status})`);
  }
  return body as PipelineJobState;
}

export async function fetchPipelineJob(): Promise<PipelineJobState> {
  const res = await fetch('/api/pipeline/job');
  if (!res.ok) {
    throw new Error(`Job endpoint returned HTTP ${res.status}`);
  }
  return (await res.json()) as PipelineJobState;
}

export async function cancelPipelineRun(): Promise<PipelineJobState> {
  const res = await fetch('/api/pipeline/cancel', { method: 'POST' });
  if (!res.ok) {
    throw new Error(`Cancel endpoint returned HTTP ${res.status}`);
  }
  return (await res.json()) as PipelineJobState;
}
