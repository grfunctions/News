import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  ArticleRecord,
  CveRecord,
  DailyManifest,
  ManifestEntry,
  PruneSummary,
  RunLog,
  RunSummary,
  WindowSnapshot,
} from '../shared/types.ts';
import { DATA_DIR, ROOT_DIR, type PipelineConfig } from './config.ts';

const CVE_ID_REGEX = /^CVE-\d{4}-\d{4,7}$/i;
const SAFE_RUN_ID_REGEX = /^\d{4}-\d{2}-\d{2}T\d{4}Z$/;

export function ensureWithinDir(baseDir: string, candidate: string): string {
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(candidate);
  if (!resolvedTarget.startsWith(resolvedBase + path.sep) && resolvedTarget !== resolvedBase) {
    throw new Error('Path escapes allowed storage directory.');
  }
  return resolvedTarget;
}

export function atomicWriteJson(filePath: string, payload: unknown): void {
  const safePath = ensureWithinDir(DATA_DIR, filePath);
  fs.mkdirSync(path.dirname(safePath), { recursive: true });
  const tmpPath = `${safePath}.tmp`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, 'utf-8');
  fs.renameSync(tmpPath, safePath);
}

export function readJsonSafe<T>(filePath: string): T | null {
  const safePath = ensureWithinDir(DATA_DIR, filePath);
  if (!fs.existsSync(safePath)) {
    return null;
  }
  const raw = fs.readFileSync(safePath, 'utf-8');
  return JSON.parse(raw) as T;
}

export function slugify(text: string, maxLen = 24): string {
  return (
    text
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, maxLen)
      .replace(/-+$/g, '') || 'item'
  );
}

export function shortUrlHash(url: string): string {
  return crypto.createHash('sha256').update(url.trim().toLowerCase()).digest('hex').slice(0, 10);
}

export function getCveRelPath(cveId: string): string {
  const normalized = cveId.trim().toUpperCase();
  const year = CVE_ID_REGEX.test(normalized) ? normalized.split('-')[1] : String(new Date().getUTCFullYear());
  return `data/cves/${year}/${normalized}.json`;
}

export function getArticleRelPath(publishedAt: string, sourceId: string, url: string): string {
  const dt = new Date(publishedAt);
  const validDt = Number.isNaN(dt.getTime()) ? new Date() : dt;
  const yyyy = String(validDt.getUTCFullYear());
  const mm = String(validDt.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(validDt.getUTCDate()).padStart(2, '0');
  return `data/articles/${yyyy}/${mm}/${yyyy}-${mm}-${dd}--${slugify(sourceId)}--${shortUrlHash(url)}.json`;
}

export function getRunRelPath(runId: string): string {
  const yyyy = runId.slice(0, 4);
  const mm = runId.slice(5, 7);
  return `data/runs/${yyyy}/${mm}/${runId}.json`;
}

function listJsonFiles(dirPath: string): string[] {
  if (!fs.existsSync(dirPath)) {
    return [];
  }
  const results: string[] = [];
  const stack = [dirPath];
  while (stack.length > 0) {
    const current = stack.pop()!;
    const entries = fs.readdirSync(current, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (entry.isFile() && entry.name.endsWith('.json')) {
        results.push(full);
      }
    }
  }
  return results.sort();
}

function removeEmptyDirs(rootPath: string): void {
  if (!fs.existsSync(rootPath)) {
    return;
  }
  const entries = fs.readdirSync(rootPath, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isDirectory()) {
      removeEmptyDirs(path.join(rootPath, entry.name));
    }
  }
  if (rootPath !== DATA_DIR && fs.readdirSync(rootPath).length === 0) {
    fs.rmdirSync(rootPath);
  }
}

function parseIsoMs(iso: string | undefined): number {
  if (!iso) return 0;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? ms : 0;
}

function toManifestEntry(record: CveRecord | ArticleRecord): ManifestEntry {
  if (record.recordType === 'cve') {
    return {
      id: record.cveId,
      recordType: 'cve',
      title: record.title,
      severity: record.severity,
      cvssScore: record.cvssScore,
      activelyExploited: record.activelyExploited,
      cisaKev: record.cisaKev,
      sourceNames: record.sources.map((s) => s.sourceName),
      sourceCount: record.sources.length,
      revision: record.revision,
      publishedAt: record.publishedAt,
      lastUpdatedAt: record.lastUpdatedAt,
      path: record.path,
    };
  }
  return {
    id: record.id,
    recordType: 'article',
    title: record.title,
    category: record.category,
    sourceNames: record.sources.map((s) => s.sourceName),
    sourceCount: record.sources.length,
    revision: record.revision,
    publishedAt: record.publishedAt,
    lastUpdatedAt: record.lastUpdatedAt,
    path: record.path,
  };
}

export function rebuildIndexesAndPrune(config: PipelineConfig, now = new Date()): PruneSummary {
  const cutoffMs = now.getTime() - config.retentionDays * 24 * 60 * 60 * 1000;
  const nowIso = now.toISOString();

  fs.mkdirSync(path.join(DATA_DIR, 'cves'), { recursive: true });
  fs.mkdirSync(path.join(DATA_DIR, 'articles'), { recursive: true });
  fs.mkdirSync(path.join(DATA_DIR, 'index', 'by-day'), { recursive: true });
  fs.mkdirSync(path.join(DATA_DIR, 'windows'), { recursive: true });
  fs.mkdirSync(path.join(DATA_DIR, 'runs'), { recursive: true });

  let cvesDeleted = 0;
  let articlesDeleted = 0;
  let manifestsDeleted = 0;
  let runsDeleted = 0;

  const activeCves: CveRecord[] = [];
  for (const file of listJsonFiles(path.join(DATA_DIR, 'cves'))) {
    const rec = readJsonSafe<CveRecord>(file);
    if (!rec) continue;
    const stamp = parseIsoMs(rec.lastUpdatedAt || rec.publishedAt);
    if (stamp > 0 && stamp < cutoffMs) {
      fs.unlinkSync(file);
      cvesDeleted += 1;
    } else {
      activeCves.push(rec);
    }
  }

  const activeArticles: ArticleRecord[] = [];
  for (const file of listJsonFiles(path.join(DATA_DIR, 'articles'))) {
    const rec = readJsonSafe<ArticleRecord>(file);
    if (!rec) continue;
    const stamp = parseIsoMs(rec.lastUpdatedAt || rec.publishedAt);
    if (stamp > 0 && stamp < cutoffMs) {
      fs.unlinkSync(file);
      articlesDeleted += 1;
    } else {
      activeArticles.push(rec);
    }
  }

  for (const file of listJsonFiles(path.join(DATA_DIR, 'runs'))) {
    const run = readJsonSafe<RunLog>(file);
    if (!run) continue;
    const stamp = parseIsoMs(run.finishedAt || run.startedAt);
    if (stamp > 0 && stamp < cutoffMs) {
      fs.unlinkSync(file);
      runsDeleted += 1;
    }
  }

  const dayBuckets = new Map<string, ManifestEntry[]>();
  const cveLookup: Record<string, { path: string; lastUpdatedAt: string; sourceCount: number }> = {};
  const latestEntries: ManifestEntry[] = [];

  for (const cve of activeCves) {
    const entry = toManifestEntry(cve);
    latestEntries.push(entry);
    cveLookup[cve.cveId] = {
      path: cve.path,
      lastUpdatedAt: cve.lastUpdatedAt,
      sourceCount: cve.sourceCount,
    };
    const dayKey = new Date(parseIsoMs(cve.lastUpdatedAt || cve.publishedAt) || now.getTime()).toISOString().slice(0, 10);
    const list = dayBuckets.get(dayKey) || [];
    list.push(entry);
    dayBuckets.set(dayKey, list);
  }

  for (const art of activeArticles) {
    const entry = toManifestEntry(art);
    latestEntries.push(entry);
    const dayKey = new Date(parseIsoMs(art.lastUpdatedAt || art.publishedAt) || now.getTime()).toISOString().slice(0, 10);
    const list = dayBuckets.get(dayKey) || [];
    list.push(entry);
    dayBuckets.set(dayKey, list);
  }

  const byDayDir = path.join(DATA_DIR, 'index', 'by-day');
  for (const file of listJsonFiles(byDayDir)) {
    const stem = path.basename(file, '.json');
    if (!dayBuckets.has(stem)) {
      fs.unlinkSync(file);
      manifestsDeleted += 1;
    }
  }

  for (const [dayKey, entries] of dayBuckets.entries()) {
    entries.sort((a, b) => parseIsoMs(b.lastUpdatedAt) - parseIsoMs(a.lastUpdatedAt));
    const manifest: DailyManifest = {
      date: dayKey,
      generatedAt: nowIso,
      entries,
    };
    atomicWriteJson(path.join(byDayDir, `${dayKey}.json`), manifest);
  }

  latestEntries.sort((a, b) => parseIsoMs(b.lastUpdatedAt) - parseIsoMs(a.lastUpdatedAt));
  atomicWriteJson(path.join(DATA_DIR, 'index', 'cve-lookup.json'), cveLookup);
  atomicWriteJson(path.join(DATA_DIR, 'index', 'latest.json'), {
    generatedAt: nowIso,
    retentionDays: config.retentionDays,
    counts: {
      total: latestEntries.length,
      cves: activeCves.length,
      articles: activeArticles.length,
    },
    days: Array.from(dayBuckets.keys()).sort().reverse(),
    entries: latestEntries,
  });

  // Prebuild static window snapshots: 3h, 6h, 12h, 24h, 72h, 168h
  for (const hrs of config.prebuiltWindows) {
    const windowStartMs = now.getTime() - hrs * 60 * 60 * 1000;
    const winCves = activeCves
      .filter((r) => parseIsoMs(r.lastUpdatedAt || r.publishedAt) >= windowStartMs)
      .sort((a, b) => parseIsoMs(b.lastUpdatedAt) - parseIsoMs(a.lastUpdatedAt));
    const winArts = activeArticles
      .filter((r) => parseIsoMs(r.lastUpdatedAt || r.publishedAt) >= windowStartMs)
      .sort((a, b) => parseIsoMs(b.lastUpdatedAt) - parseIsoMs(a.lastUpdatedAt));

    const snapshot: WindowSnapshot = {
      windowHours: hrs,
      timeField: 'updated',
      generatedAt: nowIso,
      windowStart: new Date(windowStartMs).toISOString(),
      windowEnd: nowIso,
      counts: {
        total: winCves.length + winArts.length,
        cves: winCves.length,
        articles: winArts.length,
      },
      cves: winCves,
      articles: winArts,
    };
    atomicWriteJson(path.join(DATA_DIR, 'windows', `${hrs}h.json`), snapshot);
  }

  removeEmptyDirs(path.join(DATA_DIR, 'cves'));
  removeEmptyDirs(path.join(DATA_DIR, 'articles'));
  removeEmptyDirs(path.join(DATA_DIR, 'runs'));

  return {
    retentionDays: config.retentionDays,
    cutoffIso: new Date(cutoffMs).toISOString(),
    cvesDeleted,
    articlesDeleted,
    manifestsDeleted,
    runsDeleted,
  };
}

export function queryIntelWindow(
  hours: number,
  timeField: 'updated' | 'published' = 'updated',
  now = new Date()
): WindowSnapshot {
  const windowStartMs = now.getTime() - hours * 60 * 60 * 1000;
  const daysNeeded = Math.ceil(hours / 24) + 1;

  const seenPaths = new Set<string>();
  const cves: CveRecord[] = [];
  const articles: ArticleRecord[] = [];

  // Read only the daily manifests overlapping [now - hours, now]
  for (let i = 0; i <= daysNeeded; i += 1) {
    const dayDate = new Date(now.getTime() - i * 24 * 60 * 60 * 1000);
    const dayKey = dayDate.toISOString().slice(0, 10);
    const manifestPath = path.join(DATA_DIR, 'index', 'by-day', `${dayKey}.json`);
    const manifest = readJsonSafe<DailyManifest>(manifestPath);
    if (!manifest) continue;

    for (const entry of manifest.entries) {
      if (!entry.path || seenPaths.has(entry.path)) continue;
      seenPaths.add(entry.path);
      const absPath = ensureWithinDir(DATA_DIR, path.join(ROOT_DIR, entry.path));
      if (entry.recordType === 'cve') {
        const rec = readJsonSafe<CveRecord>(absPath);
        if (!rec) continue;
        const ts = parseIsoMs(timeField === 'published' ? rec.publishedAt : rec.lastUpdatedAt || rec.publishedAt);
        if (ts >= windowStartMs) {
          cves.push(rec);
        }
      } else {
        const rec = readJsonSafe<ArticleRecord>(absPath);
        if (!rec) continue;
        const ts = parseIsoMs(timeField === 'published' ? rec.publishedAt : rec.lastUpdatedAt || rec.publishedAt);
        if (ts >= windowStartMs) {
          articles.push(rec);
        }
      }
    }
  }

  cves.sort((a, b) => parseIsoMs(b.lastUpdatedAt) - parseIsoMs(a.lastUpdatedAt));
  articles.sort((a, b) => parseIsoMs(b.lastUpdatedAt) - parseIsoMs(a.lastUpdatedAt));

  return {
    windowHours: hours,
    timeField,
    generatedAt: now.toISOString(),
    windowStart: new Date(windowStartMs).toISOString(),
    windowEnd: now.toISOString(),
    counts: {
      total: cves.length + articles.length,
      cves: cves.length,
      articles: articles.length,
    },
    cves,
    articles,
  };
}

export function listRunSummaries(): RunSummary[] {
  const files = listJsonFiles(path.join(DATA_DIR, 'runs'));
  const summaries: RunSummary[] = [];
  for (const file of files) {
    const run = readJsonSafe<RunLog>(file);
    if (!run) continue;
    summaries.push({
      runId: run.runId,
      trigger: run.trigger,
      status: run.status,
      startedAt: run.startedAt,
      finishedAt: run.finishedAt,
      durationMs: run.durationMs,
      hoursWindow: run.hoursWindow,
      counts: run.counts,
      errorMessage: run.errorMessage,
      path: path.relative(ROOT_DIR, file).replaceAll('\\', '/'),
    });
  }
  summaries.sort((a, b) => parseIsoMs(b.startedAt) - parseIsoMs(a.startedAt));
  return summaries;
}

export function getRunById(runId: string): RunLog | null {
  if (!SAFE_RUN_ID_REGEX.test(runId)) {
    return null;
  }
  const rel = getRunRelPath(runId);
  const abs = ensureWithinDir(DATA_DIR, path.join(ROOT_DIR, rel));
  return readJsonSafe<RunLog>(abs);
}

export function readTotals(): { cves: number; articles: number; runs: number } {
  const latest = readJsonSafe<{ counts?: { cves?: number; articles?: number } }>(
    path.join(DATA_DIR, 'index', 'latest.json')
  );
  const runs = listJsonFiles(path.join(DATA_DIR, 'runs')).length;
  return {
    cves: latest?.counts?.cves ?? 0,
    articles: latest?.counts?.articles ?? 0,
    runs,
  };
}
