import { execFile } from 'node:child_process';
import path from 'node:path';
import { promisify } from 'node:util';
import type {
  ArticleRecord,
  CveRecord,
  DedupActionSummary,
  FeedFetchSummary,
  PipelineJobState,
  RunLog,
  SeverityLevel,
  SourceAgentSummary,
  SourceAttribution,
} from '../shared/types.ts';
import {
  CONFIG_PATH,
  DATA_DIR,
  getPublicKeySlots,
  loadPipelineConfig,
  ROOT_DIR,
  type PipelineConfig,
} from './config.ts';
import { GeminiFallbackMatrix } from './geminiFallback.ts';
import {
  atomicWriteJson,
  ensureWithinDir,
  getArticleRelPath,
  getCveRelPath,
  getRunRelPath,
  readJsonSafe,
  rebuildIndexesAndPrune,
  shortUrlHash,
} from './storage.ts';

const execFileAsync = promisify(execFile);
const CVE_ID_REGEX = /^CVE-\d{4}-\d{4,7}$/i;
const VALID_SEVERITIES = new Set<SeverityLevel>(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']);

function normalizeCveRating(record: Record<string, unknown>): {
  cvssScore: number;
  severity: SeverityLevel;
} {
  const rawScore = Number(record.cvssScore);
  const validScore =
    Number.isFinite(rawScore) && rawScore > 0 && rawScore <= 10
      ? Math.round(rawScore * 10) / 10
      : 0;

  if (validScore >= 9.0) return { cvssScore: validScore, severity: 'CRITICAL' };
  if (validScore >= 7.0) return { cvssScore: validScore, severity: 'HIGH' };
  if (validScore >= 4.0) return { cvssScore: validScore, severity: 'MEDIUM' };
  if (validScore > 0) return { cvssScore: validScore, severity: 'LOW' };

  const rawSev = String(record.severity || '').trim().toUpperCase() as SeverityLevel;
  return {
    cvssScore: 0,
    severity: VALID_SEVERITIES.has(rawSev) ? rawSev : 'UNKNOWN',
  };
}

interface RawScrapedArticle {
  sourceId: string;
  sourceName: string;
  title: string;
  url: string;
  publishedAt: string | null;
  summary: string;
  detectedCveIds: string[];
}

interface PythonScrapeOutput {
  fetchedAt: string;
  cutoffIso: string;
  hoursWindow: number;
  totalArticlesMatched: number;
  feedResults: FeedFetchSummary[];
  articlesBySource: Record<
    string,
    {
      sourceId: string;
      sourceName: string;
      articles: RawScrapedArticle[];
    }
  >;
}

interface ExtractionPayload {
  cves: Array<Omit<CveRecord, 'recordType' | 'sources' | 'sourceCount' | 'wasDeduplicated' | 'revision' | 'publishedAt' | 'lastUpdatedAt' | 'changelog' | 'path'> & { sourceUrl: string }>;
  articles: Array<Omit<ArticleRecord, 'recordType' | 'id' | 'sources' | 'sourceCount' | 'wasDeduplicated' | 'revision' | 'publishedAt' | 'lastUpdatedAt' | 'path'> & { sourceUrl: string }>;
}

let activeJob: PipelineJobState = {
  running: false,
  runId: null,
  phase: 'idle',
  message: 'Ready to scan security RSS feeds.',
  startedAt: null,
  hoursWindow: 24,
  progress: 0,
};

let cancelRequested = false;

export function getActiveJobState(): PipelineJobState {
  return { ...activeJob };
}

export function cancelActivePipelineRun(): PipelineJobState {
  if (activeJob.running) {
    cancelRequested = true;
    activeJob.message = 'Cancelling pipeline run...';
  }
  return getActiveJobState();
}

export async function checkPythonAvailable(): Promise<boolean> {
  try {
    await execFileAsync('python3', ['--version'], { timeout: 5000 });
    return true;
  } catch {
    return false;
  }
}

function buildExtractionSchema(config: PipelineConfig): Record<string, unknown> {
  const cveSchema = config.cveSchema as { properties: Record<string, unknown>; required?: string[] };
  const articleSchema = config.articleSchema as { properties: Record<string, unknown>; required?: string[] };

  const cveProps = {
    ...cveSchema.properties,
    sourceUrl: { type: 'string', description: 'Exact article URL from the input list.' },
  };
  const cveReq = Array.from(new Set([...(cveSchema.required || []), 'sourceUrl']));

  const artProps = {
    ...articleSchema.properties,
    sourceUrl: { type: 'string', description: 'Exact article URL from the input list.' },
  };
  const artReq = Array.from(new Set([...(articleSchema.required || []), 'sourceUrl']));

  return {
    type: 'object',
    properties: {
      cves: {
        type: 'array',
        items: { type: 'object', properties: cveProps, required: cveReq },
      },
      articles: {
        type: 'array',
        items: { type: 'object', properties: artProps, required: artReq },
      },
    },
    required: ['cves', 'articles'],
  };
}

function formatRunId(date: Date): string {
  const yyyy = date.getUTCFullYear();
  const mm = String(date.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(date.getUTCDate()).padStart(2, '0');
  const hh = String(date.getUTCHours()).padStart(2, '0');
  const min = String(date.getUTCMinutes()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd}T${hh}${min}Z`;
}

async function runPythonScraper(hours: number): Promise<PythonScrapeOutput> {
  const scriptPath = path.join(ROOT_DIR, 'pipeline', 'fetch_feeds.py');
  const { stdout } = await execFileAsync(
    'python3',
    [scriptPath, '--hours', String(hours), '--config', CONFIG_PATH],
    {
      timeout: 90_000,
      maxBuffer: 15 * 1024 * 1024,
    }
  );
  return JSON.parse(stdout) as PythonScrapeOutput;
}

export function startPipelineRun(hoursInput: number, trigger: 'manual' | 'api' | 'cron'): PipelineJobState {
  if (activeJob.running) {
    throw new Error('A pipeline run is already in progress.');
  }

  const config = loadPipelineConfig();
  const hours = Math.max(0.5, Math.min(hoursInput, config.maxHours));
  const startedDate = new Date();
  const runId = formatRunId(startedDate);
  cancelRequested = false;

  activeJob = {
    running: true,
    runId,
    phase: 'scraping',
    message: `Running Python RSS scraper for last ${hours}h...`,
    startedAt: startedDate.toISOString(),
    hoursWindow: hours,
    progress: 10,
  };

  void executePipelineAsync(config, hours, trigger, startedDate, runId);
  return getActiveJobState();
}

async function executePipelineAsync(
  config: PipelineConfig,
  hours: number,
  trigger: 'manual' | 'api' | 'cron',
  startedDate: Date,
  runId: string
): Promise<void> {
  const startedMs = Date.now();
  const matrix = new GeminiFallbackMatrix(config);
  const extractionSchema = buildExtractionSchema(config);

  let feedResults: FeedFetchSummary[] = [];
  const sourceAgents: SourceAgentSummary[] = [];
  const dedupActions: DedupActionSummary[] = [];
  let articlesScanned = 0;
  let cvesCreated = 0;
  let cvesUpdated = 0;
  let cvesSkipped = 0;
  let articlesSaved = 0;
  let duplicatesMerged = 0;
  let hadFailure = false;
  let errorMessage: string | undefined;

  try {
    // 1. Python RSS Scraper
    const scraped = await runPythonScraper(hours);
    feedResults = scraped.feedResults;
    articlesScanned = scraped.totalArticlesMatched;

    const sourcesList = Object.values(scraped.articlesBySource);
    const cvesById = new Map<string, Array<{ record: Record<string, unknown>; source: SourceAttribution }>>();
    const extractedArticles: Array<{ record: Record<string, unknown>; source: SourceAttribution }> = [];

    // 2. Separate extraction agents per source
    activeJob.phase = 'extracting';
    for (let i = 0; i < sourcesList.length; i += 1) {
      if (cancelRequested) {
        throw new Error('Cancelled by user.');
      }
      const sourceGroup = sourcesList[i];
      activeJob.message = `Extracting ${sourceGroup.sourceName} (${i + 1}/${sourcesList.length})...`;
      activeJob.progress = Math.min(60, 20 + Math.round(((i + 1) / Math.max(1, sourcesList.length)) * 40));

      const agentStarted = Date.now();
      const urlLookup = new Map(sourceGroup.articles.map((a) => [a.url, a]));
      const sysInstruction = [
        'You are a cybersecurity threat intelligence extraction agent.',
        'Analyze ONLY the provided articles from one RSS feed source.',
        'Read each article summary/full text carefully (and check `detectedCveIds` as a hint).',
        'IMPORTANT: If a single article describes multiple CVEs (e.g. 2, 3, or 4 vulnerabilities in one post), emit a SEPARATE object in `cves` for EVERY distinct CVE described in that article body, each with the same `sourceUrl`. Do NOT stop after the first CVE.',
        'For every informational news article without a primary CVE ID (breaches, malware, ransomware, APT, policy, research, advisory), emit an entry in `articles` matching the exact schema with its `sourceUrl`. NEVER drop informational news articles.',
        'Never fabricate CVE IDs, CVSS scores, or patch versions unsupported by the source text.',
      ].join(' ');

      try {
        const res = await matrix.executeStructured<ExtractionPayload>({
          agent: `extract:${sourceGroup.sourceId}`,
          taskLabel: `Extract ${sourceGroup.sourceName} (${sourceGroup.articles.length} articles)`,
          systemInstruction: sysInstruction,
          prompt: `Extract structured CVE records and informational news articles from these ${sourceGroup.sourceName} RSS items:\n\n${JSON.stringify(sourceGroup.articles)}`,
          schema: extractionSchema,
          shouldCancel: () => cancelRequested,
          onAttempt: (info) => {
            const passLabel = info.pass === 'rerun' ? 'rerun ' : '';
            activeJob.message = `Extracting ${sourceGroup.sourceName} (${i + 1}/${sourcesList.length}) · ${passLabel}${info.model} / ${info.keySlot} (${info.attemptIndex}/${info.totalPerPass})`;
          },
        });

        const cveItems = Array.isArray(res.data?.cves) ? res.data.cves : [];
        const artItems = Array.isArray(res.data?.articles) ? res.data.articles : [];

        for (const cve of cveItems) {
          const cid = String(cve.cveId || '').trim().toUpperCase();
          if (!CVE_ID_REGEX.test(cid)) continue;
          const rawUrl = String(cve.sourceUrl || '').trim();
          const matched = urlLookup.get(rawUrl) || sourceGroup.articles[0];
          const copy: Record<string, unknown> = { ...cve, cveId: cid };
          delete copy.sourceUrl;

          const existingList = cvesById.get(cid) || [];
          existingList.push({
            record: copy,
            source: {
              sourceId: sourceGroup.sourceId,
              sourceName: sourceGroup.sourceName,
              title: matched.title,
              url: matched.url,
              publishedAt: matched.publishedAt || startedDate.toISOString(),
            },
          });
          cvesById.set(cid, existingList);
        }

        for (const art of artItems) {
          const rawUrl = String(art.sourceUrl || '').trim();
          const matched = urlLookup.get(rawUrl) || sourceGroup.articles[0];
          const copy: Record<string, unknown> = { ...art };
          delete copy.sourceUrl;
          extractedArticles.push({
            record: copy,
            source: {
              sourceId: sourceGroup.sourceId,
              sourceName: sourceGroup.sourceName,
              title: matched.title,
              url: matched.url,
              publishedAt: matched.publishedAt || startedDate.toISOString(),
            },
          });
        }

        sourceAgents.push({
          sourceId: sourceGroup.sourceId,
          sourceName: sourceGroup.sourceName,
          articleInputCount: sourceGroup.articles.length,
          cvesExtracted: cveItems.length,
          articlesExtracted: artItems.length,
          status: 'succeeded',
          usedModel: res.model,
          usedKeySlot: res.keySlot,
          usedRerun: res.usedRerun,
          attemptCount: res.attemptCount,
          durationMs: Date.now() - agentStarted,
        });
      } catch (err) {
        hadFailure = true;
        const msg = err instanceof Error ? err.message : String(err);
        sourceAgents.push({
          sourceId: sourceGroup.sourceId,
          sourceName: sourceGroup.sourceName,
          articleInputCount: sourceGroup.articles.length,
          cvesExtracted: 0,
          articlesExtracted: 0,
          status: 'failed',
          attemptCount: config.fallbackModels.length * config.apiKeyEnvVars.length * (config.rerunOnExhaustion ? 2 : 1),
          error: msg.slice(0, 300),
          durationMs: Date.now() - agentStarted,
        });
      }
    }

    // 3. Deduplicate CVEs & update existing CVE records in place
    activeJob.phase = 'deduplicating';
    activeJob.message = `Deduplicating & updating ${cvesById.size} CVE(s) and storing ${extractedArticles.length} news article(s)...`;
    activeJob.progress = 72;

    for (const [cid, items] of cvesById.entries()) {
      const relPath = getCveRelPath(cid);
      const absPath = ensureWithinDir(DATA_DIR, path.join(ROOT_DIR, relPath));
      const existing = readJsonSafe<CveRecord>(absPath);

      const seenIncoming = new Set<string>();
      const uniqueIncoming = items.filter((item) => {
        if (seenIncoming.has(item.source.url)) return false;
        seenIncoming.add(item.source.url);
        return true;
      });

      if (existing) {
        const existingUrls = new Set(existing.sources.map((s) => s.url));
        const newItems = uniqueIncoming.filter((it) => !existingUrls.has(it.source.url));
        if (newItems.length === 0) {
          cvesSkipped += 1;
          dedupActions.push({
            recordType: 'cve',
            id: cid,
            action: 'skipped_existing',
            sourcesCount: existing.sources.length,
            note: 'All incoming source URLs already exist in canonical record.',
          });
          continue;
        }

        try {
          const res = await matrix.executeStructured<Record<string, unknown>>({
            agent: `update:${cid}`,
            taskLabel: `Update existing ${cid} with ${newItems.length} new source(s)`,
            systemInstruction:
              'You are a threat intelligence record merge agent. Merge the existing canonical CVE record with new extracted reports into ONE authoritative record matching the exact schema. Keep verified earlier facts, integrate newly confirmed patches/CVSS/exploitation/KEV status, and avoid losing details.',
            prompt: JSON.stringify({ existingRecord: existing, newExtractions: newItems }),
            schema: config.cveSchema,
          });

          const nowIso = new Date().toISOString();
          const mergedSources = [...existing.sources, ...newItems.map((it) => it.source)];
          const earliestPub = mergedSources
            .map((s) => s.publishedAt)
            .sort()[0] || nowIso;

          const rating = normalizeCveRating(res.data);
          const updatedRecord: CveRecord = {
            ...(res.data as unknown as CveRecord),
            cvssScore: rating.cvssScore,
            severity: rating.severity,
            recordType: 'cve',
            cveId: cid,
            sources: mergedSources,
            sourceCount: mergedSources.length,
            wasDeduplicated: mergedSources.length > 1,
            revision: existing.revision + 1,
            publishedAt: earliestPub,
            lastUpdatedAt: nowIso,
            changelog: [
              ...existing.changelog,
              {
                timestamp: nowIso,
                action: 'updated',
                summary: `Updated with ${newItems.length} new source report(s).`,
                sourcesAdded: newItems.map((it) => it.source.sourceName),
              },
            ],
            path: relPath,
          };

          atomicWriteJson(absPath, updatedRecord);
          cvesUpdated += 1;
          duplicatesMerged += newItems.length;
          dedupActions.push({
            recordType: 'cve',
            id: cid,
            action: 'updated',
            sourcesCount: mergedSources.length,
            note: `Updated canonical record from rev ${existing.revision} to rev ${updatedRecord.revision}.`,
            usedModel: res.model,
            usedKeySlot: res.keySlot,
            usedRerun: res.usedRerun,
          });
        } catch (err) {
          hadFailure = true;
          dedupActions.push({
            recordType: 'cve',
            id: cid,
            action: 'updated',
            sourcesCount: existing.sources.length,
            note: `Update failed: ${(err instanceof Error ? err.message : String(err)).slice(0, 180)}`,
          });
        }
      } else if (uniqueIncoming.length > 1) {
        try {
          const res = await matrix.executeStructured<Record<string, unknown>>({
            agent: `dedup:${cid}`,
            taskLabel: `Deduplicate ${cid} across ${uniqueIncoming.length} sources`,
            systemInstruction:
              'You are a threat intelligence deduplication agent. Multiple sources reported the same CVE. Merge them into ONE authoritative canonical record strictly matching the schema. Combine affected products, patches, remediation, and tags without duplication.',
            prompt: JSON.stringify({ cveId: cid, extractions: uniqueIncoming }),
            schema: config.cveSchema,
          });

          const nowIso = new Date().toISOString();
          const mergedSources = uniqueIncoming.map((it) => it.source);
          const earliestPub = mergedSources.map((s) => s.publishedAt).sort()[0] || nowIso;

          const rating = normalizeCveRating(res.data);
          const newRecord: CveRecord = {
            ...(res.data as unknown as CveRecord),
            cvssScore: rating.cvssScore,
            severity: rating.severity,
            recordType: 'cve',
            cveId: cid,
            sources: mergedSources,
            sourceCount: mergedSources.length,
            wasDeduplicated: true,
            revision: 1,
            publishedAt: earliestPub,
            lastUpdatedAt: nowIso,
            changelog: [
              {
                timestamp: nowIso,
                action: 'deduplicated',
                summary: `Merged ${mergedSources.length} independent source reports.`,
                sourcesAdded: mergedSources.map((s) => s.sourceName),
              },
            ],
            path: relPath,
          };

          atomicWriteJson(absPath, newRecord);
          cvesCreated += 1;
          duplicatesMerged += mergedSources.length - 1;
          dedupActions.push({
            recordType: 'cve',
            id: cid,
            action: 'deduplicated',
            sourcesCount: mergedSources.length,
            note: `Deduplicated across ${mergedSources.length} sources.`,
            usedModel: res.model,
            usedKeySlot: res.keySlot,
            usedRerun: res.usedRerun,
          });
        } catch (err) {
          hadFailure = true;
          dedupActions.push({
            recordType: 'cve',
            id: cid,
            action: 'deduplicated',
            sourcesCount: uniqueIncoming.length,
            note: `Dedup failed: ${(err instanceof Error ? err.message : String(err)).slice(0, 180)}`,
          });
        }
      } else {
        const only = uniqueIncoming[0];
        const nowIso = new Date().toISOString();
        const rating = normalizeCveRating(only.record);
        const newRecord: CveRecord = {
          ...(only.record as unknown as CveRecord),
          cvssScore: rating.cvssScore,
          severity: rating.severity,
          recordType: 'cve',
          cveId: cid,
          sources: [only.source],
          sourceCount: 1,
          wasDeduplicated: false,
          revision: 1,
          publishedAt: only.source.publishedAt,
          lastUpdatedAt: nowIso,
          changelog: [
            {
              timestamp: nowIso,
              action: 'created',
              summary: `Created from ${only.source.sourceName}.`,
              sourcesAdded: [only.source.sourceName],
            },
          ],
          path: relPath,
        };
        atomicWriteJson(absPath, newRecord);
        cvesCreated += 1;
        dedupActions.push({
          recordType: 'cve',
          id: cid,
          action: 'created',
          sourcesCount: 1,
          note: `Created from ${only.source.sourceName}.`,
        });
      }
    }

    // Store informational news articles in their separate format (never dropped)
    for (const item of extractedArticles) {
      const relPath = getArticleRelPath(item.source.publishedAt, item.source.sourceId, item.source.url);
      const absPath = ensureWithinDir(DATA_DIR, path.join(ROOT_DIR, relPath));
      if (readJsonSafe(absPath)) continue;

      const nowIso = new Date().toISOString();
      const article: ArticleRecord = {
        ...(item.record as unknown as ArticleRecord),
        recordType: 'article',
        id: `ART-${shortUrlHash(item.source.url).toUpperCase()}`,
        sources: [item.source],
        sourceCount: 1,
        wasDeduplicated: false,
        revision: 1,
        publishedAt: item.source.publishedAt,
        lastUpdatedAt: nowIso,
        path: relPath,
      };
      atomicWriteJson(absPath, article);
      articlesSaved += 1;
    }

    // 4. Rebuild sharded indexes, prebuilt windows & prune >30-day files
    activeJob.phase = 'indexing';
    activeJob.message = 'Rebuilding daily manifests, prebuilt windows, and pruning >30-day files...';
    activeJob.progress = 90;

    const pruneSummary = rebuildIndexesAndPrune(config, new Date());
    const filesPruned =
      pruneSummary.cvesDeleted +
      pruneSummary.articlesDeleted +
      pruneSummary.manifestsDeleted +
      pruneSummary.runsDeleted;

    const finishedDate = new Date();
    const overallStatus: RunLog['status'] =
      hadFailure && cvesCreated + cvesUpdated + articlesSaved === 0
        ? 'failed'
        : hadFailure
          ? 'partial'
          : 'succeeded';

    const runLog: RunLog = {
      runId,
      trigger,
      status: overallStatus,
      startedAt: startedDate.toISOString(),
      finishedAt: finishedDate.toISOString(),
      durationMs: Date.now() - startedMs,
      hoursWindow: hours,
      configSnapshot: {
        fallbackModels: config.fallbackModels,
        keySlots: getPublicKeySlots(config),
        fallbackOrder: config.fallbackOrder,
        rerunOnExhaustion: config.rerunOnExhaustion,
        retentionDays: config.retentionDays,
      },
      counts: {
        feedsAttempted: feedResults.filter((f) => f.status !== 'skipped').length,
        feedsSucceeded: feedResults.filter((f) => f.status === 'ok').length,
        articlesScanned,
        cvesCreated,
        cvesUpdated,
        cvesSkippedUnchanged: cvesSkipped,
        articlesSaved,
        duplicatesMerged,
        filesPruned,
        totalAiAttempts: matrix.attempts.length,
        rerunTriggered: matrix.rerunTriggered,
      },
      feedResults,
      sourceAgents,
      dedupActions,
      pruneSummary,
      attempts: matrix.attempts,
    };

    const runAbsPath = ensureWithinDir(DATA_DIR, path.join(ROOT_DIR, getRunRelPath(runId)));
    atomicWriteJson(runAbsPath, runLog);

    activeJob = {
      running: false,
      runId,
      phase: overallStatus === 'failed' ? 'failed' : 'completed',
      message:
        overallStatus === 'failed'
          ? 'Run failed after exhausting 3x3 fallback slots and final rerun. Inspect Debug tab.'
          : `Completed: ${cvesCreated} new CVEs, ${cvesUpdated} updated CVEs, ${articlesSaved} news articles saved.`,
      startedAt: startedDate.toISOString(),
      hoursWindow: hours,
      progress: 100,
    };
  } catch (err) {
    errorMessage = err instanceof Error ? err.message : String(err);
    const finishedDate = new Date();
    const failedRun: RunLog = {
      runId,
      trigger,
      status: 'failed',
      startedAt: startedDate.toISOString(),
      finishedAt: finishedDate.toISOString(),
      durationMs: Date.now() - startedMs,
      hoursWindow: hours,
      configSnapshot: {
        fallbackModels: config.fallbackModels,
        keySlots: getPublicKeySlots(config),
        fallbackOrder: config.fallbackOrder,
        rerunOnExhaustion: config.rerunOnExhaustion,
        retentionDays: config.retentionDays,
      },
      counts: {
        feedsAttempted: feedResults.filter((f) => f.status !== 'skipped').length,
        feedsSucceeded: feedResults.filter((f) => f.status === 'ok').length,
        articlesScanned,
        cvesCreated,
        cvesUpdated,
        cvesSkippedUnchanged: cvesSkipped,
        articlesSaved,
        duplicatesMerged,
        filesPruned: 0,
        totalAiAttempts: matrix.attempts.length,
        rerunTriggered: matrix.rerunTriggered,
      },
      errorMessage: errorMessage.slice(0, 400),
      feedResults,
      sourceAgents,
      dedupActions,
      attempts: matrix.attempts,
    };
    const runAbsPath = ensureWithinDir(DATA_DIR, path.join(ROOT_DIR, getRunRelPath(runId)));
    atomicWriteJson(runAbsPath, failedRun);

    activeJob = {
      running: false,
      runId,
      phase: 'failed',
      message: 'Pipeline run failed. Open Debug tab for full trace.',
      startedAt: startedDate.toISOString(),
      hoursWindow: hours,
      progress: 100,
      error: errorMessage.slice(0, 300),
    };
  }
}
