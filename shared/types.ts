export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export type ArticleCategory =
  | 'breach'
  | 'malware'
  | 'ransomware'
  | 'apt'
  | 'policy'
  | 'research'
  | 'advisory'
  | 'general';

export interface SourceAttribution {
  sourceId: string;
  sourceName: string;
  title: string;
  url: string;
  publishedAt: string;
}

export interface ChangelogEntry {
  timestamp: string;
  action: 'created' | 'deduplicated' | 'updated';
  summary: string;
  sourcesAdded: string[];
}

export interface CveRecord {
  recordType: 'cve';
  cveId: string;
  title: string;
  summary: string;
  severity: SeverityLevel;
  cvssScore?: number;
  affectedVendors: string[];
  affectedProducts: string[];
  affectedVersions?: string[];
  patchedVersions?: string[];
  activelyExploited: boolean;
  pocAvailable: boolean;
  cisaKev: boolean;
  attackVector?: string;
  remediation: string;
  tags?: string[];
  sources: SourceAttribution[];
  sourceCount: number;
  wasDeduplicated: boolean;
  revision: number;
  publishedAt: string;
  lastUpdatedAt: string;
  changelog: ChangelogEntry[];
  path: string;
  [key: string]: unknown;
}

export interface ArticleRecord {
  recordType: 'article';
  id: string;
  title: string;
  category: ArticleCategory;
  summary: string;
  threatActors: string[];
  malwareFamilies: string[];
  affectedOrganizations: string[];
  affectedIndustries?: string[];
  keyTakeaways: string[];
  tags?: string[];
  sources: SourceAttribution[];
  sourceCount: number;
  wasDeduplicated: boolean;
  revision: number;
  publishedAt: string;
  lastUpdatedAt: string;
  path: string;
  [key: string]: unknown;
}

export type IntelRecord = CveRecord | ArticleRecord;

export interface ManifestEntry {
  id: string;
  recordType: 'cve' | 'article';
  title: string;
  severity?: SeverityLevel;
  cvssScore?: number;
  category?: ArticleCategory;
  activelyExploited?: boolean;
  cisaKev?: boolean;
  sourceNames: string[];
  sourceCount: number;
  revision: number;
  publishedAt: string;
  lastUpdatedAt: string;
  path: string;
}

export interface DailyManifest {
  date: string;
  generatedAt: string;
  entries: ManifestEntry[];
}

export interface WindowSnapshot {
  windowHours: number;
  timeField: 'updated' | 'published';
  generatedAt: string;
  windowStart: string;
  windowEnd: string;
  counts: {
    total: number;
    cves: number;
    articles: number;
  };
  cves: CveRecord[];
  articles: ArticleRecord[];
}

export interface FeedConfig {
  id: string;
  name: string;
  url: string;
  category: string;
  enabled: boolean;
  policyNote: string;
}

export interface AttemptEntry {
  id: string;
  agent: string;
  taskLabel: string;
  model: string;
  keySlot: string;
  pass: 'initial' | 'rerun';
  attemptIndex: number;
  status: 'succeeded' | 'quota_exhausted' | 'rate_limited' | 'error' | 'skipped_unconfigured';
  httpCode?: number;
  error?: string;
  durationMs: number;
  timestamp: string;
}

export interface FeedFetchSummary {
  feedId: string;
  feedName: string;
  url: string;
  status: 'ok' | 'error' | 'skipped';
  httpCode?: number;
  totalItemsInFeed: number;
  matchedInWindow: number;
  error?: string;
  durationMs: number;
}

export interface SourceAgentSummary {
  sourceId: string;
  sourceName: string;
  articleInputCount: number;
  cvesExtracted: number;
  articlesExtracted: number;
  status: 'succeeded' | 'failed' | 'skipped';
  usedModel?: string;
  usedKeySlot?: string;
  usedRerun?: boolean;
  attemptCount: number;
  error?: string;
  durationMs: number;
}

export interface DedupActionSummary {
  recordType: 'cve' | 'article';
  id: string;
  action: 'created' | 'deduplicated' | 'updated' | 'skipped_existing';
  sourcesCount: number;
  note: string;
  usedModel?: string;
  usedKeySlot?: string;
  usedRerun?: boolean;
}

export interface PruneSummary {
  retentionDays: number;
  cutoffIso: string;
  cvesDeleted: number;
  articlesDeleted: number;
  manifestsDeleted: number;
  runsDeleted: number;
}

export interface RunLog {
  runId: string;
  trigger: 'manual' | 'api' | 'cron';
  status: 'succeeded' | 'partial' | 'failed';
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  hoursWindow: number;
  configSnapshot: {
    fallbackModels: string[];
    keySlots: Array<{ slot: string; configured: boolean }>;
    fallbackOrder: 'key-first' | 'model-first';
    rerunOnExhaustion: boolean;
    retentionDays: number;
  };
  counts: {
    feedsAttempted: number;
    feedsSucceeded: number;
    articlesScanned: number;
    cvesCreated: number;
    cvesUpdated: number;
    cvesSkippedUnchanged: number;
    articlesSaved: number;
    duplicatesMerged: number;
    filesPruned: number;
    totalAiAttempts: number;
    rerunTriggered: boolean;
  };
  errorMessage?: string;
  feedResults: FeedFetchSummary[];
  sourceAgents: SourceAgentSummary[];
  dedupActions: DedupActionSummary[];
  pruneSummary?: PruneSummary;
  attempts: AttemptEntry[];
}

export interface RunSummary {
  runId: string;
  trigger: 'manual' | 'api' | 'cron';
  status: 'succeeded' | 'partial' | 'failed';
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  hoursWindow: number;
  counts: RunLog['counts'];
  errorMessage?: string;
  path: string;
}

export interface AppStatusResponse {
  mode: 'live' | 'static';
  defaultHours: number;
  retentionDays: number;
  prebuiltWindows: number[];
  fallbackModels: string[];
  keySlots: Array<{ slot: string; configured: boolean }>;
  fallbackOrder: 'key-first' | 'model-first';
  rerunOnExhaustion: boolean;
  feeds: FeedConfig[];
  pythonAvailable: boolean;
  lastRun: RunSummary | null;
  activeJob: PipelineJobState | null;
  totals: {
    cves: number;
    articles: number;
    runs: number;
  };
}

export interface PipelineJobState {
  running: boolean;
  runId: string | null;
  phase: 'idle' | 'scraping' | 'extracting' | 'deduplicating' | 'indexing' | 'pruning' | 'completed' | 'failed';
  message: string;
  startedAt: string | null;
  hoursWindow: number;
  progress: number;
  error?: string;
}
