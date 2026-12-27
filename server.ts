import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import type { AppStatusResponse, WindowSnapshot } from './shared/types.ts';
import {
  DATA_DIR,
  getPublicKeySlots,
  getSafeDefaultHours,
  loadPipelineConfig,
  ROOT_DIR,
} from './server/config.ts';
import {
  cancelActivePipelineRun,
  checkPythonAvailable,
  getActiveJobState,
  startPipelineRun,
} from './server/pipeline.ts';
import {
  getRunById,
  listRunSummaries,
  queryIntelWindow,
  readJsonSafe,
  readTotals,
  rebuildIndexesAndPrune,
} from './server/storage.ts';

const PORT = Number(process.env.PORT) || 3000;

function parseHoursParam(raw: unknown, defaultHours: number, maxHours: number): number {
  const num = Number(raw);
  if (!Number.isFinite(num) || num <= 0) {
    return defaultHours;
  }
  return Math.max(0.5, Math.min(num, maxHours));
}

function parseTimeField(raw: unknown): 'updated' | 'published' {
  return raw === 'published' ? 'published' : 'updated';
}

async function createApp() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // Ensure empty data directory structure & initial empty indexes exist cleanly on first boot
  const bootConfig = loadPipelineConfig();
  if (!fs.existsSync(path.join(DATA_DIR, 'index', 'latest.json'))) {
    rebuildIndexesAndPrune(bootConfig);
  }

  // Expose safe status (never raw API keys)
  app.get('/api/status', async (_req, res) => {
    try {
      const config = loadPipelineConfig();
      const runs = listRunSummaries();
      const pythonAvailable = await checkPythonAvailable();
      const status: AppStatusResponse = {
        mode: 'live',
        defaultHours: getSafeDefaultHours(config),
        retentionDays: config.retentionDays,
        prebuiltWindows: config.prebuiltWindows,
        fallbackModels: config.fallbackModels,
        keySlots: getPublicKeySlots(config),
        fallbackOrder: config.fallbackOrder,
        rerunOnExhaustion: config.rerunOnExhaustion,
        feeds: config.feeds,
        pythonAvailable,
        lastRun: runs[0] ?? null,
        activeJob: getActiveJobState(),
        totals: readTotals(),
      };
      res.json(status);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to load status' });
    }
  });

  // Main unified query endpoint evaluated live against current wall-clock time
  app.get('/api/intel', (req, res) => {
    try {
      const config = loadPipelineConfig();
      const hours = parseHoursParam(req.query.hours, getSafeDefaultHours(config), config.maxHours);
      const timeField = parseTimeField(req.query.timeField);
      const typeFilter = req.query.type;
      const snapshot = queryIntelWindow(hours, timeField);

      if (typeFilter === 'cve') {
        res.json({
          ...snapshot,
          articles: [],
          counts: { total: snapshot.cves.length, cves: snapshot.cves.length, articles: 0 },
        });
        return;
      }
      if (typeFilter === 'article') {
        res.json({
          ...snapshot,
          cves: [],
          counts: { total: snapshot.articles.length, cves: 0, articles: snapshot.articles.length },
        });
        return;
      }
      res.json(snapshot);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to query intel window' });
    }
  });

  // Convenience endpoints
  app.get('/api/cves', (req, res) => {
    const config = loadPipelineConfig();
    const hours = parseHoursParam(req.query.hours, getSafeDefaultHours(config), config.maxHours);
    const timeField = parseTimeField(req.query.timeField);
    const snapshot = queryIntelWindow(hours, timeField);
    res.json({
      windowHours: snapshot.windowHours,
      timeField: snapshot.timeField,
      generatedAt: snapshot.generatedAt,
      windowStart: snapshot.windowStart,
      windowEnd: snapshot.windowEnd,
      count: snapshot.cves.length,
      cves: snapshot.cves,
    });
  });

  app.get('/api/articles', (req, res) => {
    const config = loadPipelineConfig();
    const hours = parseHoursParam(req.query.hours, getSafeDefaultHours(config), config.maxHours);
    const timeField = parseTimeField(req.query.timeField);
    const snapshot = queryIntelWindow(hours, timeField);
    res.json({
      windowHours: snapshot.windowHours,
      timeField: snapshot.timeField,
      generatedAt: snapshot.generatedAt,
      windowStart: snapshot.windowStart,
      windowEnd: snapshot.windowEnd,
      count: snapshot.articles.length,
      articles: snapshot.articles,
    });
  });

  // Prebuilt snapshot endpoints (3h, 6h, 12h, 24h, 72h, 168h)
  app.get('/api/windows/:hours', (req, res) => {
    const config = loadPipelineConfig();
    const rawHours = String(req.params.hours || '').replace(/h$/i, '');
    const hrs = Number(rawHours);
    if (!Number.isInteger(hrs) || !config.prebuiltWindows.includes(hrs)) {
      res.status(404).json({
        error: 'Unknown prebuilt window.',
        availableWindows: config.prebuiltWindows.map((w) => `${w}h`),
      });
      return;
    }
    const snapshot = readJsonSafe<WindowSnapshot>(path.join(DATA_DIR, 'windows', `${hrs}h.json`));
    if (!snapshot) {
      res.status(404).json({ error: 'Snapshot not yet generated.' });
      return;
    }
    res.json(snapshot);
  });

  // Run summaries & debug traces
  app.get('/api/runs', (_req, res) => {
    res.json({ runs: listRunSummaries() });
  });

  app.get('/api/runs/:runId', (req, res) => {
    const run = getRunById(String(req.params.runId || ''));
    if (!run) {
      res.status(404).json({ error: 'Run log not found.' });
      return;
    }
    res.json(run);
  });

  // Live pipeline trigger
  app.post('/api/pipeline/run', (req, res) => {
    try {
      const config = loadPipelineConfig();
      const hours = parseHoursParam(req.query.hours ?? req.body?.hours, getSafeDefaultHours(config), config.maxHours);
      const job = startPipelineRun(hours, 'api');
      res.status(202).json(job);
    } catch (err) {
      res.status(409).json({ error: err instanceof Error ? err.message : 'Unable to start pipeline run.' });
    }
  });

  app.get('/api/pipeline/job', (_req, res) => {
    res.json(getActiveJobState());
  });

  app.post('/api/pipeline/cancel', (_req, res) => {
    res.json(cancelActivePipelineRun());
  });

  // Serve static sharded data/ files (mirrors GitHub Pages layout)
  app.use('/data', express.static(DATA_DIR));

  // Vite dev middleware or static production build
  if (process.env.NODE_ENV === 'production') {
    const distDir = path.join(ROOT_DIR, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ThreatPulse RSS running on http://localhost:${PORT}`);
  });
}

void createApp();
