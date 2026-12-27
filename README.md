# ThreatPulse RSS

Multi-agent cybersecurity RSS intelligence pipeline that runs a stdlib-only Python 3 scraper, dispatches isolated per-source extraction agents, deduplicates overlapping CVEs, **updates existing CVE records in place with AI**, saves informational news articles in a separate format, maintains a rolling **30-day** sharded file layout, and deploys cleanly to **GitHub Actions + GitHub Pages**.

## Central Configuration (Code-Only)

Edit **`config/pipeline.config.json`** to customize everything in one place (used by both the Express server and the standalone Python CI script):

- `defaultHours`: default lookback window `X` (default `24`)
- `retentionDays`: rolling retention window (default `30` days — older files are pruned automatically on every run)
- `prebuiltWindows`: `[1, 3, 6, 12, 24, 72, 168]`
- `fallbackModels`: 3 fallback Gemini models (`gemini-3.5-flash-lite`, `gemini-helium`, `gemini-4-hydrogen`)
- `apiKeyEnvVars`: `["GEMINI_API_KEY", "GEMINI_API_KEY_2", "GEMINI_API_KEY_3"]` (3×3 = 9 attempts + 1 automatic full rerun pass if exhausted)
- `feeds`: curated policy-compliant RSS/Atom sources
- `cveSchema`: drop in your exact custom CVE JSON schema here
- `articleSchema`: separate structured schema for informational security news articles (never dropped)

## GitHub Actions Cron & GitHub Pages Setup

1. In your GitHub repo settings, go to **Settings → Secrets and variables → Actions** and add:
   - `GEMINI_API_KEY`
   - `GEMINI_API_KEY_2` (optional)
   - `GEMINI_API_KEY_3` (optional)
2. Go to **Settings → Pages** and set **Source** to **GitHub Actions**.
3. The workflow `.github/workflows/threat-intel-cron.yml` runs every 1 hour (and supports manual `workflow_dispatch` with a custom `hours` input), commits tiny updated files under `data/`, prunes records older than 30 days, and deploys the static UI + `data/` to GitHub Pages.

## Endpoints & Current-Time Filtering

- **Live Express server** (this preview / self-hosted Node):
  - `GET /api/intel?hours=12&type=all&timeField=updated`
  - `GET /api/cves?hours=12`
  - `GET /api/articles?hours=12`
  - `GET /api/windows/12h` (prebuilt snapshots: `1h`, `3h`, `6h`, `12h`, `24h`, `72h`, `168h`)
  - `POST /api/pipeline/run?hours=24`
- **GitHub Pages static hosting**:
  - Prebuilt snapshots: `https://<user>.github.io/<repo>/data/windows/1h.json` (plus `3h`, `6h`, `12h`, `24h`, `72h`, `168h`)
  - The dashboard UI filters `data/index/by-day/<YYYY-MM-DD>.json` dynamically against your current clock (`Date.now()`).
  - For external `curl` callers needing server-side `?hours=12` computed against current wall-clock time on top of GitHub Pages, deploy `workers/api-proxy.ts` to Cloudflare Workers.
