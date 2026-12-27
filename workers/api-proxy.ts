/**
 * Optional Cloudflare Worker proxy for live `GET /api/intel?hours=X` querying
 * evaluated against current wall-clock time on top of static GitHub Pages files.
 *
 * Set env var PAGES_BASE_URL (e.g. "https://<user>.github.io/<repo>").
 * Deploy with: `npx wrangler deploy workers/api-proxy.ts`
 */

interface Env {
  PAGES_BASE_URL: string;
}

interface ManifestEntry {
  id: string;
  recordType: 'cve' | 'article';
  publishedAt: string;
  lastUpdatedAt: string;
  path: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const hours = Math.max(0.5, Math.min(Number(url.searchParams.get('hours')) || 24, 720));
    const typeFilter = url.searchParams.get('type') || 'all';
    const timeField = url.searchParams.get('timeField') === 'published' ? 'published' : 'updated';

    const base = env.PAGES_BASE_URL.replace(/\/+$/, '');
    const now = new Date();
    const cutoffMs = now.getTime() - hours * 3600 * 1000;
    const daysNeeded = Math.ceil(hours / 24) + 1;

    const seen = new Set<string>();
    const cves: unknown[] = [];
    const articles: unknown[] = [];

    for (let i = 0; i <= daysNeeded; i += 1) {
      const dayKey = new Date(now.getTime() - i * 86400 * 1000).toISOString().slice(0, 10);
      const manifestRes = await fetch(`${base}/data/index/by-day/${dayKey}.json`);
      if (!manifestRes.ok) continue;
      const manifest = (await manifestRes.json()) as { entries: ManifestEntry[] };

      await Promise.all(
        manifest.entries.map(async (entry) => {
          if (seen.has(entry.path)) return;
          seen.add(entry.path);
          if (typeFilter === 'cve' && entry.recordType !== 'cve') return;
          if (typeFilter === 'article' && entry.recordType !== 'article') return;

          const stamp = Date.parse(timeField === 'published' ? entry.publishedAt : entry.lastUpdatedAt);
          if (!Number.isFinite(stamp) || stamp < cutoffMs) return;

          const fileRes = await fetch(`${base}/${entry.path}`);
          if (!fileRes.ok) return;
          const record = await fileRes.json();
          if (entry.recordType === 'cve') cves.push(record);
          else articles.push(record);
        })
      );
    }

    return new Response(
      JSON.stringify(
        {
          windowHours: hours,
          timeField,
          generatedAt: now.toISOString(),
          windowStart: new Date(cutoffMs).toISOString(),
          windowEnd: now.toISOString(),
          counts: { total: cves.length + articles.length, cves: cves.length, articles: articles.length },
          cves,
          articles,
        },
        null,
        2
      ),
      {
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Access-Control-Allow-Origin': '*',
          'Cache-Control': 'public, max-age=60',
        },
      }
    );
  },
};
