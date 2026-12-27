#!/usr/bin/env python3
"""
Standalone GitHub Actions CI/CD runner for ThreatPulse RSS (stdlib only).

Executes:
  1. RSS/Atom scraping via pipeline/fetch_feeds.py for the last X hours
  2. Independent per-source Gemini extraction agents (cves[] + informational articles[])
  3. 3 models x 3 API keys = 9 fallback attempts + 1 full rerun pass if exhausted
  4. Cross-source CVE deduplication + AI in-place update for existing CVEs
  5. Separate non-dropped storage for informational news articles
  6. Sharded index rebuilding + prebuilt windows (3h, 6h, 12h, 24h, 72h, 168h)
  7. Rolling 30-day retention pruning (retains CVEs updated within retentionDays)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

# Support direct execution from repo root or pipeline/ directory
SCRIPT_DIR = Path(__file__).resolve().parent
ROOT_DIR = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from fetch_feeds import fetch_all_feeds  # noqa: E402


DEFAULT_CONFIG_PATH = ROOT_DIR / "config" / "pipeline.config.json"
DATA_DIR = ROOT_DIR / "data"

INTERACTIONS_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/interactions"
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
SLUG_PATTERN = re.compile(r"[^a-z0-9]+")
VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}


def normalize_cve_rating(record: dict[str, Any]) -> tuple[float, str]:
    raw_score = record.get("cvssScore")
    valid_score = 0.0
    try:
        num = float(raw_score)
        if 0 < num <= 10:
            valid_score = round(num, 1)
    except (TypeError, ValueError):
        valid_score = 0.0

    if valid_score >= 9.0:
        return valid_score, "CRITICAL"
    if valid_score >= 7.0:
        return valid_score, "HIGH"
    if valid_score >= 4.0:
        return valid_score, "MEDIUM"
    if valid_score > 0:
        return valid_score, "LOW"

    raw_sev = str(record.get("severity") or "").strip().upper()
    return 0.0, raw_sev if raw_sev in VALID_SEVERITIES else "UNKNOWN"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_iso(value: str | None) -> datetime:
    if not value:
        return utc_now()
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return utc_now()


def slugify(text: str, max_len: int = 40) -> str:
    slug = SLUG_PATTERN.sub("-", text.lower()).strip("-")
    return (slug[:max_len] or "item").strip("-")


def url_hash(url: str) -> str:
    return hashlib.sha256(url.strip().lower().encode("utf-8")).hexdigest()[:10]


def atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    with tmp_path.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    tmp_path.replace(path)


def read_json(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def classify_http_error(code: int, message: str) -> str:
    lower = message.lower()
    if code == 429 or "quota" in lower or "resource_exhausted" in lower:
        return "quota_exhausted"
    if "rate" in lower or "too many" in lower:
        return "rate_limited"
    return "error"


def call_gemini_interaction(
    api_key: str,
    model: str,
    system_instruction: str,
    prompt: str,
    schema: dict[str, Any],
    timeout_s: int = 20,
) -> tuple[dict[str, Any], int]:
    thinking_level = "minimal" if model == "gemini-3.5-flash-lite" else "low"
    body = {
        "model": model,
        "input": prompt,
        "system_instruction": system_instruction,
        "generation_config": {"thinking_level": thinking_level},
        "store": False,
        "response_format": {
            "type": "text",
            "mime_type": "application/json",
            "schema": schema,
        },
    }
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        INTERACTIONS_ENDPOINT,
        data=data,
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
            "User-Agent": "aistudio-build",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        status = int(getattr(resp, "status", 200))
        raw = json.loads(resp.read().decode("utf-8"))
        output_text = (raw.get("output_text") or "").strip()
        if not output_text:
            # Fallback walk through steps if output_text omitted
            for step in reversed(raw.get("steps") or []):
                if step.get("type") == "model_output":
                    content = step.get("content") or []
                    text_parts = [c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text"]
                    if text_parts:
                        output_text = "".join(text_parts).strip()
                        break
        if not output_text:
            raise ValueError("Empty JSON response from model")
        return json.loads(output_text), status


class FallbackRunner:
    def __init__(self, config: dict[str, Any]):
        self.models: list[str] = list(config.get("fallbackModels", []))
        self.key_env_vars: list[str] = list(config.get("apiKeyEnvVars", []))
        self.fallback_order: str = str(config.get("fallbackOrder", "key-first"))
        self.rerun_on_exhaustion: bool = bool(config.get("rerunOnExhaustion", True))
        self.rerun_delay_s: float = float(config.get("rerunDelayMs", 2000)) / 1000.0
        self.timeout_s: int = max(5, min(int(float(config.get("aiTimeoutMs", 20000)) / 1000), 90))
        self.attempts: list[dict[str, Any]] = []
        self.rerun_triggered = False

    def key_slots(self) -> list[dict[str, Any]]:
        slots = []
        for idx, env_name in enumerate(self.key_env_vars, start=1):
            val = (os.environ.get(env_name) or "").strip()
            slots.append(
                {
                    "slot": f"KEY_{idx}",
                    "envName": env_name,
                    "value": val,
                    "configured": bool(val),
                }
            )
        return slots

    def matrix_order(self) -> list[tuple[str, dict[str, Any]]]:
        slots = self.key_slots()
        pairs: list[tuple[str, dict[str, Any]]] = []
        if self.fallback_order == "model-first":
            for slot in slots:
                for model in self.models:
                    pairs.append((model, slot))
        else:
            for model in self.models:
                for slot in slots:
                    pairs.append((model, slot))
        return pairs

    def execute_json(
        self,
        agent: str,
        task_label: str,
        system_instruction: str,
        prompt: str,
        schema: dict[str, Any],
    ) -> dict[str, Any]:
        pairs = self.matrix_order()
        passes: list[str] = ["initial"]
        if self.rerun_on_exhaustion:
            passes.append("rerun")

        last_err = "All fallback slots failed"
        local_attempts = 0

        for pass_name in passes:
            if pass_name == "rerun":
                self.rerun_triggered = True
                time.sleep(self.rerun_delay_s)

            for model, slot in pairs:
                local_attempts += 1
                started = time.monotonic()
                ts = iso_z(utc_now())
                if not slot["configured"]:
                    self.attempts.append(
                        {
                            "id": f"{agent}-{len(self.attempts)+1}",
                            "agent": agent,
                            "taskLabel": task_label,
                            "model": model,
                            "keySlot": slot["slot"],
                            "pass": pass_name,
                            "attemptIndex": local_attempts,
                            "status": "skipped_unconfigured",
                            "error": "API key environment variable is not set",
                            "durationMs": 0,
                            "timestamp": ts,
                        }
                    )
                    continue

                try:
                    parsed, http_code = call_gemini_interaction(
                        api_key=slot["value"],
                        model=model,
                        system_instruction=system_instruction,
                        prompt=prompt,
                        schema=schema,
                        timeout_s=self.timeout_s,
                    )
                    self.attempts.append(
                        {
                            "id": f"{agent}-{len(self.attempts)+1}",
                            "agent": agent,
                            "taskLabel": task_label,
                            "model": model,
                            "keySlot": slot["slot"],
                            "pass": pass_name,
                            "attemptIndex": local_attempts,
                            "status": "succeeded",
                            "httpCode": http_code,
                            "durationMs": int((time.monotonic() - started) * 1000),
                            "timestamp": ts,
                        }
                    )
                    return {
                        "data": parsed,
                        "model": model,
                        "keySlot": slot["slot"],
                        "usedRerun": pass_name == "rerun",
                        "attemptCount": local_attempts,
                    }
                except urllib.error.HTTPError as exc:
                    err_body = ""
                    try:
                        err_body = exc.read().decode("utf-8", errors="ignore")[:280]
                    except Exception:  # noqa: BLE001
                        pass
                    status_label = classify_http_error(exc.code, f"{exc.reason} {err_body}")
                    last_err = f"HTTP {exc.code}: {err_body or exc.reason}"
                    self.attempts.append(
                        {
                            "id": f"{agent}-{len(self.attempts)+1}",
                            "agent": agent,
                            "taskLabel": task_label,
                            "model": model,
                            "keySlot": slot["slot"],
                            "pass": pass_name,
                            "attemptIndex": local_attempts,
                            "status": status_label,
                            "httpCode": exc.code,
                            "error": last_err[:280],
                            "durationMs": int((time.monotonic() - started) * 1000),
                            "timestamp": ts,
                        }
                    )
                except Exception as exc:  # noqa: BLE001
                    last_err = str(exc)[:280]
                    self.attempts.append(
                        {
                            "id": f"{agent}-{len(self.attempts)+1}",
                            "agent": agent,
                            "taskLabel": task_label,
                            "model": model,
                            "keySlot": slot["slot"],
                            "pass": pass_name,
                            "attemptIndex": local_attempts,
                            "status": "error",
                            "error": last_err,
                            "durationMs": int((time.monotonic() - started) * 1000),
                            "timestamp": ts,
                        }
                    )

        raise RuntimeError(f"{task_label} exhausted all 3x3 attempts + rerun: {last_err}")


def cve_rel_path(cve_id: str) -> str:
    match = CVE_PATTERN.match(cve_id.strip().upper())
    year = match.group(0).split("-")[1] if match else str(utc_now().year)
    return f"data/cves/{year}/{cve_id.strip().upper()}.json"


def article_rel_path(published_at: str, source_id: str, url: str) -> str:
    dt = parse_iso(published_at)
    yyyy = f"{dt.year:04d}"
    mm = f"{dt.month:02d}"
    dd = f"{dt.day:02d}"
    return f"data/articles/{yyyy}/{mm}/{yyyy}-{mm}-{dd}--{slugify(source_id, 24)}--{url_hash(url)}.json"


def build_extraction_schema(config: dict[str, Any]) -> dict[str, Any]:
    cve_props = dict(config["cveSchema"]["properties"])
    cve_props["sourceUrl"] = {"type": "string", "description": "Exact URL of the article from the input."}
    cve_req = list(config["cveSchema"].get("required", []))
    if "sourceUrl" not in cve_req:
        cve_req.append("sourceUrl")

    art_props = dict(config["articleSchema"]["properties"])
    art_props["sourceUrl"] = {"type": "string", "description": "Exact URL of the article from the input."}
    art_req = list(config["articleSchema"].get("required", []))
    if "sourceUrl" not in art_req:
        art_req.append("sourceUrl")

    return {
        "type": "object",
        "properties": {
            "cves": {
                "type": "array",
                "items": {"type": "object", "properties": cve_props, "required": cve_req},
            },
            "articles": {
                "type": "array",
                "items": {"type": "object", "properties": art_props, "required": art_req},
            },
        },
        "required": ["cves", "articles"],
    }


def rebuild_indexes_and_windows(config: dict[str, Any], now: datetime) -> dict[str, Any]:
    retention_days = int(config.get("retentionDays", 30))
    cutoff = now - timedelta(days=retention_days)
    prebuilt_windows: list[int] = [int(h) for h in config.get("prebuiltWindows", [3, 6, 12, 24, 72, 168])]

    cves_deleted = 0
    articles_deleted = 0
    manifests_deleted = 0
    runs_deleted = 0

    all_cves: list[dict[str, Any]] = []
    cves_dir = DATA_DIR / "cves"
    if cves_dir.exists():
        for file_path in sorted(cves_dir.rglob("*.json")):
            rec = read_json(file_path)
            if not isinstance(rec, dict):
                continue
            updated = parse_iso(rec.get("lastUpdatedAt") or rec.get("publishedAt"))
            if updated < cutoff:
                file_path.unlink(missing_ok=True)
                cves_deleted += 1
            else:
                all_cves.append(rec)

    all_articles: list[dict[str, Any]] = []
    articles_dir = DATA_DIR / "articles"
    if articles_dir.exists():
        for file_path in sorted(articles_dir.rglob("*.json")):
            rec = read_json(file_path)
            if not isinstance(rec, dict):
                continue
            updated = parse_iso(rec.get("lastUpdatedAt") or rec.get("publishedAt"))
            if updated < cutoff:
                file_path.unlink(missing_ok=True)
                articles_deleted += 1
            else:
                all_articles.append(rec)

    # Prune old run logs
    runs_dir = DATA_DIR / "runs"
    if runs_dir.exists():
        for file_path in sorted(runs_dir.rglob("*.json")):
            rec = read_json(file_path)
            if not isinstance(rec, dict):
                continue
            finished = parse_iso(rec.get("finishedAt") or rec.get("startedAt"))
            if finished < cutoff:
                file_path.unlink(missing_ok=True)
                runs_deleted += 1

    # Remove stale by-day manifests & rebuild cleanly
    by_day_dir = DATA_DIR / "index" / "by-day"
    if by_day_dir.exists():
        for file_path in sorted(by_day_dir.glob("*.json")):
            stem = file_path.stem
            try:
                day_dt = datetime.strptime(stem, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except ValueError:
                file_path.unlink(missing_ok=True)
                manifests_deleted += 1
                continue
            if day_dt < cutoff.replace(hour=0, minute=0, second=0, microsecond=0):
                file_path.unlink(missing_ok=True)
                manifests_deleted += 1

    # Rebuild day manifests & lookup index
    day_buckets: dict[str, list[dict[str, Any]]] = {}
    cve_lookup: dict[str, dict[str, Any]] = {}
    latest_entries: list[dict[str, Any]] = []

    def to_manifest_entry(rec: dict[str, Any]) -> dict[str, Any]:
        is_cve = rec.get("recordType") == "cve"
        sources = rec.get("sources") or []
        return {
            "id": rec["cveId"] if is_cve else rec["id"],
            "recordType": rec["recordType"],
            "title": rec.get("title", ""),
            "severity": rec.get("severity") if is_cve else None,
            "cvssScore": rec.get("cvssScore") if is_cve else None,
            "category": rec.get("category") if not is_cve else None,
            "activelyExploited": rec.get("activelyExploited") if is_cve else None,
            "cisaKev": rec.get("cisaKev") if is_cve else None,
            "sourceNames": [s.get("sourceName", "") for s in sources],
            "sourceCount": len(sources),
            "revision": rec.get("revision", 1),
            "publishedAt": rec.get("publishedAt", iso_z(now)),
            "lastUpdatedAt": rec.get("lastUpdatedAt", iso_z(now)),
            "path": rec.get("path", ""),
        }

    for rec in all_cves:
        entry = to_manifest_entry(rec)
        latest_entries.append(entry)
        cve_lookup[rec["cveId"]] = {
            "path": rec["path"],
            "lastUpdatedAt": rec["lastUpdatedAt"],
            "sourceCount": rec.get("sourceCount", len(rec.get("sources") or [])),
        }
        day_key = parse_iso(rec.get("lastUpdatedAt")).strftime("%Y-%m-%d")
        day_buckets.setdefault(day_key, []).append(entry)

    for rec in all_articles:
        entry = to_manifest_entry(rec)
        latest_entries.append(entry)
        day_key = parse_iso(rec.get("lastUpdatedAt") or rec.get("publishedAt")).strftime("%Y-%m-%d")
        day_buckets.setdefault(day_key, []).append(entry)

    # Write rebuilt daily manifests (remove obsolete empty ones)
    if by_day_dir.exists():
        for file_path in sorted(by_day_dir.glob("*.json")):
            if file_path.stem not in day_buckets:
                file_path.unlink(missing_ok=True)
                manifests_deleted += 1

    for day_key, entries in sorted(day_buckets.items()):
        entries.sort(key=lambda e: e.get("lastUpdatedAt", ""), reverse=True)
        atomic_write_json(
            by_day_dir / f"{day_key}.json",
            {
                "date": day_key,
                "generatedAt": iso_z(now),
                "entries": entries,
            },
        )

    latest_entries.sort(key=lambda e: e.get("lastUpdatedAt", ""), reverse=True)
    atomic_write_json(DATA_DIR / "index" / "cve-lookup.json", cve_lookup)
    atomic_write_json(
        DATA_DIR / "index" / "latest.json",
        {
            "generatedAt": iso_z(now),
            "retentionDays": retention_days,
            "counts": {
                "total": len(latest_entries),
                "cves": len(all_cves),
                "articles": len(all_articles),
            },
            "days": sorted(day_buckets.keys(), reverse=True),
            "entries": latest_entries,
        },
    )

    # Build prebuilt time window snapshots (3h, 6h, 12h, 24h, 72h, 168h)
    for hrs in prebuilt_windows:
        win_start = now - timedelta(hours=hrs)
        win_cves = [r for r in all_cves if parse_iso(r.get("lastUpdatedAt") or r.get("publishedAt")) >= win_start]
        win_arts = [r for r in all_articles if parse_iso(r.get("lastUpdatedAt") or r.get("publishedAt")) >= win_start]
        win_cves.sort(key=lambda r: r.get("lastUpdatedAt", ""), reverse=True)
        win_arts.sort(key=lambda r: r.get("lastUpdatedAt", ""), reverse=True)
        atomic_write_json(
            DATA_DIR / "windows" / f"{hrs}h.json",
            {
                "windowHours": hrs,
                "timeField": "updated",
                "generatedAt": iso_z(now),
                "windowStart": iso_z(win_start),
                "windowEnd": iso_z(now),
                "counts": {
                    "total": len(win_cves) + len(win_arts),
                    "cves": len(win_cves),
                    "articles": len(win_arts),
                },
                "cves": win_cves,
                "articles": win_arts,
            },
        )

    # Clean empty subdirectories under cves/, articles/, runs/
    for parent in (cves_dir, articles_dir, runs_dir):
        if not parent.exists():
            continue
        for dir_path in sorted(parent.rglob("*"), reverse=True):
            if dir_path.is_dir() and not any(dir_path.iterdir()):
                dir_path.rmdir()

    return {
        "retentionDays": retention_days,
        "cutoffIso": iso_z(cutoff),
        "cvesDeleted": cves_deleted,
        "articlesDeleted": articles_deleted,
        "manifestsDeleted": manifests_deleted,
        "runsDeleted": runs_deleted,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run full ThreatPulse RSS CI/CD pipeline.")
    parser.add_argument("--hours", type=float, default=None, help="Lookback window X in hours.")
    parser.add_argument("--trigger", type=str, default="cron", choices=["cron", "manual", "api"])
    parser.add_argument("--config", type=str, default=str(DEFAULT_CONFIG_PATH))
    args = parser.parse_args()

    with Path(args.config).resolve().open("r", encoding="utf-8") as fh:
        config = json.load(fh)

    hours = float(args.hours if args.hours is not None else config.get("defaultHours", 24))
    started_dt = utc_now()
    run_id = started_dt.strftime("%Y-%m-%dT%H%MZ")
    run_started = time.monotonic()

    runner = FallbackRunner(config)
    extraction_schema = build_extraction_schema(config)

    fetch_data = fetch_all_feeds(config, hours)
    feed_results = fetch_data["feedResults"]
    articles_by_source = fetch_data["articlesBySource"]

    source_agents: list[dict[str, Any]] = []
    dedup_actions: list[dict[str, Any]] = []
    extracted_cves_by_id: dict[str, list[dict[str, Any]]] = {}
    extracted_articles: list[dict[str, Any]] = []

    cves_created = 0
    cves_updated = 0
    cves_skipped = 0
    articles_saved = 0
    duplicates_merged = 0
    had_failure = False

    # Step 2: Independent per-source extraction agents
    for source_id, payload in articles_by_source.items():
        source_name = payload["sourceName"]
        src_articles = payload["articles"]
        agent_start = time.monotonic()
        input_json = json.dumps(src_articles, ensure_ascii=False)
        sys_inst = (
            "You are a cybersecurity threat intelligence extraction agent. "
            "Analyze ONLY the provided articles from one RSS source. "
            "Read each article summary/full text carefully (and check `detectedCveIds` as a hint). "
            "IMPORTANT: If a single article describes multiple CVEs (e.g. 2, 3, or 4 vulnerabilities in one post), emit a SEPARATE object in `cves` for EVERY distinct CVE described in that article body, each with the same `sourceUrl`. Do NOT stop after the first CVE. "
            "For every article that does NOT primarily report a specific CVE ID (e.g. breaches, malware campaigns, ransomware, threat actors, policy, research), "
            "emit an object in `articles` following the exact JSON schema — never drop informational news articles. "
            "Do not invent CVE IDs, CVSS scores, or patch versions not supported by the text."
        )
        try:
            res = runner.execute_json(
                agent=f"extract:{source_id}",
                task_label=f"Extract {source_name} ({len(src_articles)} articles)",
                system_instruction=sys_inst,
                prompt=f"Extract structured CVE records and informational security news articles from these {source_name} RSS items:\n\n{input_json}",
                schema=extraction_schema,
            )
            data = res["data"]
            url_map = {a["url"]: a for a in src_articles}
            cves_out = data.get("cves") or []
            arts_out = data.get("articles") or []

            for cve in cves_out:
                cid = str(cve.get("cveId", "")).strip().upper()
                if not CVE_PATTERN.match(cid):
                    continue
                src_url = str(cve.get("sourceUrl") or "").strip()
                orig = url_map.get(src_url) or src_articles[0]
                cve["cveId"] = cid
                cve.pop("sourceUrl", None)
                extracted_cves_by_id.setdefault(cid, []).append(
                    {
                        "record": cve,
                        "source": {
                            "sourceId": source_id,
                            "sourceName": source_name,
                            "title": orig["title"],
                            "url": orig["url"],
                            "publishedAt": orig["publishedAt"] or iso_z(started_dt),
                        },
                    }
                )

            for art in arts_out:
                src_url = str(art.get("sourceUrl") or "").strip()
                orig = url_map.get(src_url) or src_articles[0]
                art.pop("sourceUrl", None)
                extracted_articles.append(
                    {
                        "record": art,
                        "source": {
                            "sourceId": source_id,
                            "sourceName": source_name,
                            "title": orig["title"],
                            "url": orig["url"],
                            "publishedAt": orig["publishedAt"] or iso_z(started_dt),
                        },
                    }
                )

            source_agents.append(
                {
                    "sourceId": source_id,
                    "sourceName": source_name,
                    "articleInputCount": len(src_articles),
                    "cvesExtracted": len(cves_out),
                    "articlesExtracted": len(arts_out),
                    "status": "succeeded",
                    "usedModel": res["model"],
                    "usedKeySlot": res["keySlot"],
                    "usedRerun": res["usedRerun"],
                    "attemptCount": res["attemptCount"],
                    "durationMs": int((time.monotonic() - agent_start) * 1000),
                }
            )
        except Exception as exc:  # noqa: BLE001
            had_failure = True
            source_agents.append(
                {
                    "sourceId": source_id,
                    "sourceName": source_name,
                    "articleInputCount": len(src_articles),
                    "cvesExtracted": 0,
                    "articlesExtracted": 0,
                    "status": "failed",
                    "attemptCount": len(runner.models) * len(runner.key_env_vars) * (2 if runner.rerun_on_exhaustion else 1),
                    "error": str(exc)[:300],
                    "durationMs": int((time.monotonic() - agent_start) * 1000),
                }
            )

    # Step 3a: Deduplicate CVEs & AI-update existing CVE records in place
    cve_merge_schema = config["cveSchema"]
    for cid, items in extracted_cves_by_id.items():
        rel_path = cve_rel_path(cid)
        file_path = ROOT_DIR / rel_path
        existing = read_json(file_path)

        # Deduplicate incoming items by source URL
        unique_incoming: list[dict[str, Any]] = []
        seen_in = set()
        for it in items:
            u = it["source"]["url"]
            if u not in seen_in:
                seen_in.add(u)
                unique_incoming.append(it)

        if existing:
            existing_urls = {s.get("url") for s in existing.get("sources") or []}
            new_items = [it for it in unique_incoming if it["source"]["url"] not in existing_urls]
            if not new_items:
                cves_skipped += 1
                dedup_actions.append(
                    {
                        "recordType": "cve",
                        "id": cid,
                        "action": "skipped_existing",
                        "sourcesCount": len(existing_urls),
                        "note": "All incoming source URLs already merged in canonical record.",
                    }
                )
                continue

            try:
                res = runner.execute_json(
                    agent=f"update:{cid}",
                    task_label=f"Update existing {cid} with {len(new_items)} new source(s)",
                    system_instruction=(
                        "You are a threat intelligence record merge agent. "
                        "Merge the existing canonical CVE record with new extracted updates into ONE authoritative record strictly matching the schema. "
                        "Preserve verified earlier details, add newly confirmed patches/CVSS/exploitation/KEV status, resolve conflicts conservatively, and avoid losing facts."
                    ),
                    prompt=json.dumps({"existingRecord": existing, "newExtractions": new_items}, ensure_ascii=False),
                    schema=cve_merge_schema,
                )
                merged = res["data"]
                merged["cveId"] = cid
                now_iso = iso_z(utc_now())
                merged_sources = list(existing.get("sources") or []) + [it["source"] for it in new_items]
                earliest_pub = min(s.get("publishedAt", now_iso) for s in merged_sources)
                changelog = list(existing.get("changelog") or [])
                changelog.append(
                    {
                        "timestamp": now_iso,
                        "action": "updated",
                        "summary": f"Updated with {len(new_items)} new source report(s).",
                        "sourcesAdded": [it["source"]["sourceName"] for it in new_items],
                    }
                )
                cvss_val, sev_val = normalize_cve_rating(merged)
                final_rec = {
                    **merged,
                    "cvssScore": cvss_val,
                    "severity": sev_val,
                    "recordType": "cve",
                    "sources": merged_sources,
                    "sourceCount": len(merged_sources),
                    "wasDeduplicated": len(merged_sources) > 1,
                    "revision": int(existing.get("revision", 1)) + 1,
                    "publishedAt": earliest_pub,
                    "lastUpdatedAt": now_iso,
                    "changelog": changelog,
                    "path": rel_path,
                }
                atomic_write_json(file_path, final_rec)
                cves_updated += 1
                duplicates_merged += len(new_items)
                dedup_actions.append(
                    {
                        "recordType": "cve",
                        "id": cid,
                        "action": "updated",
                        "sourcesCount": len(merged_sources),
                        "note": f"Updated canonical record from rev {existing.get('revision', 1)} to {final_rec['revision']}.",
                        "usedModel": res["model"],
                        "usedKeySlot": res["keySlot"],
                        "usedRerun": res["usedRerun"],
                    }
                )
            except Exception as exc:  # noqa: BLE001
                had_failure = True
                dedup_actions.append(
                    {
                        "recordType": "cve",
                        "id": cid,
                        "action": "updated",
                        "sourcesCount": len(existing.get("sources") or []),
                        "note": f"Update failed: {str(exc)[:180]}",
                    }
                )
        elif len(unique_incoming) > 1:
            try:
                res = runner.execute_json(
                    agent=f"dedup:{cid}",
                    task_label=f"Deduplicate {cid} across {len(unique_incoming)} sources",
                    system_instruction=(
                        "You are a threat intelligence deduplication agent. "
                        "Multiple sources reported the same CVE. Merge them into ONE authoritative canonical record strictly matching the schema. "
                        "Combine affected products, patches, remediation, and tags cleanly without duplication."
                    ),
                    prompt=json.dumps({"cveId": cid, "extractions": unique_incoming}, ensure_ascii=False),
                    schema=cve_merge_schema,
                )
                merged = res["data"]
                merged["cveId"] = cid
                now_iso = iso_z(utc_now())
                merged_sources = [it["source"] for it in unique_incoming]
                earliest_pub = min(s.get("publishedAt", now_iso) for s in merged_sources)
                cvss_val, sev_val = normalize_cve_rating(merged)
                final_rec = {
                    **merged,
                    "cvssScore": cvss_val,
                    "severity": sev_val,
                    "recordType": "cve",
                    "sources": merged_sources,
                    "sourceCount": len(merged_sources),
                    "wasDeduplicated": True,
                    "revision": 1,
                    "publishedAt": earliest_pub,
                    "lastUpdatedAt": now_iso,
                    "changelog": [
                        {
                            "timestamp": now_iso,
                            "action": "deduplicated",
                            "summary": f"Merged {len(merged_sources)} independent source reports into one record.",
                            "sourcesAdded": [s["sourceName"] for s in merged_sources],
                        }
                    ],
                    "path": rel_path,
                }
                atomic_write_json(file_path, final_rec)
                cves_created += 1
                duplicates_merged += len(merged_sources) - 1
                dedup_actions.append(
                    {
                        "recordType": "cve",
                        "id": cid,
                        "action": "deduplicated",
                        "sourcesCount": len(merged_sources),
                        "note": f"Deduplicated across {len(merged_sources)} sources.",
                        "usedModel": res["model"],
                        "usedKeySlot": res["keySlot"],
                        "usedRerun": res["usedRerun"],
                    }
                )
            except Exception as exc:  # noqa: BLE001
                had_failure = True
                dedup_actions.append(
                    {
                        "recordType": "cve",
                        "id": cid,
                        "action": "deduplicated",
                        "sourcesCount": len(unique_incoming),
                        "note": f"Dedup failed: {str(exc)[:180]}",
                    }
                )
        else:
            only = unique_incoming[0]
            now_iso = iso_z(utc_now())
            cvss_val, sev_val = normalize_cve_rating(only["record"])
            final_rec = {
                **only["record"],
                "cvssScore": cvss_val,
                "severity": sev_val,
                "recordType": "cve",
                "cveId": cid,
                "sources": [only["source"]],
                "sourceCount": 1,
                "wasDeduplicated": False,
                "revision": 1,
                "publishedAt": only["source"]["publishedAt"],
                "lastUpdatedAt": now_iso,
                "changelog": [
                    {
                        "timestamp": now_iso,
                        "action": "created",
                        "summary": f"Created from {only['source']['sourceName']}.",
                        "sourcesAdded": [only["source"]["sourceName"]],
                    }
                ],
                "path": rel_path,
            }
            atomic_write_json(file_path, final_rec)
            cves_created += 1
            dedup_actions.append(
                {
                    "recordType": "cve",
                    "id": cid,
                    "action": "created",
                    "sourcesCount": 1,
                    "note": f"Created from {only['source']['sourceName']}.",
                }
            )

    # Step 3b: Store informational news articles (separate format, never dropped)
    for item in extracted_articles:
        src = item["source"]
        rec = item["record"]
        rel_path = article_rel_path(src["publishedAt"], src["sourceId"], src["url"])
        file_path = ROOT_DIR / rel_path
        if file_path.exists():
            continue
        now_iso = iso_z(utc_now())
        art_id = f"ART-{url_hash(src['url']).upper()}"
        final_art = {
            **rec,
            "recordType": "article",
            "id": art_id,
            "sources": [src],
            "sourceCount": 1,
            "wasDeduplicated": False,
            "revision": 1,
            "publishedAt": src["publishedAt"],
            "lastUpdatedAt": now_iso,
            "path": rel_path,
        }
        atomic_write_json(file_path, final_art)
        articles_saved += 1

    # Step 4: Rebuild indexes, prebuilt windows & prune >30 day files
    finished_dt = utc_now()
    prune_summary = rebuild_indexes_and_windows(config, finished_dt)
    files_pruned = (
        prune_summary["cvesDeleted"]
        + prune_summary["articlesDeleted"]
        + prune_summary["manifestsDeleted"]
        + prune_summary["runsDeleted"]
    )

    overall_status = "succeeded"
    if had_failure and (cves_created + cves_updated + articles_saved == 0):
        overall_status = "failed"
    elif had_failure:
        overall_status = "partial"

    run_log = {
        "runId": run_id,
        "trigger": args.trigger,
        "status": overall_status,
        "startedAt": iso_z(started_dt),
        "finishedAt": iso_z(finished_dt),
        "durationMs": int((time.monotonic() - run_started) * 1000),
        "hoursWindow": hours,
        "configSnapshot": {
            "fallbackModels": runner.models,
            "keySlots": [{"slot": s["slot"], "configured": s["configured"]} for s in runner.key_slots()],
            "fallbackOrder": runner.fallback_order,
            "rerunOnExhaustion": runner.rerun_on_exhaustion,
            "retentionDays": int(config.get("retentionDays", 30)),
        },
        "counts": {
            "feedsAttempted": sum(1 for f in feed_results if f["status"] != "skipped"),
            "feedsSucceeded": sum(1 for f in feed_results if f["status"] == "ok"),
            "articlesScanned": fetch_data["totalArticlesMatched"],
            "cvesCreated": cves_created,
            "cvesUpdated": cves_updated,
            "cvesSkippedUnchanged": cves_skipped,
            "articlesSaved": articles_saved,
            "duplicatesMerged": duplicates_merged,
            "filesPruned": files_pruned,
            "totalAiAttempts": len(runner.attempts),
            "rerunTriggered": runner.rerun_triggered,
        },
        "feedResults": feed_results,
        "sourceAgents": source_agents,
        "dedupActions": dedup_actions,
        "pruneSummary": prune_summary,
        "attempts": runner.attempts,
    }

    run_path = DATA_DIR / "runs" / f"{started_dt.year:04d}" / f"{started_dt.month:02d}" / f"{run_id}.json"
    atomic_write_json(run_path, run_log)

    # Emit compact summary to stdout for GitHub Actions logs
    print(json.dumps({"runId": run_id, "status": overall_status, "counts": run_log["counts"]}, indent=2))
    return 0 if overall_status != "failed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
