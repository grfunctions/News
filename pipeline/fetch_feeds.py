#!/usr/bin/env python3
"""
Policy-compliant stdlib-only RSS / Atom scraper for ThreatPulse RSS.

Usage:
  python3 pipeline/fetch_feeds.py --hours 24
  python3 pipeline/fetch_feeds.py --hours 12 --config config/pipeline.config.json
"""

from __future__ import annotations

import argparse
import email.utils
import gzip
import html
import ipaddress
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any


ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = ROOT_DIR / "config" / "pipeline.config.json"

HTML_TAG_RE = re.compile(r"<[^>]+>")
WHITESPACE_RE = re.compile(r"\s+")
CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def is_safe_public_url(url: str) -> tuple[bool, str]:
    """Validate URL scheme is http/https and target host is not loopback/private/metadata."""
    try:
        parsed = urllib.parse.urlparse(url.strip())
    except ValueError:
        return False, "Malformed URL"

    if parsed.scheme not in ("http", "https"):
        return False, f"Disallowed scheme: {parsed.scheme}"

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        return False, "Missing hostname"

    if hostname in ("localhost", "metadata.google.internal"):
        return False, "Blocked internal host"

    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        return False, f"DNS resolution failed: {exc}"

    for info in infos:
        raw_ip = info[4][0]
        try:
            ip = ipaddress.ip_address(raw_ip)
            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_reserved
                or ip.is_multicast
            ):
                return False, f"Blocked non-public IP: {raw_ip}"
        except ValueError:
            return False, f"Invalid resolved IP: {raw_ip}"

    return True, ""


def strip_html(raw: str) -> str:
    if not raw:
        return ""
    text = html.unescape(raw)
    text = HTML_TAG_RE.sub(" ", text)
    text = html.unescape(text)
    text = WHITESPACE_RE.sub(" ", text).strip()
    return text


def local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1].lower()
    return tag.lower()


def parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    raw = value.strip()
    if not raw:
        return None

    # RFC 2822 / RSS pubDate
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (TypeError, ValueError):
        pass

    # ISO-8601 / Atom updated / published
    iso_candidate = raw.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    # Common date-only fallback
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    return None


def find_child_text(el: ET.Element, *names: str) -> str:
    targets = {n.lower() for n in names}
    for child in el:
        if local_tag(child.tag) in targets:
            text = "".join(child.itertext()).strip()
            if text:
                return text
    return ""


def find_atom_link(el: ET.Element) -> str:
    fallback = ""
    for child in el:
        if local_tag(child.tag) == "link":
            href = (child.attrib.get("href") or "").strip()
            rel = (child.attrib.get("rel") or "alternate").strip().lower()
            if href:
                if rel == "alternate":
                    return href
                if not fallback:
                    fallback = href
            text = "".join(child.itertext()).strip()
            if text.startswith(("http://", "https://")) and not fallback:
                fallback = text
    return fallback


def parse_feed_xml(xml_bytes: bytes) -> list[dict[str, Any]]:
    # Strip BOM and leading whitespace safely
    cleaned = xml_bytes.lstrip(b"\xef\xbb\xbf \t\r\n")
    root = ET.fromstring(cleaned)
    root_name = local_tag(root.tag)
    items: list[dict[str, Any]] = []

    if root_name == "feed":
        # Atom format
        for entry in root:
            if local_tag(entry.tag) != "entry":
                continue
            title = strip_html(find_child_text(entry, "title"))
            link = find_atom_link(entry)
            published_raw = find_child_text(entry, "published", "updated")
            summary_raw = find_child_text(entry, "content", "summary")
            dt = parse_timestamp(published_raw)
            if not title or not link:
                continue
            summary = strip_html(summary_raw)[:2200]
            items.append(
                {
                    "title": title,
                    "url": link,
                    "publishedAt": dt.isoformat().replace("+00:00", "Z") if dt else None,
                    "publishedTs": dt.timestamp() if dt else None,
                    "summary": summary,
                    "detectedCveIds": sorted({m.upper() for m in CVE_ID_RE.findall(f"{title} {summary}")}),
                }
            )
    else:
        # RSS 2.0 / RDF format
        candidates: list[ET.Element] = []
        for elem in root.iter():
            if local_tag(elem.tag) == "item":
                candidates.append(elem)

        for item in candidates:
            title = strip_html(find_child_text(item, "title"))
            link = find_child_text(item, "link", "guid")
            if link and not link.startswith(("http://", "https://")):
                guid = find_child_text(item, "guid")
                if guid.startswith(("http://", "https://")):
                    link = guid
            published_raw = find_child_text(item, "pubdate", "date", "published", "updated")
            summary_raw = find_child_text(item, "encoded", "description", "summary", "content")
            dt = parse_timestamp(published_raw)
            if not title or not link:
                continue
            summary = strip_html(summary_raw)[:2200]
            items.append(
                {
                    "title": title,
                    "url": link,
                    "publishedAt": dt.isoformat().replace("+00:00", "Z") if dt else None,
                    "publishedTs": dt.timestamp() if dt else None,
                    "summary": summary,
                    "detectedCveIds": sorted({m.upper() for m in CVE_ID_RE.findall(f"{title} {summary}")}),
                }
            )

    return items


SKIP_TAGS = {"script", "style", "noscript", "svg", "nav", "header", "footer", "aside", "form", "iframe", "button"}
BLOCK_TAGS = {"p", "div", "section", "article", "h1", "h2", "h3", "h4", "li", "br", "tr"}


class ArticleBodyParser(HTMLParser):
    """Extract clean article prose while skipping scripts, sidebars, nav, and footers."""

    def __init__(self, target_matchers: list[tuple[str, str]] | None = None) -> None:
        super().__init__(convert_charrefs=True)
        self.target_matchers = target_matchers or []
        self.in_target = not bool(self.target_matchers)
        self.target_depth = 0
        self.skip_depth = 0
        self.parts: list[str] = []

    def _matches_target(self, tag: str, attrs: list[tuple[str, str | None]]) -> bool:
        attr_map = {k.lower(): (v or "").lower() for k, v in attrs}
        for key, needle in self.target_matchers:
            if key == "tag" and tag == needle:
                return True
            if key == "id" and needle in attr_map.get("id", ""):
                return True
            if key == "class" and needle in attr_map.get("class", ""):
                return True
        return False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in SKIP_TAGS:
            self.skip_depth += 1
            return
        if self.target_matchers and not self.in_target and self.skip_depth == 0:
            if self._matches_target(t, attrs):
                self.in_target = True
                self.target_depth = 1
                return
        elif self.target_matchers and self.in_target:
            self.target_depth += 1

        if self.in_target and self.skip_depth == 0 and t in BLOCK_TAGS:
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in SKIP_TAGS:
            if self.skip_depth > 0:
                self.skip_depth -= 1
            return
        if self.target_matchers and self.in_target:
            self.target_depth -= 1
            if self.target_depth <= 0:
                self.in_target = False
                self.target_depth = 0
        if self.in_target and self.skip_depth == 0 and t in BLOCK_TAGS:
            self.parts.append(" ")

    def handle_data(self, data: str) -> None:
        if self.in_target and self.skip_depth == 0:
            cleaned = data.strip()
            if cleaned:
                self.parts.append(cleaned)

    def get_text(self) -> str:
        return WHITESPACE_RE.sub(" ", " ".join(self.parts)).strip()


def extract_article_body_text(html_text: str, max_chars: int = 6500) -> str:
    """Try specific article body containers first, falling back to <article>, <main>, then full cleaned body."""
    strategies: list[list[tuple[str, str]]] = [
        [("id", "articlebody"), ("class", "articlebody")],
        [("class", "article-content"), ("class", "post-content"), ("class", "entry-content"), ("class", "article_body")],
        [("tag", "article")],
        [("tag", "main")],
        [],
    ]
    for matchers in strategies:
        parser = ArticleBodyParser(matchers)
        try:
            parser.feed(html_text)
            text = parser.get_text()
        except Exception:  # noqa: BLE001
            continue
        if len(text) >= 450:
            return text[:max_chars]
    return ""


def fetch_url(url: str, user_agent: str, timeout: int, max_bytes: int = 5 * 1024 * 1024) -> tuple[bytes, int, str]:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": user_agent,
            "Accept": "text/html, application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.8",
            "Accept-Encoding": "gzip, identity",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        status = getattr(resp, "status", 200)
        content_type = (resp.headers.get("Content-Type") or "").lower()
        data = resp.read(max_bytes)
        encoding = (resp.headers.get("Content-Encoding") or "").lower()
        if "gzip" in encoding:
            data = gzip.decompress(data)
        return data, int(status), content_type


def enrich_article_full_text(article: dict[str, Any], user_agent: str, timeout: int) -> dict[str, Any]:
    """Fetch full HTML article text when allowed & reachable; fall back cleanly to RSS summary."""
    url = article["url"]
    if len(article.get("summary", "")) >= 2200:
        # Already full content in RSS feed (e.g., CISA)
        return article

    safe, _ = is_safe_public_url(url)
    if not safe:
        return article

    try:
        raw_bytes, status, content_type = fetch_url(url, user_agent, min(timeout, 10), max_bytes=1500000)
        if status >= 400 or ("html" not in content_type and "xml" not in content_type):
            return article
        html_text = raw_bytes.decode("utf-8", errors="ignore")
        body_text = extract_article_body_text(html_text, max_chars=6500)
        if len(body_text) > len(article.get("summary", "")) + 150:
            article["summary"] = body_text
            article["fullTextFetched"] = True
            article["detectedCveIds"] = sorted(
                {m.upper() for m in CVE_ID_RE.findall(f"{article['title']} {body_text}")}
            )
    except Exception:  # noqa: BLE001
        pass
    return article


def fetch_all_feeds(config: dict[str, Any], hours: float) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=hours)
    cutoff_ts = cutoff.timestamp()

    timeout = int(config.get("requestTimeoutSeconds", 20))
    user_agent = str(config.get("userAgent", "ThreatPulse-RSS-Aggregator/1.0"))
    max_per_feed = int(config.get("maxArticlesPerFeed", 15))
    feeds = config.get("feeds", [])

    feed_results: list[dict[str, Any]] = []
    articles_by_source: dict[str, dict[str, Any]] = {}

    for feed in feeds:
        feed_id = str(feed.get("id", "unknown"))
        feed_name = str(feed.get("name", feed_id))
        url = str(feed.get("url", "")).strip()
        enabled = bool(feed.get("enabled", True))

        if not enabled:
            feed_results.append(
                {
                    "feedId": feed_id,
                    "feedName": feed_name,
                    "url": url,
                    "status": "skipped",
                    "totalItemsInFeed": 0,
                    "matchedInWindow": 0,
                    "durationMs": 0,
                }
            )
            continue

        started = time.monotonic()
        safe, reason = is_safe_public_url(url)
        if not safe:
            feed_results.append(
                {
                    "feedId": feed_id,
                    "feedName": feed_name,
                    "url": url,
                    "status": "error",
                    "error": reason,
                    "totalItemsInFeed": 0,
                    "matchedInWindow": 0,
                    "durationMs": int((time.monotonic() - started) * 1000),
                }
            )
            continue

        try:
            xml_bytes, http_code, _ = fetch_url(url, user_agent, timeout)
            all_items = parse_feed_xml(xml_bytes)

            now_ts = now.timestamp()
            matched: list[dict[str, Any]] = []
            seen_urls: set[str] = set()
            for item in all_items:
                item_url = item["url"]
                if item_url in seen_urls:
                    continue
                pub_ts = item.get("publishedTs")
                if pub_ts is None:
                    # Skip undated entries when strictly querying recent hours
                    continue
                # Guard against future-dated scheduled/sponsored RSS entries (>1h skew)
                if pub_ts > now_ts + 3600:
                    continue
                if pub_ts >= cutoff_ts:
                    seen_urls.add(item_url)
                    matched.append(
                        {
                            "sourceId": feed_id,
                            "sourceName": feed_name,
                            "title": item["title"],
                            "url": item_url,
                            "publishedAt": item["publishedAt"],
                            "summary": item["summary"],
                            "detectedCveIds": item["detectedCveIds"],
                            "fullTextFetched": False,
                        }
                    )

            matched.sort(key=lambda x: x["publishedAt"] or "", reverse=True)
            matched = matched[:max_per_feed]

            # Fetch full article bodies concurrently so multi-CVE stories aren't truncated at 380 chars
            if matched:
                with ThreadPoolExecutor(max_workers=min(6, len(matched))) as pool:
                    futures = [pool.submit(enrich_article_full_text, art, user_agent, timeout) for art in matched]
                    for fut in as_completed(futures):
                        try:
                            fut.result()
                        except Exception:  # noqa: BLE001
                            pass

            duration_ms = int((time.monotonic() - started) * 1000)
            feed_results.append(
                {
                    "feedId": feed_id,
                    "feedName": feed_name,
                    "url": url,
                    "status": "ok",
                    "httpCode": http_code,
                    "totalItemsInFeed": len(all_items),
                    "matchedInWindow": len(matched),
                    "durationMs": duration_ms,
                }
            )
            if matched:
                articles_by_source[feed_id] = {
                    "sourceId": feed_id,
                    "sourceName": feed_name,
                    "articles": matched,
                }

        except urllib.error.HTTPError as exc:
            feed_results.append(
                {
                    "feedId": feed_id,
                    "feedName": feed_name,
                    "url": url,
                    "status": "error",
                    "httpCode": exc.code,
                    "error": f"HTTP {exc.code}: {exc.reason}",
                    "totalItemsInFeed": 0,
                    "matchedInWindow": 0,
                    "durationMs": int((time.monotonic() - started) * 1000),
                }
            )
        except Exception as exc:  # noqa: BLE001
            feed_results.append(
                {
                    "feedId": feed_id,
                    "feedName": feed_name,
                    "url": url,
                    "status": "error",
                    "error": str(exc)[:300],
                    "totalItemsInFeed": 0,
                    "matchedInWindow": 0,
                    "durationMs": int((time.monotonic() - started) * 1000),
                }
            )

    total_articles = sum(len(v["articles"]) for v in articles_by_source.values())
    return {
        "fetchedAt": now.isoformat().replace("+00:00", "Z"),
        "cutoffIso": cutoff.isoformat().replace("+00:00", "Z"),
        "hoursWindow": hours,
        "totalArticlesMatched": total_articles,
        "feedResults": feed_results,
        "articlesBySource": articles_by_source,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch security RSS/Atom feeds within last X hours.")
    parser.add_argument("--hours", type=float, default=None, help="Lookback window in hours.")
    parser.add_argument("--config", type=str, default=str(DEFAULT_CONFIG_PATH), help="Path to pipeline.config.json.")
    args = parser.parse_args()

    config_path = Path(args.config).resolve()
    with config_path.open("r", encoding="utf-8") as fh:
        config = json.load(fh)

    hours = float(args.hours if args.hours is not None else config.get("defaultHours", 24))
    max_hours = float(config.get("maxHours", 720))
    hours = max(0.5, min(hours, max_hours))

    result = fetch_all_feeds(config, hours)
    json.dump(result, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
