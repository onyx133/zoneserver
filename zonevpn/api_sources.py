"""Scheduled public subscription APIs, with persistent cache and cooldown.

No device impersonation, private-app request signing or response decryption.
Only public GET subscriptions (text, base64 or share-link JSON) are supported.
The primary fetches; a fresh primary replica supplies the backup's cache.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import random
import re
import time
from email.utils import parsedate_to_datetime

import aiohttp

from . import source_store, sources, state
from .links import dedup_key, parse_link

log = logging.getLogger("zonevpn.api_sources")
MAX_SOURCES = 8
MAX_CACHE_BYTES = 2 * 1024 * 1024
MAX_LINK_BYTES = 512 * 1024
REPLICA_FRESH_SECONDS = 900


def validate_items(items):
    if not isinstance(items, list) or len(items) > MAX_SOURCES:
        raise ValueError("At most 8 API sources are supported.")
    result, seen, urls = [], set(), set()
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Invalid API source settings.")
        sid, name = item.get("id"), item.get("name")
        if (not isinstance(sid, str) or not re.fullmatch(r"[a-z0-9_-]{1,32}", sid)
                or sid in seen or not isinstance(name, str) or not name.strip()
                or len(name) > 80 or any(ord(c) < 32 for c in name)):
            raise ValueError("Invalid or duplicate API source name/id.")
        interval, stale = item.get("refresh_minutes", 60), item.get("stale_hours", 24)
        if type(interval) is not int or not 10 <= interval <= 1440:
            raise ValueError("Refresh interval must be 10 to 1440 minutes.")
        if type(stale) is not int or not 1 <= stale <= 72:
            raise ValueError("Cached fallback must be 1 to 72 hours.")
        enabled, url = item.get("enabled", True), item.get("url", "")
        if type(enabled) is not bool or not isinstance(url, str):
            raise ValueError("Invalid API source settings.")
        url = source_store.normalize_url(url) if url.strip() else ""
        if url and enabled and url in urls:
            raise ValueError("An enabled API source already uses this URL.")
        if url and enabled:
            urls.add(url)
        result.append(dict(id=sid, name=name.strip(), url=url, enabled=enabled,
                           refresh_minutes=interval, stale_hours=stale))
        seen.add(sid)
    return result


def read_store():
    path = state.STATE_DIR / "api_sources.json"
    try:
        if path.stat().st_size > 32768:
            raise ValueError("Saved API source settings are too large.")
        return validate_items(json.loads(path.read_text(encoding="utf-8")))
    except FileNotFoundError:
        return []


def write_store(items):
    state._atomic_write(state.STATE_DIR / "api_sources.json",
                        json.dumps(validate_items(items), ensure_ascii=True))


def effective(configured):
    from . import replica
    primary = replica.read()
    inherited = validate_items(primary.get("api_sources", configured))
    overlay = read_store()
    merged = {s["id"]: s for s in inherited}
    merged.update({s["id"]: s for s in overlay})
    return validate_items(list(merged.values()))


def _endpoint(item):
    return hashlib.sha256(item["url"].encode()).hexdigest()


def validate_record(value):
    if not isinstance(value, dict):
        raise ValueError("Invalid API cache.")
    if not isinstance(value.get("endpoint"), str) or not re.fullmatch(r"[a-f0-9]{64}", value["endpoint"]):
        raise ValueError("Invalid API cache endpoint.")
    for key in ("last_attempt", "last_success", "changed_at", "next_check_at", "failures"):
        val = value.get(key, 0)
        if type(val) not in (int, float) or not math.isfinite(val) or val < 0:
            raise ValueError("Invalid API cache timestamp.")
    links = value.get("links", [])
    if (not isinstance(links, list) or len(links) > sources.MAX_LINKS
            or any(not isinstance(s, str) or len(s) > sources.MAX_LINK for s in links)
            or sum(len(s.encode()) for s in links) > MAX_LINK_BYTES):
        raise ValueError("API cache exceeds link limits.")
    validators = value.get("validators", {})
    if (not isinstance(validators, dict) or set(validators) - {"If-None-Match", "If-Modified-Since"}
            or any(not isinstance(v, str) or len(v) > 8192 for v in validators.values())):
        raise ValueError("Invalid API cache validators.")
    for key in ("imported_snapshot", "allow_plaintext"):
        if key in value and type(value[key]) is not bool:
            raise ValueError("Invalid API cache snapshot flags.")
    provider = value.get("managed_provider", "")
    if not isinstance(provider, str) or (provider and not re.fullmatch(r"[a-z0-9_-]{1,32}", provider)):
        raise ValueError("Invalid managed API provider.")
    label = value.get("snapshot_label", "")
    if not isinstance(label, str) or len(label) > 160 or any(ord(c) < 32 for c in label):
        raise ValueError("Invalid API cache snapshot label.")
    if len(json.dumps(value, ensure_ascii=False).encode()) > MAX_CACHE_BYTES:
        raise ValueError("API cache is too large.")
    return value


def read_record(item):
    path = state.STATE_DIR / f"api-cache-{item['id']}.json"
    try:
        if path.stat().st_size > MAX_CACHE_BYTES:
            return {}
        record = validate_record(json.loads(path.read_text(encoding="utf-8")))
        return record if record["endpoint"] == _endpoint(item) else {}
    except (OSError, ValueError, TypeError):
        return {}


def _save(item, record):
    validate_record(record)
    state._atomic_write(state.STATE_DIR / f"api-cache-{item['id']}.json",
                        json.dumps(record, ensure_ascii=False))


def _usable(item, record, now):
    has_source = bool(item["url"]) or record.get("imported_snapshot") is True
    if not item["enabled"] or not has_source or not record.get("last_success"):
        return []
    if now - record["last_success"] > item["stale_hours"] * 3600:
        return []
    return record.get("links", [])


def health(item, record, now=None):
    now = time.time() if now is None else now
    status = record.get("status", "waiting")
    message = record.get("message", "Awaiting next collection cycle")
    if not item["enabled"]:
        status, message = "disabled", "Source is paused"
    usable = _usable(item, record, now)
    if item["enabled"] and not item["url"]:
        if record.get("managed_provider"):
            if not usable:
                if status in ("requesting", "rate_limited", "access_denied", "error"):
                    pass
                elif record.get("last_success"):
                    status = "provider_stale"
                    message = "Managed provider cache expired; fresh configs are required."
                elif status not in ("requesting", "rate_limited", "access_denied", "error"):
                    status = "setup_required"
                    message = "Managed provider has not completed a successful refresh."
        elif record.get("imported_snapshot") is True:
            if usable:
                status = "snapshot_active"
                message = record.get("message", "Imported snapshot is active; no remote requests are sent")
            else:
                status = "snapshot_expired"
                message = "Imported snapshot expired; import a fresh capture. No remote requests are sent."
        else:
            status = "setup_required"
            message = "A public subscription URL is required; cached private-app routes are not a usable API. No requests are sent."
    expired = bool(record.get("links")) and not usable and item["enabled"] and (
        bool(item["url"]) or record.get("imported_snapshot") is True)
    return dict(status=status, message=message, links=len(usable),
                last_attempt=record.get("last_attempt", 0),
                last_success=record.get("last_success", 0),
                changed_at=record.get("changed_at", 0),
                next_check_at=record.get("next_check_at", 0),
                failures=record.get("failures", 0),
                managed_provider=record.get("managed_provider", ""),
                using_cached=bool(usable) and status != "ok", expired=expired)


def _managed_base(item, previous, provider, allow_plaintext):
    item = validate_items([item])[0]
    if item["url"]:
        raise ValueError("Managed providers require a source with no public URL.")
    if not isinstance(provider, str) or not re.fullmatch(r"[a-z0-9_-]{1,32}", provider):
        raise ValueError("Invalid managed provider name.")
    record = dict(previous)
    record.update(
        endpoint=_endpoint(item), validators={}, imported_snapshot=True,
        managed_provider=provider, allow_plaintext=bool(allow_plaintext),
        snapshot_label=f"{provider} managed provider",
    )
    record.setdefault("links", [])
    record.setdefault("digest", "")
    record.setdefault("last_attempt", 0)
    record.setdefault("last_success", 0)
    record.setdefault("changed_at", 0)
    record.setdefault("next_check_at", 0)
    record.setdefault("failures", 0)
    return item, record


def adopt_managed_cache(item, next_check_at, *, provider="kai", allow_plaintext=False):
    """Turn an already reviewed cache into a scheduled provider cache without a request."""
    previous = read_record(item)
    item, record = _managed_base(item, previous, provider, allow_plaintext)
    record.update(status="ok", message="Fresh cache active; managed refresh scheduled",
                  next_check_at=float(next_check_at))
    _save(item, record)
    return record


def begin_managed_refresh(item, attempted_at, next_check_at, *, provider="kai",
                          allow_plaintext=False):
    """Persist the cooldown before a managed provider sends any network request."""
    previous = read_record(item)
    item, record = _managed_base(item, previous, provider, allow_plaintext)
    record.update(last_attempt=float(attempted_at), next_check_at=float(next_check_at),
                  status="requesting", message="Managed provider refresh in progress")
    _save(item, record)
    return record


def finish_managed_refresh(item, raw_links, completed_at, next_check_at, *, provider="kai",
                           allow_plaintext=False):
    item = validate_items([item])[0]
    links = extract_links("\n".join(raw_links))
    digest = hashlib.sha256("\n".join(links).encode()).hexdigest()
    previous = read_record(item)
    item, record = _managed_base(item, previous, provider, allow_plaintext)
    changed = digest != previous.get("digest")
    record.update(
        links=links, digest=digest, last_attempt=float(completed_at),
        last_success=float(completed_at),
        changed_at=float(completed_at) if changed else previous.get("changed_at", float(completed_at)),
        next_check_at=float(next_check_at), failures=0, status="ok",
        message="Fresh provider configs installed" if changed else "Provider configs unchanged",
    )
    _save(item, record)
    return record


def fail_managed_refresh(item, attempted_at, next_check_at, status, message, *,
                         provider="kai", allow_plaintext=False):
    if status not in ("error", "rate_limited", "access_denied"):
        raise ValueError("Invalid managed provider failure status.")
    if (not isinstance(message, str) or not message.strip() or len(message) > 160
            or any(ord(char) < 32 for char in message)):
        raise ValueError("Invalid managed provider failure message.")
    previous = read_record(item)
    item, record = _managed_base(item, previous, provider, allow_plaintext)
    record.update(last_attempt=float(attempted_at), next_check_at=float(next_check_at),
                  failures=min(16, int(previous.get("failures", 0)) + 1),
                  status=status, message=message.strip())
    _save(item, record)
    return record


def import_snapshot(item, raw_links, captured_at, *, label="Imported snapshot",
                    allow_plaintext=False):
    """Install an operator-provided capture without pretending it is a live API.

    The source must have a blank URL, so the scheduled collector can never send
    requests on behalf of the captured client. The normal stale-cache limit,
    parsing, endpoint de-duplication, quality tests and publication fencing still
    apply. Plaintext transport is opt-in and remains visibly marked downstream.
    """
    item = validate_items([item])[0]
    if item["url"]:
        raise ValueError("Snapshot import is only allowed for a source with no URL.")
    if type(captured_at) not in (int, float) or not math.isfinite(captured_at) or captured_at <= 0:
        raise ValueError("Invalid snapshot capture time.")
    now = time.time()
    if captured_at > now + 300:
        raise ValueError("Snapshot capture time is in the future.")
    if not isinstance(label, str) or not label.strip() or len(label.strip()) > 160:
        raise ValueError("Invalid snapshot label.")
    links = extract_links("\n".join(raw_links))
    digest = hashlib.sha256("\n".join(links).encode()).hexdigest()
    previous = read_record(item)
    changed = digest != previous.get("digest")
    record = dict(
        endpoint=_endpoint(item), links=links, validators={}, digest=digest,
        last_attempt=0, last_success=float(captured_at),
        changed_at=float(captured_at) if changed else previous.get("changed_at", float(captured_at)),
        next_check_at=0, failures=0, status="snapshot_active",
        message=f"{label.strip()} is active; no remote requests are sent",
        imported_snapshot=True, allow_plaintext=bool(allow_plaintext),
        snapshot_label=label.strip(),
    )
    _save(item, record)
    return record


def extract_links(text):
    """Accept share links only. Never flatten arbitrary native Xray configs."""
    text = text.strip()
    if text.startswith(("{", "[")):
        try:
            value = json.loads(text)
        except (ValueError, RecursionError):
            raise ValueError("Invalid subscription JSON") from None
        # A small documented envelope; no recursive walk of unrelated fields.
        if isinstance(value, dict):
            value = next((value[k] for k in ("configs", "links", "servers", "raw") if k in value), None)
        if isinstance(value, str):
            text = value
        elif isinstance(value, list) and len(value) <= sources.MAX_LINKS:
            rows = []
            for row in value:
                if isinstance(row, dict):
                    row = row.get("config") or row.get("link")
                if isinstance(row, str):
                    rows.append(row)
            text = "\n".join(rows)
        else:
            raise ValueError("Expected a JSON share-link list or raw subscription")
    text = sources._maybe_base64_subscription(text)
    accepted, seen, size = [], set(), 0
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith(sources._PREFIXES):
            continue
        if len(line) > sources.MAX_LINK:
            raise ValueError("Subscription contains an oversized link")
        node = parse_link(line)
        key = dedup_key(node) if node is not None else None
        if key is not None and key not in seen:
            size += len(line.encode())
            if size > MAX_LINK_BYTES or len(accepted) >= sources.MAX_LINKS:
                raise ValueError("API subscription exceeds cache limits")
            seen.add(key)
            accepted.append(line)
    if not accepted:
        raise ValueError("No valid vmess/vless/trojan/ss share links in response")
    return accepted


def _retry_after(value, now):
    if not value:
        return now
    try:
        seconds = int(value)
        return now + max(0, seconds) if seconds < 10**12 else now + 10**12
    except (ValueError, TypeError):
        try:
            return max(now, parsedate_to_datetime(value).timestamp())
        except (ValueError, TypeError, OverflowError):
            return now


async def _refresh(session, item, record):
    now = time.time()
    interval = item["refresh_minutes"] * 60
    record = dict(record, endpoint=_endpoint(item), last_attempt=now,
                  next_check_at=now + interval, status="requesting", message="Request started")
    # Persist before making the request: restart/cancellation cannot retry in a loop.
    _save(item, record)
    try:
        text, validators = await asyncio.wait_for(
            sources._download(session, item["url"], record.get("validators", {})), sources.FETCH_TIMEOUT)
        if text is None:
            if not record.get("links"):
                raise ValueError("HTTP 304 without a cached subscription")
            links, validators = record["links"], record.get("validators", {})
        else:
            links = extract_links(text)
        digest = hashlib.sha256("\n".join(links).encode()).hexdigest()
        now = time.time()
        changed = digest != record.get("digest")
        record.update(links=links, validators=validators, digest=digest,
                      changed_at=now if changed else record.get("changed_at", now),
                      last_success=now, failures=0, status="ok",
                      message="Replaced with fresh subscription" if changed else "Subscription unchanged",
                      next_check_at=now + interval + random.uniform(0, interval * .1))
    except asyncio.CancelledError:
        record.update(status="error", message="Request interrupted; saved cooldown still applies")
        _save(item, record)
        raise
    except Exception as exc:
        now = time.time()
        failures = min(16, int(record.get("failures", 0)) + 1)
        delay = max(interval, min(86400, 900 * 2 ** (failures - 1)))
        status = "error"
        if isinstance(exc, sources.SourceHttpError):
            if exc.status in (401, 403):
                delay, status = max(delay, 86400), "access_denied"
            elif exc.status == 429:
                status = "rate_limited"
            due = max(now + delay, _retry_after(exc.retry_after, now))
        else:
            due = now + delay
        message = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
        record.update(failures=failures, status=status, message=message, next_check_at=due)
        log.warning("API source %s: %s; next attempt after %.0f", item["id"], message, due)
    _save(item, record)
    return record


def export_cache(items):
    return {item["id"]: record for item in items if (record := read_record(item))}


def payload(configured):
    return [{**item, "health": health(item, read_record(item))} for item in effective(configured)]


async def collect(configured):
    from . import replica
    try:
        items = effective(configured)
        local_ids = {item["id"] for item in read_store()}
    except (OSError, ValueError, TypeError):
        log.error("Cannot read API source settings; other sources continue")
        return []
    if not items:
        return []
    primary = replica.read()
    mirrored = {item["id"] for item in primary.get("api_sources", [])}
    synced = 0 <= time.time() - primary.get("created_at", 0) <= REPLICA_FRESH_SECONDS
    seen, parsed, health_rows = set(), [], {}
    deadline = time.monotonic() + sources.CYCLE_TIMEOUT
    connector = aiohttp.TCPConnector(resolver=sources.PublicResolver(), limit=1, limit_per_host=1)
    async with aiohttp.ClientSession(connector=connector, headers={
        "User-Agent": "ZoneVPN public subscription collector/1.0", "Accept-Encoding": "identity",
    }, cookie_jar=aiohttp.DummyCookieJar(), trust_env=False) as session:
        for item in items:
            record = read_record(item)
            inherited = primary.get("api_source_cache", {}).get(item["id"], {})
            is_mirrored = item["id"] in mirrored and item["id"] not in local_ids
            if (is_mirrored and inherited.get("endpoint") == _endpoint(item)
                    and inherited.get("last_attempt", 0) >= record.get("last_attempt", 0)):
                record = inherited
                try:
                    _save(item, record)
                except OSError:
                    log.warning("Could not persist mirrored API cache %s", item["id"])
            remaining = deadline - time.monotonic()
            if (item["enabled"] and item["url"] and remaining > 0
                    and not (is_mirrored and synced)
                    and time.time() >= record.get("next_check_at", 0)):
                try:
                    record = await asyncio.wait_for(_refresh(session, item, record), remaining)
                except asyncio.TimeoutError:
                    record = read_record(item)
                except (OSError, ValueError, TypeError):
                    # Do not request without first persisting the cooldown.
                    # Storage failure must not discard other source results.
                    record = dict(record, status="error", message="Cannot persist API cache/cooldown; request skipped or response not saved")
                    log.error("API cache persistence failed for %s", item["id"])
            health_rows[item["id"]] = health(item, record)
            for raw in _usable(item, record, time.time()):
                node = parse_link(raw)
                if node is None or dedup_key(node) in seen:
                    continue
                seen.add(dedup_key(node))
                node.extra["src"] = "API:" + item["name"]
                if record.get("allow_plaintext") is True:
                    node.extra["allow_plaintext_source"] = True
                    node.extra["source_label"] = item["name"]
                if record.get("imported_snapshot") is True:
                    node.extra["operator_snapshot"] = True
                parsed.append(node)
    try:
        state._atomic_write(state.STATE_DIR / "api_source_health.json", json.dumps(health_rows))
    except OSError:
        log.warning("Could not save API source health")
    return parsed
