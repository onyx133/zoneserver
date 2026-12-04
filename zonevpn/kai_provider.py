"""Rate-limited Kai provider for the primary server.

This module intentionally runs as a separate systemd oneshot on the Iran
primary. Secrets stay outside the repository and replica; only validated,
deduplicated share links enter the normal API-source cache.
"""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import os
import random
import re
import socket
import stat
import time
import zlib
from contextlib import contextmanager
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlsplit

import aiohttp
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from . import api_sources, config, state
from .links import dedup_key, parse_link
from .sources import PublicResolver


DEFAULT_SECRET = Path("/etc/zonevpn/kai-provider.json")
RUNTIME_FILE = state.STATE_DIR / "kai-provider-state.json"
LOCK_FILE = state.STATE_DIR / "kai-provider.lock"
BOOTSTRAP_URL = "https://raw.githubusercontent.com/nonkh/xoxz/main/api-domain2.txt"
USER_AGENT = "Nexen-HTTP/2.0"
BASE_INTERVAL = 600
JITTER_SECONDS = 60
ERROR_COOLDOWN = 300
MAX_BACKOFF = 3600
MAX_RETRY_AFTER = 7 * 86400
DISCOVERY_INTERVAL = 86400
MAX_RESPONSE = 512 * 1024
MAX_DISCOVERY = 64 * 1024
MIN_CONFIGS = 10
MAX_CONFIGS = 500
HEX_RE = re.compile(r"(?i)^[0-9a-f]+$")
LONG_HEX_RE = re.compile(r"(?i)[0-9a-f]{128,}")
HOST_RE = re.compile(r"(?i)^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class ProviderError(ValueError):
    pass


class ProviderHttpError(ProviderError):
    def __init__(self, status, retry_after=None):
        super().__init__(f"HTTP {status}")
        self.status = status
        self.retry_after = retry_after


class ProviderBusy(ProviderError):
    pass


def _atomic_json(path: Path, value) -> None:
    state._atomic_write(path, json.dumps(value, ensure_ascii=True, separators=(",", ":")))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


@contextmanager
def _exclusive_lock(path=None):
    path = LOCK_FILE if path is None else Path(path)
    state.ensure_dir()
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        if os.name == "posix":
            import fcntl
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ProviderBusy("another Kai refresh is already running") from None
        else:  # pragma: no cover - production is Linux; keeps local imports portable.
            import msvcrt
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"0")
                os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError:
                raise ProviderBusy("another Kai refresh is already running") from None
        yield
    finally:
        os.close(fd)


def _normalise_host(value) -> str:
    if not isinstance(value, str):
        raise ProviderError("invalid allowlisted hostname")
    try:
        host = value.rstrip(".").encode("idna").decode("ascii").lower()
        ipaddress.ip_address(host)
    except ValueError:
        if not HOST_RE.fullmatch(host):
            raise ProviderError("invalid allowlisted hostname") from None
    except UnicodeError:
        raise ProviderError("invalid allowlisted hostname") from None
    else:
        raise ProviderError("IP literals are not allowed")
    return host


def _normalise_route(value, allowed_hosts) -> str:
    if not isinstance(value, str) or len(value) > 2048 or any(ord(c) < 33 for c in value):
        raise ProviderError("invalid provider route")
    try:
        parsed = urlsplit(value)
        host = _normalise_host(parsed.hostname)
        port = parsed.port
    except (ValueError, TypeError):
        raise ProviderError("invalid provider route") from None
    if (parsed.scheme.lower() != "https" or parsed.username is not None
            or parsed.password is not None or host not in allowed_hosts
            or port not in (None, 443) or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment):
        raise ProviderError("provider route is not allowlisted HTTPS")
    return f"https://{host}/"


def parse_routes(payload, allowed_hosts) -> list[str]:
    entries = payload.get("urls") if isinstance(payload, dict) else payload
    if not isinstance(entries, list) or len(entries) > 64:
        raise ProviderError("invalid route discovery response")
    routes = []
    for row in entries:
        if isinstance(row, str):
            method, value = "POST", row
        elif isinstance(row, dict):
            method, value = str(row.get("method", "POST")).upper(), row.get("url")
        else:
            continue
        if method != "POST":
            continue
        try:
            route = _normalise_route(value, allowed_hosts)
        except ProviderError:
            continue
        if route not in routes:
            routes.append(route)
        if len(routes) == 16:
            break
    if not routes:
        raise ProviderError("discovery returned no approved POST route")
    return routes


def load_secret(path: Path) -> dict:
    try:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            raise ProviderError("invalid Kai secret file")
        if os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077:
            raise ProviderError("Kai secret file must be mode 0600")
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ProviderError("Kai provider secret is not installed") from None
    except (OSError, ValueError, TypeError):
        raise ProviderError("Kai provider secret is invalid") from None
    if not isinstance(value, dict):
        raise ProviderError("Kai provider secret is invalid")
    token, device = value.get("firebase_token"), value.get("device_id")
    key_hex = value.get("inner_key_hex")
    if (not isinstance(token, str) or not 1 <= len(token) <= 4096
            or not isinstance(device, str) or not 1 <= len(device) <= 512
            or not isinstance(key_hex, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", key_hex)):
        raise ProviderError("Kai provider secret fields are invalid")
    allowed = value.get("allowed_hosts")
    if not isinstance(allowed, list) or not 1 <= len(allowed) <= 32:
        raise ProviderError("Kai provider allowlist is invalid")
    allowed_hosts = {_normalise_host(host) for host in allowed}
    initial = parse_routes(value.get("initial_routes", []), allowed_hosts)
    cert_md5 = str(value.get("cert_md5", "")).upper()
    app_code = str(value.get("app_code", "3"))
    timezone = str(value.get("timezone", "Asia/Tehran"))
    if (not re.fullmatch(r"[0-9A-F]{32}", cert_md5) or not re.fullmatch(r"[0-9]{1,8}", app_code)
            or not 1 <= len(timezone) <= 64 or any(ord(c) < 32 for c in timezone)):
        raise ProviderError("Kai provider metadata is invalid")
    return {
        "firebase_token": token, "device_id": device,
        "inner_key": bytes.fromhex(key_hex), "allowed_hosts": allowed_hosts,
        "initial_routes": initial, "cert_md5": cert_md5,
        "app_code": app_code, "timezone": timezone,
    }


def _load_runtime(secret) -> dict:
    try:
        if RUNTIME_FILE.stat().st_size > 65536:
            raise ValueError()
        value = json.loads(RUNTIME_FILE.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError()
        routes = [_normalise_route(route, secret["allowed_hosts"]) for route in value.get("routes", [])]
        routes = list(dict.fromkeys(routes))[:16]
        last_discovery = float(value.get("last_discovery", 0))
        cursor = int(value.get("route_cursor", 0))
        winner = value.get("last_successful_route", "")
        if winner:
            winner = _normalise_route(winner, secret["allowed_hosts"])
        if last_discovery < 0 or cursor < 0:
            raise ValueError()
        return {"routes": routes or secret["initial_routes"], "last_discovery": last_discovery,
                "route_cursor": cursor, "last_successful_route": winner}
    except (OSError, ValueError, TypeError):
        return {"routes": list(secret["initial_routes"]), "last_discovery": 0,
                "route_cursor": 0, "last_successful_route": ""}


def _save_runtime(value) -> None:
    _atomic_json(RUNTIME_FILE, value)


def _encrypt(key: bytes, value: str) -> str:
    data = value.encode("utf-8")
    padding = 16 - len(data) % 16
    encryptor = Cipher(algorithms.AES(key), modes.CBC(key[:16])).encryptor()
    return (encryptor.update(data + bytes([padding]) * padding) + encryptor.finalize()).hex()


def build_form(secret, now_ms=None) -> dict[str, str]:
    now_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    key = secret["inner_key"]
    return {
        "app_token": _encrypt(key, secret["firebase_token"]),
        "app_code": _encrypt(key, secret["app_code"]),
        "s": _encrypt(key, "nil"),
        "dev": _encrypt(key, secret["device_id"]),
        "twain": _encrypt(key, secret["cert_md5"]),
        "third": _encrypt(key, str(now_ms)),
        "fourth": _encrypt(key, secret["timezone"]),
    }


def decrypt_response(key: bytes, text: str) -> dict:
    compact = "".join(text.split())
    if not HEX_RE.fullmatch(compact) or len(compact) % 32:
        compact = max(LONG_HEX_RE.findall(text), key=len, default="")
    if not compact or len(compact) % 32 or len(compact) > MAX_RESPONSE * 2:
        raise ProviderError("invalid encrypted provider response")
    try:
        decryptor = Cipher(algorithms.AES(key), modes.CBC(key[:16])).decryptor()
        plain = decryptor.update(bytes.fromhex(compact)) + decryptor.finalize()
        padding = plain[-1]
        if not 1 <= padding <= 16 or plain[-padding:] != bytes([padding]) * padding:
            raise ValueError()
        value = json.loads(plain[:-padding].decode("utf-8"))
    except (ValueError, UnicodeError, json.JSONDecodeError, IndexError):
        raise ProviderError("provider response decryption failed") from None
    if not isinstance(value, dict):
        raise ProviderError("provider response schema is invalid")
    return value


def extract_links(payload) -> list[str]:
    rows = []
    for group in ("servers", "splash"):
        values = payload.get(group, [])
        if not isinstance(values, list) or len(values) > MAX_CONFIGS:
            raise ProviderError("provider response schema is invalid")
        for value in values:
            link = value.get("config") if isinstance(value, dict) else value
            if not isinstance(link, str) or not link.startswith(("vmess://", "vless://", "trojan://", "ss://")):
                raise ProviderError("provider response contains an invalid config")
            if len(link) > 16384:
                raise ProviderError("provider response contains an oversized config")
            rows.append(link)
    if not MIN_CONFIGS <= len(rows) <= MAX_CONFIGS:
        raise ProviderError("provider response config count is outside limits")
    accepted, seen = [], set()
    for link in rows:
        node = parse_link(link)
        if node is None:
            raise ProviderError("provider response contains an unparseable config")
        try:
            endpoint = ipaddress.ip_address(node.address)
            if isinstance(endpoint, ipaddress.IPv6Address) and endpoint.ipv4_mapped:
                endpoint = endpoint.ipv4_mapped
        except ValueError:
            continue
        if not endpoint.is_global or endpoint.is_multicast:
            continue
        key = dedup_key(node)
        if key not in seen:
            seen.add(key)
            accepted.append(link)
    if len(accepted) < MIN_CONFIGS:
        raise ProviderError("provider response has too few unique configs")
    return accepted


async def _read_limited(response, limit) -> str:
    encoding = response.headers.get("Content-Encoding", "identity").lower().strip()
    if encoding in ("", "identity"):
        decompressor = None
    elif encoding == "gzip":
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif encoding == "deflate":
        decompressor = zlib.decompressobj()
    else:
        raise ProviderError("unsupported provider response encoding")
    if response.content_length is not None and response.content_length > limit:
        raise ProviderError("provider response exceeds the size limit")
    body, transferred = bytearray(), 0
    async for chunk in response.content.iter_chunked(16384):
        transferred += len(chunk)
        if transferred > limit:
            raise ProviderError("provider response exceeds the size limit")
        try:
            decoded = decompressor.decompress(chunk, limit - len(body) + 1) if decompressor else chunk
        except zlib.error:
            raise ProviderError("invalid compressed provider response") from None
        if len(body) + len(decoded) > limit:
            raise ProviderError("provider response exceeds the size limit")
        body.extend(decoded)
    if decompressor:
        try:
            tail = decompressor.flush(limit - len(body) + 1)
        except zlib.error:
            raise ProviderError("invalid compressed provider response") from None
        if len(body) + len(tail) > limit or not decompressor.eof:
            raise ProviderError("provider response exceeds the size limit")
        body.extend(tail)
    return body.decode("utf-8-sig", "strict")


async def _discover(session, allowed_hosts) -> list[str]:
    async with session.get(BOOTSTRAP_URL, allow_redirects=False) as response:
        if response.status != 200:
            raise ProviderHttpError(response.status, response.headers.get("Retry-After"))
        text = await _read_limited(response, MAX_DISCOVERY)
    try:
        payload = json.loads(text)
    except (ValueError, TypeError):
        raise ProviderError("route discovery response is invalid") from None
    return parse_routes(payload, allowed_hosts)


async def _request(session, route, form) -> str:
    url = route.rstrip("/") + "/kai.php"
    async with session.post(url, data=form, allow_redirects=False,
                            headers={"User-Agent": USER_AGENT}) as response:
        if response.status != 200:
            raise ProviderHttpError(response.status, response.headers.get("Retry-After"))
        return await _read_limited(response, MAX_RESPONSE)


def _retry_after(value, now):
    if not value:
        return now
    text = str(value).strip()
    if re.fullmatch(r"[0-9]+", text):
        seconds = MAX_RETRY_AFTER if len(text) > 9 else min(MAX_RETRY_AFTER, int(text))
        return now + seconds
    try:
        seconds = max(0, min(MAX_RETRY_AFTER, int(value)))
        return now + seconds
    except (TypeError, ValueError, OverflowError):
        try:
            due = parsedate_to_datetime(value).timestamp()
            return max(now, min(now + MAX_RETRY_AFTER, due))
        except (TypeError, ValueError, OverflowError):
            return now


def failure_policy(exc, now, failures):
    if isinstance(exc, ProviderHttpError):
        retry_due = _retry_after(exc.retry_after, now)
        if exc.status in (401, 403):
            return "access_denied", "Kai provider access was denied", max(now + ERROR_COOLDOWN, retry_due)
        if exc.status == 429:
            return "rate_limited", "Kai provider rate limit is active", max(now + ERROR_COOLDOWN, retry_due)
        if 400 <= exc.status < 500:
            return "error", f"Kai provider returned HTTP {exc.status}", max(now + ERROR_COOLDOWN, retry_due)
        delay = min(MAX_BACKOFF, ERROR_COOLDOWN * 2 ** min(4, max(0, failures)))
        return "error", f"Kai provider returned HTTP {exc.status}", max(now + delay + random.uniform(0, 60), retry_due)
    if isinstance(exc, ProviderError):
        return "error", "Kai provider response or setup validation failed", now + ERROR_COOLDOWN
    delay = min(MAX_BACKOFF, ERROR_COOLDOWN * 2 ** min(4, max(0, failures)))
    return "error", f"Kai provider request failed ({type(exc).__name__})", now + delay + random.uniform(0, 60)


def _source_item(source_id):
    cfg = config.load()
    if cfg.get("publisher_role") != "primary":
        return None
    item = next((row for row in api_sources.effective(cfg.get("api_sources", []))
                 if row["id"] == source_id), None)
    if item is None:
        raise ProviderError("Kai API source is not configured")
    if item["url"]:
        raise ProviderError("Kai API source must not have a public URL")
    return item


async def refresh(secret_path=DEFAULT_SECRET, source_id="kaivpn", now=None):
    now = time.time() if now is None else float(now)
    item = _source_item(source_id)
    if item is None:
        return {"ok": True, "status": "not_primary", "requests": 0}
    if not item["enabled"]:
        return {"ok": True, "status": "disabled", "requests": 0}
    interval = max(BASE_INTERVAL, int(item["refresh_minutes"]) * 60)
    jitter = min(JITTER_SECONDS, interval * .1)
    with _exclusive_lock():
        record = api_sources.read_record(item)
        due = float(record.get("next_check_at", 0))
        if record.get("managed_provider") and due > now:
            return {"ok": True, "status": "cooldown", "requests": 0, "next_check_at": due}
        earliest = float(record.get("last_success", 0)) + interval
        if not record.get("managed_provider") and record.get("links") and earliest > now:
            api_sources.adopt_managed_cache(item, earliest, provider="kai", allow_plaintext=True)
            return {"ok": True, "status": "scheduled", "requests": 0, "next_check_at": earliest}

        pre_due = now + interval + random.uniform(0, jitter)
        api_sources.begin_managed_refresh(item, now, pre_due, provider="kai", allow_plaintext=True)
        runtime = None
        request_sent = discovery_sent = False
        try:
            secret = load_secret(Path(secret_path))
            runtime = _load_runtime(secret)
            routes = list(runtime["routes"])
            connector = aiohttp.TCPConnector(resolver=PublicResolver(), limit=1, limit_per_host=1,
                                             family=socket.AF_UNSPEC)
            timeout = aiohttp.ClientTimeout(total=35, connect=10, sock_read=20)
            async with aiohttp.ClientSession(
                    connector=connector, timeout=timeout, auto_decompress=False,
                    cookie_jar=aiohttp.DummyCookieJar(), trust_env=False,
                    headers={"Accept-Encoding": "gzip, deflate, identity"}) as session:
                if now - runtime["last_discovery"] >= DISCOVERY_INTERVAL:
                    try:
                        discovery_sent = True
                        routes = await _discover(session, secret["allowed_hosts"])
                        runtime["routes"] = routes
                        runtime["last_discovery"] = now
                    except Exception:
                        if not routes:
                            raise ProviderError("route discovery failed") from None
                        runtime["last_discovery"] = now
                winner = runtime.get("last_successful_route")
                if winner not in routes:
                    winner = routes[runtime["route_cursor"] % len(routes)]
                form = build_form(secret)
                request_sent = True
                text = await _request(session, winner, form)
            links = extract_links(decrypt_response(secret["inner_key"], text))
            completed = time.time()
            next_due = completed + interval + random.uniform(0, jitter)
            installed = api_sources.finish_managed_refresh(
                item, links, completed, next_due, provider="kai", allow_plaintext=True)
            runtime.update(last_successful_route=winner, route_cursor=routes.index(winner))
            _save_runtime(runtime)
            return {"ok": True, "status": installed["status"],
                    "requests": int(request_sent) + int(discovery_sent),
                    "api_requests": int(request_sent), "discovery_requests": int(discovery_sent),
                    "links": len(installed["links"]), "next_check_at": next_due}
        except Exception as exc:
            latest = api_sources.read_record(item)
            status, message, next_due = failure_policy(exc, time.time(), int(latest.get("failures", 0)))
            failed = api_sources.fail_managed_refresh(
                item, now, next_due, status, message, provider="kai", allow_plaintext=True)
            if runtime and runtime.get("routes"):
                runtime["last_successful_route"] = ""
                runtime["route_cursor"] = (int(runtime.get("route_cursor", 0)) + 1) % len(runtime["routes"])
                _save_runtime(runtime)
            return {"ok": False, "status": failed["status"],
                    "requests": int(request_sent) + int(discovery_sent),
                    "api_requests": int(request_sent), "discovery_requests": int(discovery_sent),
                    "links": len(failed.get("links", [])), "next_check_at": next_due}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Refresh the managed Kai config source")
    parser.add_argument("--secret", type=Path, default=DEFAULT_SECRET)
    parser.add_argument("--source-id", default="kaivpn")
    args = parser.parse_args(argv)
    try:
        result = asyncio.run(refresh(args.secret, args.source_id))
    except ProviderBusy:
        result = {"ok": True, "status": "already_running", "requests": 0}
    except Exception as exc:
        result = {"ok": False, "status": "startup_error", "error": type(exc).__name__, "requests": 0}
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
