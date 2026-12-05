"""Managed ShahVPN source for the Iran primary.

The upstream endpoint returns encrypted full Xray profiles.  This adapter keeps
the API credential outside the repository, validates and decrypts one bounded
response, and emits only canonical share links backed by explicit public IP
mappings.  The normal API-source cache then handles publication and replica.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import random
import re
import socket
import stat
import time
import urllib.parse
import uuid
import zlib
from contextlib import contextmanager
from email.utils import parsedate_to_datetime
from pathlib import Path

import aiohttp
from aiohttp_socks import ProxyConnector
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from . import api_sources, config, state
from .links import dedup_key, encrypted_tunnel, parse_link
from .sources import PublicResolver


DEFAULT_SECRET = Path("/etc/zonevpn/shah-provider.json")
RUNTIME_FILE = state.STATE_DIR / "shah-provider-state.json"
LOCK_FILE = state.STATE_DIR / "shah-provider.lock"
API_URL = "https://api.gem-panel.com/api/v1/apps/app-data"
USER_AGENT = "okhttp/4.12.0"
LOCAL_EGRESS_PROXY = "socks5://127.0.0.1:19090"
BASE_INTERVAL = 600
JITTER_SECONDS = 60
ERROR_COOLDOWN = 300
MAX_TRANSIENT_COOLDOWN = 1800
MAX_ACCESS_COOLDOWN = 3600
MAX_RETRY_AFTER = 7 * 86400
MAX_RESPONSE = 512 * 1024
MAX_PROFILE_BYTES = 128 * 1024
MAX_PROFILES = 64
MAX_LINKS = 100
MIN_LINKS = 3
MAX_PAYLOAD_AGE = 3600
HOST_RE = re.compile(
    r"(?i)^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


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
                raise ProviderBusy("another Shah refresh is already running") from None
        else:  # pragma: no cover - production is Linux.
            import msvcrt
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"0")
                os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError:
                raise ProviderBusy("another Shah refresh is already running") from None
        yield
    finally:
        os.close(fd)


def load_secret(path: Path) -> dict:
    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise ProviderError("Shah provider secret is not installed") from None
    except OSError:
        raise ProviderError("Shah provider secret is invalid") from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_size > 16384
                or (os.name == "posix"
                    and (info.st_uid not in {0, os.geteuid()} or stat.S_IMODE(info.st_mode) & 0o077))):
            raise ProviderError("Shah provider secret must be owner-only mode 0600")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            value = json.load(handle)
    except (OSError, ValueError, TypeError):
        raise ProviderError("Shah provider secret is invalid") from None
    finally:
        if fd >= 0:
            os.close(fd)
    if not isinstance(value, dict) or set(value) - {
            "api_key", "decrypt_key_hex", "version", "proxy_url", "fetch_role"}:
        raise ProviderError("Shah provider secret is invalid")
    api_key = value.get("api_key")
    key_hex = value.get("decrypt_key_hex")
    version = value.get("version", "700.70")
    proxy_url = value.get("proxy_url", "")
    fetch_role = value.get("fetch_role", "primary")
    if (not isinstance(api_key, str) or not 8 <= len(api_key) <= 4096
            or api_key.startswith("ApiKey ") or any(ord(char) < 33 for char in api_key)
            or not isinstance(key_hex, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", key_hex)
            or not isinstance(version, str) or not re.fullmatch(r"[0-9]{1,6}\.[0-9]{1,6}", version)
            or proxy_url not in ("", LOCAL_EGRESS_PROXY)
            or fetch_role not in ("primary", "backup")):
        raise ProviderError("Shah provider secret fields are invalid")
    return {"api_key": api_key, "decrypt_key": bytes.fromhex(key_hex),
            "version": version, "proxy_url": proxy_url,
            "fetch_role": fetch_role}


def _load_runtime() -> dict:
    try:
        if RUNTIME_FILE.stat().st_size > 65536:
            raise ValueError()
        value = json.loads(RUNTIME_FILE.read_text(encoding="utf-8"))
        timestamp = int(value.get("last_timestamp", 0))
        digest = value.get("last_digest", "")
        if timestamp < 0 or (digest and not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise ValueError()
        return {"last_timestamp": timestamp, "last_digest": digest}
    except FileNotFoundError:
        return {"last_timestamp": 0, "last_digest": ""}
    except (OSError, ValueError, TypeError):
        raise ProviderError("Shah provider runtime state is invalid") from None


def _decompress_bounded(data: bytes, limit: int) -> bytes:
    if len(data) > limit:
        raise ProviderError("provider payload exceeds the size limit")
    if data.startswith(b"\x1f\x8b"):
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif len(data) >= 2 and data[0] == 0x78:
        decompressor = zlib.decompressobj()
    else:
        return data
    try:
        value = decompressor.decompress(data, limit + 1)
        value += decompressor.flush(limit - len(value) + 1)
    except zlib.error:
        raise ProviderError("invalid compressed provider payload") from None
    if (len(value) > limit or not decompressor.eof
            or decompressor.unused_data or decompressor.unconsumed_tail):
        raise ProviderError("provider payload exceeds the size limit")
    return value


def decode_wrapper(text: str, key: bytes, now=None) -> tuple[dict, int, str]:
    now = time.time() if now is None else float(now)
    try:
        outer = json.loads(text)
    except (ValueError, RecursionError):
        raise ProviderError("provider response is not valid JSON") from None
    encoded = outer.get("data") if isinstance(outer, dict) else None
    raw_timestamp = outer.get("timestamp") if isinstance(outer, dict) else None
    if (not isinstance(encoded, str) or not 1 <= len(encoded) <= MAX_RESPONSE * 2
            or not isinstance(raw_timestamp, str) or not re.fullmatch(r"[0-9]{13}", raw_timestamp)):
        raise ProviderError("provider response schema is invalid")
    timestamp = int(raw_timestamp)
    if timestamp > int((now + 300) * 1000) or timestamp < int((now - MAX_PAYLOAD_AGE) * 1000):
        raise ProviderError("provider response timestamp is stale or in the future")
    compact = "".join(encoded.split())
    compact += "=" * ((4 - len(compact) % 4) % 4)
    try:
        encrypted = base64.b64decode(compact, altchars=b"-_", validate=True)
    except (ValueError, base64.binascii.Error):
        raise ProviderError("provider response data is invalid Base64") from None
    if len(encrypted) > MAX_RESPONSE:
        raise ProviderError("provider payload exceeds the size limit")
    if len(encrypted) < 17:
        raise ProviderError("provider response ciphertext is too short")
    iv, ciphertext = encrypted[:16], encrypted[16:]
    try:
        decryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
        plain = decryptor.update(ciphertext) + decryptor.finalize()
        plain = _decompress_bounded(plain, MAX_RESPONSE)
        payload = json.loads(plain.decode("utf-8"))
    except (ValueError, UnicodeError, RecursionError, json.JSONDecodeError):
        raise ProviderError("provider response decryption failed") from None
    if not isinstance(payload, dict):
        raise ProviderError("provider response schema is invalid")
    return payload, timestamp, hashlib.sha256(plain).hexdigest()


def _public_ip(value) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        endpoint = ipaddress.ip_address(value.strip())
        if isinstance(endpoint, ipaddress.IPv6Address) and endpoint.ipv4_mapped:
            endpoint = endpoint.ipv4_mapped
    except ValueError:
        return None
    if not endpoint.is_global or endpoint.is_multicast:
        return None
    return str(endpoint)


def _mapped_ips(profile: dict, address) -> list[str]:
    direct = _public_ip(address)
    if direct:
        return [direct]
    if not isinstance(address, str):
        return []
    try:
        host = address.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return []
    if not HOST_RE.fullmatch(host):
        return []
    hosts = (profile.get("dns") or {}).get("hosts") if isinstance(profile.get("dns"), dict) else None
    if not isinstance(hosts, dict) or len(hosts) > 1024:
        return []
    mapped = hosts.get(address)
    if mapped is None:
        mapped = hosts.get(host)
    if mapped is None:
        mapped = hosts.get("full:" + host)
    values = mapped if isinstance(mapped, list) else [mapped]
    if len(values) > 8:
        return []
    result = []
    for value in values:
        endpoint = _public_ip(value)
        if endpoint and endpoint not in result:
            result.append(endpoint)
    return result


def _port(value) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        result = int(value)
    except (TypeError, ValueError):
        return None
    return result if 1 <= result <= 65535 else None


def _safe_text(value, limit=1024, *, required=False) -> str | None:
    if not isinstance(value, str) or len(value) > limit or any(ord(char) < 32 for char in value):
        return None
    if required and not value:
        return None
    return value


def _ss_links(profile: dict, outbound: dict, index: int) -> list[str]:
    settings = outbound.get("settings")
    stream = outbound.get("streamSettings") or {}
    if not isinstance(settings, dict) or not isinstance(stream, dict):
        raise ProviderError("provider Shadowsocks profile is invalid")
    if stream.get("network") not in (None, "tcp") or stream.get("security") not in (None, "", "none"):
        raise ProviderError("provider Shadowsocks transport is unsupported")
    servers = settings.get("servers")
    if not isinstance(servers, list) or not 1 <= len(servers) <= 16:
        raise ProviderError("provider Shadowsocks server list is invalid")
    links = []
    for offset, server in enumerate(servers):
        if not isinstance(server, dict):
            raise ProviderError("provider Shadowsocks server is invalid")
        port = _port(server.get("port"))
        method = _safe_text(server.get("method"), 64, required=True)
        password = _safe_text(server.get("password"), 1024, required=True)
        if (port is None or method is None or password is None
                or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", method)
                or method.lower() in {"none", "plain"}):
            raise ProviderError("provider Shadowsocks credentials are invalid")
        userinfo = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
        endpoints = _mapped_ips(profile, server.get("address"))
        if not endpoints:
            raise ProviderError("provider Shadowsocks endpoint is not a mapped public IP")
        for endpoint in endpoints:
            host = f"[{endpoint}]" if ":" in endpoint else endpoint
            # Source attribution is attached after parsing and stays in the
            # server-only state.  Keep the share-link remark neutral so an
            # unexpected raw-link path cannot expose the provider name.
            name = urllib.parse.quote(f"managed-ss-{index + 1:02d}-{offset + 1:02d}")
            links.append(f"ss://{userinfo}@{host}:{port}#{name}")
    return links


def _vless_peers(settings: dict):
    if isinstance(settings.get("vnext"), list):
        if not 1 <= len(settings["vnext"]) <= 16:
            raise ProviderError("provider VLESS peer list is invalid")
        for peer in settings["vnext"]:
            if not isinstance(peer, dict):
                raise ProviderError("provider VLESS peer is invalid")
            users = peer.get("users")
            if not isinstance(users, list) or not 1 <= len(users) <= 16:
                raise ProviderError("provider VLESS user list is invalid")
            for user in users:
                if not isinstance(user, dict):
                    raise ProviderError("provider VLESS user is invalid")
                yield peer.get("address"), peer.get("port"), user
    elif "address" in settings:
        yield settings.get("address"), settings.get("port"), settings


def _vless_links(profile: dict, outbound: dict, index: int) -> list[str]:
    settings = outbound.get("settings")
    stream = outbound.get("streamSettings")
    if not isinstance(settings, dict) or not isinstance(stream, dict):
        raise ProviderError("provider VLESS profile is invalid")
    if str(stream.get("network", "tcp")).lower() != "tcp" or str(stream.get("security", "")).lower() != "tls":
        raise ProviderError("provider VLESS transport is unsupported")
    tcp = stream.get("tcpSettings") or {}
    header = tcp.get("header") if isinstance(tcp, dict) else None
    if not isinstance(tcp, dict) or (header or {}).get("type", "none") != "none":
        raise ProviderError("provider VLESS TCP header is unsupported")
    tls = stream.get("tlsSettings")
    if not isinstance(tls, dict) or tls.get("allowInsecure") is True:
        raise ProviderError("provider VLESS TLS settings are unsafe")
    sni = _safe_text(tls.get("serverName", ""), 253, required=True)
    fingerprint = _safe_text(tls.get("fingerprint", ""), 64)
    ech = _safe_text(tls.get("echConfigList", ""), 4096)
    alpn_value = tls.get("alpn") or []
    if not isinstance(alpn_value, list) or len(alpn_value) > 8:
        raise ProviderError("provider VLESS ALPN settings are invalid")
    alpn = []
    for item in alpn_value:
        item = _safe_text(item, 32, required=True)
        if item is None:
            raise ProviderError("provider VLESS ALPN settings are invalid")
        alpn.append(item)
    if sni is None or fingerprint is None or ech is None:
        raise ProviderError("provider VLESS TLS settings are invalid")
    links = []
    peer_count = 0
    for offset, (address, port_value, user) in enumerate(_vless_peers(settings)):
        peer_count += 1
        port = _port(port_value)
        user_id = _safe_text(user.get("id"), 64, required=True)
        encryption = _safe_text(user.get("encryption", "none"), 64, required=True)
        flow = _safe_text(user.get("flow", ""), 128)
        try:
            user_id = str(uuid.UUID(user_id)) if user_id else None
        except ValueError:
            user_id = None
        if port is None or user_id is None or encryption is None or flow is None:
            raise ProviderError("provider VLESS credentials are invalid")
        params = {
            "type": "tcp", "security": "tls", "encryption": encryption,
            "sni": sni, "fp": fingerprint, "alpn": ",".join(alpn), "ech": ech,
        }
        if flow:
            params["flow"] = flow
        query = urllib.parse.urlencode({key: value for key, value in params.items() if value})
        endpoints = _mapped_ips(profile, address)
        if not endpoints:
            raise ProviderError("provider VLESS endpoint is not a mapped public IP")
        for endpoint in endpoints:
            host = f"[{endpoint}]" if ":" in endpoint else endpoint
            name = urllib.parse.quote(f"managed-vless-{index + 1:02d}-{offset + 1:02d}")
            links.append(f"vless://{user_id}@{host}:{port}?{query}#{name}")
    if peer_count == 0:
        raise ProviderError("provider VLESS profile has no peers")
    return links


def extract_links(payload: dict) -> list[str]:
    configs = payload.get("configs") if isinstance(payload, dict) else None
    if not isinstance(configs, dict):
        raise ProviderError("provider response has no configs object")
    raw_profiles = []
    for group in ("normal", "smart"):
        values = configs.get(group) or []
        if not isinstance(values, list) or len(values) > MAX_PROFILES:
            raise ProviderError("provider response config group is invalid")
        for value in values:
            text = value.get("config") if isinstance(value, dict) else value
            if not isinstance(text, str) or not 2 <= len(text.encode()) <= MAX_PROFILE_BYTES:
                raise ProviderError("provider response contains an invalid Xray profile")
            raw_profiles.append(text)
    if not raw_profiles or len(raw_profiles) > MAX_PROFILES:
        raise ProviderError("provider response profile count is outside limits")
    links = []
    for index, text in enumerate(raw_profiles):
        try:
            profile = json.loads(text)
        except (ValueError, RecursionError):
            raise ProviderError("provider Xray profile is invalid JSON") from None
        outbounds = profile.get("outbounds") if isinstance(profile, dict) else None
        if not isinstance(outbounds, list) or len(outbounds) > 64:
            raise ProviderError("provider Xray outbounds are invalid")
        for outbound in outbounds:
            if not isinstance(outbound, dict):
                continue
            protocol = str(outbound.get("protocol", "")).lower()
            if protocol == "shadowsocks":
                links.extend(_ss_links(profile, outbound, index))
            elif protocol == "vless":
                links.extend(_vless_links(profile, outbound, index))
            if len(links) > MAX_LINKS:
                raise ProviderError("provider response contains too many configs")
    accepted, seen = [], set()
    for link in links:
        node = parse_link(link)
        if node is None or not encrypted_tunnel(node) or _public_ip(node.address) is None:
            raise ProviderError("provider produced an unsafe or unparseable config")
        key = dedup_key(node)
        if key not in seen:
            seen.add(key)
            accepted.append(link)
    if not MIN_LINKS <= len(accepted) <= MAX_LINKS:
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
        if (len(body) + len(tail) > limit or not decompressor.eof
                or decompressor.unused_data or decompressor.unconsumed_tail):
            raise ProviderError("provider response exceeds the size limit")
        body.extend(tail)
    return body.decode("utf-8-sig", "strict")


async def _request(session, secret) -> str:
    headers = {"authorization": f"ApiKey {secret['api_key']}", "User-Agent": USER_AGENT}
    async with session.get(
            API_URL, params={"v": secret["version"]}, headers=headers,
            allow_redirects=False) as response:
        if response.status != 200:
            raise ProviderHttpError(response.status, response.headers.get("Retry-After"))
        return await _read_limited(response, MAX_RESPONSE)


def _connector(secret):
    proxy_url = secret.get("proxy_url", "")
    if proxy_url:
        if proxy_url != LOCAL_EGRESS_PROXY:
            raise ProviderError("Shah provider proxy is invalid")
        # Remote DNS is essential: Iran's resolver returns a filtering address
        # for the provider domain, while the restricted Finland SSH account
        # permits only this exact hostname and port.
        return ProxyConnector.from_url(
            proxy_url, rdns=True, limit=1, limit_per_host=1)
    return aiohttp.TCPConnector(
        resolver=PublicResolver(), limit=1, limit_per_host=1,
        family=socket.AF_UNSPEC)


def _retry_after(value, now):
    if not value:
        return now
    text = str(value).strip()
    if re.fullmatch(r"[0-9]+", text):
        seconds = MAX_RETRY_AFTER if len(text) > 9 else min(MAX_RETRY_AFTER, int(text))
        return now + seconds
    try:
        due = parsedate_to_datetime(value).timestamp()
        return max(now, min(now + MAX_RETRY_AFTER, due))
    except (TypeError, ValueError, OverflowError):
        return now


def failure_policy(exc, now, failures):
    # The first retry stays close to the operator-requested five minutes.  A
    # persistent outage backs off modestly so a bad credential or upstream
    # incident cannot turn into hundreds of requests per day.
    exponent = min(4, max(0, int(failures)))
    transient_delay = min(MAX_TRANSIENT_COOLDOWN, ERROR_COOLDOWN * (2 ** exponent))
    access_delay = min(MAX_ACCESS_COOLDOWN, ERROR_COOLDOWN * (2 ** exponent))
    if isinstance(exc, ProviderHttpError):
        retry_due = _retry_after(exc.retry_after, now)
        if exc.status in (401, 403):
            return "access_denied", "Shah provider access was denied", max(now + access_delay, retry_due)
        if exc.status == 429:
            return "rate_limited", "Shah provider rate limit is active", max(now + transient_delay, retry_due)
        if 400 <= exc.status < 500:
            return "error", f"Shah provider returned HTTP {exc.status}", max(now + transient_delay, retry_due)
        retry = now + transient_delay + random.uniform(0, JITTER_SECONDS)
        return "error", f"Shah provider returned HTTP {exc.status}", max(retry, retry_due)
    if isinstance(exc, ProviderError):
        return "error", "Shah provider response or setup validation failed", now + transient_delay
    retry = now + transient_delay + random.uniform(0, JITTER_SECONDS)
    return "error", f"Shah provider request failed ({type(exc).__name__})", retry


def _source_item(source_id, publisher_role="primary"):
    if publisher_role not in ("primary", "backup"):
        raise ProviderError("Shah provider publisher role is invalid")
    cfg = config.load()
    if cfg.get("publisher_role") != publisher_role:
        return None
    item = next((row for row in api_sources.effective(cfg.get("api_sources", []))
                 if row["id"] == source_id), None)
    if item is None:
        raise ProviderError("Shah API source is not configured")
    if item["url"]:
        raise ProviderError("Shah API source must not have a public URL")
    return item


async def refresh(secret_path=DEFAULT_SECRET, source_id="shahvpn", now=None,
                  publisher_role="primary"):
    now = time.time() if now is None else float(now)
    item = _source_item(source_id, publisher_role)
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
            api_sources.adopt_managed_cache(item, earliest, provider="shah")
            return {"ok": True, "status": "scheduled", "requests": 0, "next_check_at": earliest}
        pre_due = now + interval + random.uniform(0, jitter)
        api_sources.begin_managed_refresh(item, now, pre_due, provider="shah")
        request_sent = False
        try:
            secret = load_secret(Path(secret_path))
            if secret.get("fetch_role", "primary") != publisher_role:
                raise ProviderError("Shah provider credential is bound to another publisher role")
            runtime = _load_runtime()
            connector = _connector(secret)
            timeout = aiohttp.ClientTimeout(total=35, connect=10, sock_read=20)
            async with aiohttp.ClientSession(
                    connector=connector, timeout=timeout, auto_decompress=False,
                    cookie_jar=aiohttp.DummyCookieJar(), trust_env=False,
                    headers={"Accept-Encoding": "gzip, deflate, identity"}) as session:
                request_sent = True
                text = await _request(session, secret)
            payload, timestamp, digest = decode_wrapper(text, secret["decrypt_key"])
            if (timestamp < runtime["last_timestamp"]
                    or (timestamp == runtime["last_timestamp"]
                        and runtime["last_digest"] and digest != runtime["last_digest"])):
                raise ProviderError("provider response replay validation failed")
            links = extract_links(payload)
            completed = time.time()
            next_due = completed + interval + random.uniform(0, jitter)
            # Commit the replay watermark before making the new links
            # publishable.  If cache persistence then fails, the same
            # timestamp+digest is accepted on retry, while older responses
            # remain fenced off.
            _atomic_json(RUNTIME_FILE, {"last_timestamp": timestamp, "last_digest": digest})
            installed = api_sources.finish_managed_refresh(
                item, links, completed, next_due, provider="shah")
            return {"ok": True, "status": installed["status"],
                    "requests": int(request_sent), "api_requests": int(request_sent),
                    "links": len(installed["links"]), "next_check_at": next_due}
        except Exception as exc:
            latest = api_sources.read_record(item)
            status, message, next_due = failure_policy(
                exc, time.time(), int(latest.get("failures", 0)))
            failed = api_sources.fail_managed_refresh(
                item, now, next_due, status, message, provider="shah")
            return {"ok": False, "status": failed["status"],
                    "requests": int(request_sent), "api_requests": int(request_sent),
                    "links": len(failed.get("links", [])), "next_check_at": next_due}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Refresh the managed Shah config source")
    parser.add_argument("--secret", type=Path, default=DEFAULT_SECRET)
    parser.add_argument("--source-id", default="shahvpn")
    parser.add_argument("--publisher-role", choices=("primary", "backup"),
                        default="primary")
    args = parser.parse_args(argv)
    try:
        result = asyncio.run(refresh(
            args.secret, args.source_id, publisher_role=args.publisher_role))
    except ProviderBusy:
        result = {"ok": True, "status": "already_running", "requests": 0}
    except Exception as exc:
        result = {"ok": False, "status": "startup_error",
                  "error": type(exc).__name__, "requests": 0}
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
