"""Bounded, server-side refresh for the managed Ahura configuration source."""
from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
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

from . import api_sources, config, state
from .links import dedup_key, encrypted_tunnel, parse_link
from .sources import PublicResolver


DEFAULT_SECRET = Path("/etc/zonevpn/ahura-provider.json")
API_URLS = {
    "https://internal.ahura-app.com/api/sub",
    "https://internal.ahuraproappvpn.com/api/sub",
    "https://external.ahura-app.com/api/sub",
    "https://external.ahuraproappvpn.com/api/sub",
}
PACKAGE_NAME = "com.provpn.ahura"
APP_VERSION = "1.1"
APP_VERSION_CODE = "20261119"
BASE_INTERVAL = 600
ERROR_COOLDOWN = 300
MAX_TRANSIENT_COOLDOWN = 1800
MAX_ACCESS_COOLDOWN = 3600
MAX_RETRY_AFTER = 7 * 86400
JITTER_SECONDS = 60
MAX_RESPONSE = 8 * 1024 * 1024
MAX_PROFILE_BYTES = 256 * 1024
MAX_PROFILES = 512
MAX_LINKS = 500
MIN_LINKS = 3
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


class ProviderCheckpoint(ProviderError):
    pass


@contextmanager
def _exclusive_lock(path=None):
    path = (state.STATE_DIR / "ahura-provider.lock") if path is None else Path(path)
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
                raise ProviderBusy("another Ahura refresh is already running") from None
        else:  # pragma: no cover - production is Linux.
            import msvcrt
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"0")
                os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError:
                raise ProviderBusy("another Ahura refresh is already running") from None
        yield
    finally:
        os.close(fd)


def _clean_text(value, limit, *, required=False):
    if not isinstance(value, str) or len(value) > limit or any(ord(char) < 32 for char in value):
        return None
    if required and not value:
        return None
    return value


def validated_secret(value) -> dict:
    allowed = {
        "api_url", "device_id", "android_id", "mobile", "android_api",
        "serial", "fingerprint", "fetch_role",
    }
    if not isinstance(value, dict) or set(value) - allowed:
        raise ProviderError("Ahura provider secret is invalid")
    api_url = value.get("api_url")
    device_id = _clean_text(value.get("device_id"), 128, required=True)
    android_id = _clean_text(value.get("android_id"), 128, required=True)
    mobile = _clean_text(value.get("mobile"), 128, required=True)
    android_api = _clean_text(value.get("android_api"), 8, required=True)
    # The app's server-issued ``e`` value is an opaque token close to 1 KiB.
    serial = _clean_text(value.get("serial", ""), 4096)
    fingerprint = value.get("fingerprint")
    fetch_role = value.get("fetch_role", "primary")
    try:
        uuid.UUID(device_id or "")
    except ValueError:
        raise ProviderError("Ahura provider secret fields are invalid") from None
    if (api_url not in API_URLS or android_id is None or mobile is None
            or android_api is None or serial is None
            or not re.fullmatch(r"[0-9A-Fa-f]{10}", str(fingerprint or ""))
            or not re.fullmatch(r"[0-9]{1,3}", android_api)
            or fetch_role not in ("primary", "backup")):
        raise ProviderError("Ahura provider secret fields are invalid")
    return {
        "api_url": api_url, "device_id": device_id,
        "android_id": android_id, "mobile": mobile,
        "android_api": android_api, "serial": serial,
        "fingerprint": str(fingerprint).upper(), "fetch_role": fetch_role,
    }


def load_secret(path: Path) -> dict:
    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except (FileNotFoundError, OSError):
        raise ProviderError("Ahura provider secret is not installed") from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_size > 16384
                or (os.name == "posix"
                    and (info.st_uid not in {0, os.geteuid()}
                         or stat.S_IMODE(info.st_mode) & 0o077))):
            raise ProviderError("Ahura provider secret must be owner-only mode 0600")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            value = json.load(handle)
    except (OSError, ValueError, TypeError):
        raise ProviderError("Ahura provider secret is invalid") from None
    finally:
        if fd >= 0:
            os.close(fd)
    return validated_secret(value)


def _atomic_json(path: Path, value) -> None:
    state._atomic_write(path, json.dumps(value, ensure_ascii=True,
                                         separators=(",", ":")))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _load_runtime_serial() -> str:
    path = state.STATE_DIR / "ahura-provider-state.json"
    try:
        if path.stat().st_size > 8192:
            raise ValueError()
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict) or set(value) != {"serial"}:
            raise ValueError()
        serial = _clean_text(value.get("serial", ""), 4096)
        if serial is None:
            raise ValueError()
        return serial
    except FileNotFoundError:
        return ""
    except (OSError, ValueError, TypeError):
        raise ProviderError("Ahura provider runtime state is invalid") from None


def _decode_field_checked(value):
    if isinstance(value, (dict, list)):
        return True, value
    if not isinstance(value, str):
        return False, None
    current = value
    for _ in range(3):
        if not isinstance(current, str):
            return True, current
        text = current.strip()
        if not text:
            return True, ""
        if len(text) > MAX_RESPONSE * 2:
            return False, None
        try:
            if text[:1] in ("{", "["):
                current = json.loads(text)
                continue
            padded = text + "=" * ((4 - len(text) % 4) % 4)
            raw = base64.b64decode(padded, altchars=b"-_", validate=True)
            if len(raw) > MAX_RESPONSE:
                raise ProviderError("Ahura decoded response exceeds the size limit")
            current = json.loads(raw.decode("utf-8-sig", "strict"))
        except (ValueError, UnicodeError, binascii.Error, json.JSONDecodeError):
            return False, None
    return (not isinstance(current, str)), current


def _decode_field(value):
    valid, decoded = _decode_field_checked(value)
    return decoded if valid else None


def decode_profiles(text: str) -> list[dict]:
    try:
        payload = json.loads(text)
    except (ValueError, RecursionError):
        raise ProviderError("Ahura response is not valid JSON") from None
    if not isinstance(payload, dict):
        raise ProviderError("Ahura response schema is invalid")
    roots = []
    for name in ("config", "customConfig", "adsNormalConfig", "adsCustomConfig"):
        if name in payload:
            decoded = _decode_field(payload[name])
            if decoded not in (None, "", []):
                roots.append(decoded)
    profiles, seen = [], set()
    visits = 0

    def add(profile):
        if not isinstance(profile, dict):
            return
        try:
            raw = json.dumps(profile, sort_keys=True, ensure_ascii=False,
                             separators=(",", ":")).encode()
        except (TypeError, ValueError, RecursionError):
            return
        if not 2 <= len(raw) <= MAX_PROFILE_BYTES:
            return
        digest = hashlib.sha256(raw).digest()
        if digest not in seen:
            seen.add(digest)
            profiles.append(profile)
            if len(profiles) > MAX_PROFILES:
                raise ProviderError("Ahura response contains too many profiles")

    def walk(value, depth=0):
        nonlocal visits
        visits += 1
        if visits > 10000 or depth > 16:
            raise ProviderError("Ahura response nesting exceeds the limit")
        if isinstance(value, list):
            if len(value) > 2048:
                raise ProviderError("Ahura response array exceeds the limit")
            for item in value:
                walk(item, depth + 1)
            return
        if not isinstance(value, dict):
            return
        full = value.get("fullConfig")
        if isinstance(full, str):
            full = _decode_field(full)
        if isinstance(full, dict):
            add(full)
            return
        if isinstance(value.get("outbounds"), list):
            add(value)
            return
        for item in value.values():
            if isinstance(item, (dict, list)):
                walk(item, depth + 1)
            elif isinstance(item, str) and item[:1] in ("{", "["):
                decoded = _decode_field(item)
                if isinstance(decoded, (dict, list)):
                    walk(decoded, depth + 1)

    for root in roots:
        walk(root)
    if not profiles:
        raise ProviderError("Ahura response contains no usable profiles")
    return profiles


def extract_serial(text: str) -> str:
    """Return the next opaque server token, if the response rotated it."""
    try:
        payload = json.loads(text)
    except (ValueError, RecursionError):
        return ""
    if not isinstance(payload, dict):
        return ""
    roots = [payload.get("settings")]
    for name in ("config", "customConfig", "adsNormalConfig", "adsCustomConfig"):
        if name in payload:
            roots.append(_decode_field(payload[name]))
    visits = 0

    def find(value, depth=0):
        nonlocal visits
        visits += 1
        if visits > 10000 or depth > 16:
            return ""
        if isinstance(value, dict):
            candidate = _clean_text(value.get("e"), 4096, required=True)
            if candidate is not None and len(candidate) >= 16:
                return candidate
            for item in value.values():
                found = find(item, depth + 1)
                if found:
                    return found
        elif isinstance(value, list) and len(value) <= 2048:
            for item in value:
                found = find(item, depth + 1)
                if found:
                    return found
        return ""

    for root in roots:
        found = find(root)
        if found:
            return found
    return ""


def is_no_change_response(text: str) -> bool:
    """Recognize the provider's checkpoint response without weakening parsing."""
    try:
        payload = json.loads(text)
    except (ValueError, RecursionError):
        return False
    if not isinstance(payload, dict) or "config" not in payload or "customConfig" not in payload:
        return False
    config_valid, config_value = _decode_field_checked(payload.get("config"))
    custom_valid, custom_value = _decode_field_checked(payload.get("customConfig"))
    return (config_valid and custom_valid
            and config_value in ("", []) and custom_value in ("", []))


def _port(value):
    if isinstance(value, bool):
        return None
    try:
        value = int(value)
    except (TypeError, ValueError):
        return None
    return value if 1 <= value <= 65535 else None


def _public_endpoint(value):
    if not isinstance(value, str) or not value or len(value) > 253:
        return None
    value = value.strip().rstrip(".")
    try:
        endpoint = ipaddress.ip_address(value)
        if isinstance(endpoint, ipaddress.IPv6Address) and endpoint.ipv4_mapped:
            endpoint = endpoint.ipv4_mapped
        if not endpoint.is_global or endpoint.is_multicast:
            return None
        return str(endpoint)
    except ValueError:
        pass
    try:
        host = value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if not HOST_RE.fullmatch(host) or host.endswith(".invalid"):
        return None
    return host


def _mapped_endpoints(profile, address):
    direct = _public_endpoint(address)
    if direct:
        return [direct]
    if not isinstance(address, str):
        return []
    hosts = (profile.get("dns") or {}).get("hosts") if isinstance(profile.get("dns"), dict) else None
    if not isinstance(hosts, dict) or len(hosts) > 2048:
        return []
    normalized = address.rstrip(".").lower()
    mapped = hosts.get(address)
    if mapped is None:
        mapped = hosts.get(normalized)
    if mapped is None:
        mapped = hosts.get("full:" + normalized)
    values = mapped if isinstance(mapped, list) else [mapped]
    if len(values) > 16:
        return []
    result = []
    for value in values:
        endpoint = _public_endpoint(value)
        if endpoint and endpoint not in result:
            result.append(endpoint)
    return result


def _first(value):
    if isinstance(value, list):
        return value[0] if value else ""
    return value


def _stream_query(stream, fallback):
    if not isinstance(stream, dict) or "finalmask" in stream:
        return None
    network = str(stream.get("network") or "tcp").lower()
    if network == "splithttp":
        network = "xhttp"
    if network not in {"tcp", "ws", "xhttp", "grpc", "http", "httpupgrade"}:
        return None
    security = str(stream.get("security") or "none").lower()
    if security not in {"none", "tls", "reality"}:
        return None
    query = {"type": network, "security": security}
    if security == "tls":
        tls = stream.get("tlsSettings")
        if not isinstance(tls, dict) or tls.get("allowInsecure") is True:
            return None
        values = {
            "sni": tls.get("serverName") or fallback,
            "fp": tls.get("fingerprint"),
            "ech": tls.get("echConfigList"),
            "pcs": tls.get("pinnedPeerCertSha256"),
            "vcn": tls.get("verifyPeerCertByName"),
        }
        alpn = tls.get("alpn")
        if alpn:
            if not isinstance(alpn, list) or len(alpn) > 8:
                return None
            values["alpn"] = ",".join(str(item) for item in alpn)
        query.update({key: value for key, value in values.items() if value is not None and value != ""})
    elif security == "reality":
        reality = stream.get("realitySettings")
        if not isinstance(reality, dict) or reality.get("allowInsecure") is True:
            return None
        values = {
            "sni": reality.get("serverName") or fallback,
            "fp": reality.get("fingerprint") or "chrome",
            "pbk": reality.get("publicKey"), "sid": reality.get("shortId"),
            "spx": reality.get("spiderX"),
        }
        if not values["pbk"]:
            return None
        query.update({key: value for key, value in values.items() if value is not None and value != ""})
    if network == "ws":
        settings = stream.get("wsSettings") or {}
        headers = settings.get("headers") or {}
        query.update({"path": settings.get("path") or "/",
                      "host": _first(headers.get("Host") or headers.get("host") or "")})
    elif network == "xhttp":
        settings = stream.get("xhttpSettings") or stream.get("splithttpSettings") or {}
        query.update({"path": settings.get("path") or "/", "host": settings.get("host") or "",
                      "mode": settings.get("mode") or "auto"})
        if settings.get("extra") is not None:
            query["extra"] = json.dumps(settings["extra"], sort_keys=True,
                                        ensure_ascii=True, separators=(",", ":"))
    elif network == "grpc":
        settings = stream.get("grpcSettings") or {}
        # ZoneVPN's current share-link parser cannot preserve gRPC authority.
        # Dropping it would test a different tunnel than the provider sent.
        if settings.get("authority"):
            return None
        query.update({"serviceName": settings.get("serviceName") or ""})
        if settings.get("multiMode") is True:
            query["mode"] = "multi"
    elif network == "httpupgrade":
        settings = stream.get("httpupgradeSettings") or {}
        query.update({"path": settings.get("path") or "/", "host": settings.get("host") or ""})
    elif network == "http":
        settings = stream.get("httpSettings") or {}
        query.update({"path": settings.get("path") or "/", "host": ",".join(settings.get("host") or [])})
    elif network == "tcp":
        settings = stream.get("tcpSettings") or {}
        header = settings.get("header") or {}
        kind = str(header.get("type") or "none").lower()
        if kind not in {"none", "http"}:
            return None
        if kind == "http":
            request = header.get("request") or {}
            headers = request.get("headers") or {}
            query.update({"headerType": "http", "path": _first(request.get("path") or "/"),
                          "host": _first(headers.get("Host") or headers.get("host") or "")})
    clean = {}
    for key, value in query.items():
        if isinstance(value, (str, int, float)) and len(str(value)) <= 65536:
            clean[key] = str(value)
        else:
            return None
    return clean


def _vless_peers(settings):
    if not isinstance(settings, dict):
        return
    if isinstance(settings.get("vnext"), list):
        for peer in settings["vnext"][:32]:
            if not isinstance(peer, dict) or not isinstance(peer.get("users"), list):
                continue
            for user in peer["users"][:32]:
                if isinstance(user, dict):
                    yield peer.get("address"), peer.get("port"), user
    elif "address" in settings:
        yield settings.get("address"), settings.get("port"), settings


def _vless_links(profile, outbound, index):
    settings, stream = outbound.get("settings"), outbound.get("streamSettings")
    result = []
    for offset, (address, port_value, user) in enumerate(_vless_peers(settings)):
        endpoints, port = _mapped_endpoints(profile, address), _port(port_value)
        try:
            user_id = str(uuid.UUID(str(user.get("id") or "")))
        except ValueError:
            continue
        query = _stream_query(stream, str(address or ""))
        if not endpoints or port is None or query is None or query.get("security") not in {"tls", "reality"}:
            continue
        query["encryption"] = str(user.get("encryption") or "none")
        if user.get("flow"):
            query["flow"] = str(user["flow"])
        encoded = urllib.parse.urlencode(query)
        for endpoint in endpoints:
            host = f"[{endpoint}]" if ":" in endpoint else endpoint
            name = urllib.parse.quote(f"managed-vless-{index + 1:03d}-{offset + 1:02d}")
            result.append(f"vless://{user_id}@{host}:{port}?{encoded}#{name}")
    return result


def _ss_links(profile, outbound, index):
    settings = outbound.get("settings")
    stream = outbound.get("streamSettings") or {}
    if (not isinstance(settings, dict) or str(stream.get("network") or "tcp").lower() != "tcp"
            or str(stream.get("security") or "none").lower() not in {"", "none"}):
        return []
    servers = settings.get("servers")
    if not isinstance(servers, list) or len(servers) > 64:
        return []
    result = []
    for offset, server in enumerate(servers):
        if not isinstance(server, dict):
            continue
        method, password = server.get("method"), server.get("password")
        port = _port(server.get("port"))
        endpoints = _mapped_endpoints(profile, server.get("address"))
        if (not isinstance(method, str) or not isinstance(password, str) or not method or not password
                or method.lower() in {"none", "plain"} or len(method) > 64
                or len(password) > 4096 or port is None):
            continue
        userinfo = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
        for endpoint in endpoints:
            host = f"[{endpoint}]" if ":" in endpoint else endpoint
            name = urllib.parse.quote(f"managed-ss-{index + 1:03d}-{offset + 1:02d}")
            result.append(f"ss://{userinfo}@{host}:{port}#{name}")
    return result


def _trojan_links(profile, outbound, index):
    settings, stream = outbound.get("settings"), outbound.get("streamSettings")
    if not isinstance(settings, dict):
        return []
    servers = settings.get("servers")
    if not isinstance(servers, list):
        servers = [settings] if "address" in settings else []
    result = []
    for offset, server in enumerate(servers[:32]):
        if not isinstance(server, dict):
            continue
        password, port = server.get("password"), _port(server.get("port"))
        endpoints = _mapped_endpoints(profile, server.get("address"))
        query = _stream_query(stream, str(server.get("address") or ""))
        if (not isinstance(password, str) or not password or len(password) > 4096
                or port is None or not endpoints or query is None
                or query.get("security") != "tls"):
            continue
        encoded = urllib.parse.urlencode(query)
        for endpoint in endpoints:
            host = f"[{endpoint}]" if ":" in endpoint else endpoint
            name = urllib.parse.quote(f"managed-trojan-{index + 1:03d}-{offset + 1:02d}")
            result.append(f"trojan://{urllib.parse.quote(password, safe='')}@{host}:{port}?{encoded}#{name}")
    return result


def _vmess_links(profile, outbound, index):
    settings, stream = outbound.get("settings"), outbound.get("streamSettings")
    if not isinstance(settings, dict):
        return []
    peers = []
    if isinstance(settings.get("vnext"), list):
        for peer in settings["vnext"][:32]:
            if isinstance(peer, dict):
                for user in (peer.get("users") or [])[:32]:
                    if isinstance(user, dict):
                        peers.append((peer.get("address"), peer.get("port"), user))
    elif "address" in settings:
        peers.append((settings.get("address"), settings.get("port"), settings))
    result = []
    for offset, (address, port_value, user) in enumerate(peers):
        try:
            user_id = str(uuid.UUID(str(user.get("id") or "")))
        except ValueError:
            continue
        port, endpoints = _port(port_value), _mapped_endpoints(profile, address)
        query = _stream_query(stream, str(address or ""))
        if (port is None or not endpoints or query is None
                or query.get("security") not in {"none", "tls"}
                or any(query.get(key) for key in
                       ("pbk", "sid", "spx", "pcs", "ech", "vcn"))):
            continue
        for endpoint in endpoints:
            info = {
                "v": "2", "ps": f"managed-vmess-{index + 1:03d}-{offset + 1:02d}",
                "add": endpoint, "port": str(port), "id": user_id,
                "aid": str(user.get("alterId") or 0), "scy": str(user.get("security") or "auto"),
                "net": query.get("type", "tcp"), "type": query.get("headerType", "none"),
                "host": query.get("host", ""),
                "path": query.get("serviceName") if query.get("type") == "grpc" else query.get("path", ""),
                "tls": "" if query.get("security") == "none" else query.get("security", ""),
                "sni": query.get("sni", ""), "alpn": query.get("alpn", ""),
                "fp": query.get("fp", ""), "mode": query.get("mode", ""),
            }
            if query.get("extra"):
                info["extra"] = json.loads(query["extra"])
            raw = json.dumps(info, ensure_ascii=True, separators=(",", ":")).encode()
            result.append("vmess://" + base64.b64encode(raw).decode())
    return result


def extract_links(text: str, minimum=1) -> list[str]:
    profiles = decode_profiles(text)
    raw_links = []
    converters = {
        "vless": _vless_links, "shadowsocks": _ss_links,
        "trojan": _trojan_links, "vmess": _vmess_links,
    }
    for index, profile in enumerate(profiles):
        outbounds = profile.get("outbounds")
        if not isinstance(outbounds, list) or len(outbounds) > 256:
            continue
        for outbound in outbounds:
            if not isinstance(outbound, dict):
                continue
            converter = converters.get(str(outbound.get("protocol") or "").lower())
            if converter:
                raw_links.extend(converter(profile, outbound, index))
                if len(raw_links) > MAX_LINKS * 4:
                    raise ProviderError("Ahura response contains too many configs")
    accepted, seen = [], set()
    for link in raw_links:
        node = parse_link(link)
        if node is None or not encrypted_tunnel(node) or _public_endpoint(node.address) is None:
            continue
        key = dedup_key(node)
        if key not in seen:
            seen.add(key)
            accepted.append(link)
    if not int(minimum) <= len(accepted) <= MAX_LINKS:
        raise ProviderError("Ahura response has too few unique supported configs")
    return accepted


async def _read_limited(response, limit):
    encoding = response.headers.get("Content-Encoding", "identity").lower().strip()
    if encoding in ("", "identity"):
        decompressor = None
    elif encoding == "gzip":
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif encoding == "deflate":
        decompressor = zlib.decompressobj()
    else:
        raise ProviderError("unsupported Ahura response encoding")
    if response.content_length is not None and response.content_length > limit:
        raise ProviderError("Ahura response exceeds the size limit")
    body, transferred = bytearray(), 0
    async for chunk in response.content.iter_chunked(65536):
        transferred += len(chunk)
        if transferred > limit:
            raise ProviderError("Ahura response exceeds the size limit")
        try:
            decoded = decompressor.decompress(chunk, limit - len(body) + 1) if decompressor else chunk
        except zlib.error:
            raise ProviderError("invalid compressed Ahura response") from None
        if len(body) + len(decoded) > limit:
            raise ProviderError("Ahura response exceeds the size limit")
        body.extend(decoded)
    if decompressor:
        try:
            tail = decompressor.flush(limit - len(body) + 1)
        except zlib.error:
            raise ProviderError("invalid compressed Ahura response") from None
        if len(body) + len(tail) > limit or not decompressor.eof:
            raise ProviderError("Ahura response exceeds the size limit")
        body.extend(tail)
    return body.decode("utf-8-sig", "strict")


async def _request(session, secret):
    headers = {
        "Connection": "close", "User-agent": "ahura/1.1",
        "Package-Name": PACKAGE_NAME, "Device-ID": secret["device_id"],
        "Finger-Print": secret["fingerprint"], "Signal-Id": "null",
        "Android-Api": secret["android_api"], "android": secret["android_id"],
        "Mobile": secret["mobile"], "Type": "data",
        "App-Version": APP_VERSION, "App-Version-Code": APP_VERSION_CODE,
        "serial": secret["serial"], "App-Language": "en",
    }
    async with session.get(secret["api_url"], headers=headers,
                           allow_redirects=False) as response:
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
        due = parsedate_to_datetime(value).timestamp()
        return max(now, min(now + MAX_RETRY_AFTER, due))
    except (TypeError, ValueError, OverflowError):
        return now


def failure_policy(exc, now, failures):
    if isinstance(exc, ProviderCheckpoint):
        return ("error", "Ahura returned an empty checkpoint; cached configs retained",
                now + BASE_INTERVAL)
    exponent = min(3, max(0, int(failures)))
    transient = min(MAX_TRANSIENT_COOLDOWN, ERROR_COOLDOWN * (2 ** exponent))
    access = min(MAX_ACCESS_COOLDOWN, ERROR_COOLDOWN * (2 ** exponent))
    if isinstance(exc, ProviderHttpError):
        retry_due = _retry_after(exc.retry_after, now)
        if exc.status in (401, 403):
            return "access_denied", "Ahura provider access was denied", max(now + access, retry_due)
        if exc.status == 429:
            return "rate_limited", "Ahura provider rate limit is active", max(now + transient, retry_due)
        return "error", f"Ahura provider returned HTTP {exc.status}", max(now + transient, retry_due)
    if isinstance(exc, ProviderError):
        return "error", "Ahura provider response or setup validation failed", now + transient
    return "error", f"Ahura provider request failed ({type(exc).__name__})", now + transient


def _source_item(source_id, publisher_role="primary"):
    if publisher_role not in ("primary", "backup"):
        raise ProviderError("Ahura provider publisher role is invalid")
    cfg = config.load()
    if cfg.get("publisher_role") != publisher_role:
        return None
    item = next((row for row in api_sources.effective(cfg.get("api_sources", []))
                 if row["id"] == source_id), None)
    if item is None:
        raise ProviderError("Ahura API source is not configured")
    if item["url"]:
        raise ProviderError("Ahura API source must not have a public URL")
    return item


async def refresh(secret_path=DEFAULT_SECRET, source_id="ahuravpn", now=None,
                  publisher_role="primary"):
    now = time.time() if now is None else float(now)
    item = _source_item(source_id, publisher_role)
    if item is None:
        return {"ok": True, "status": "wrong_role", "requests": 0}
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
            api_sources.adopt_managed_cache(item, earliest, provider="ahura")
            return {"ok": True, "status": "scheduled", "requests": 0, "next_check_at": earliest}
        pre_due = now + interval + random.uniform(0, jitter)
        api_sources.begin_managed_refresh(item, now, pre_due, provider="ahura")
        request_sent = False
        try:
            secret = load_secret(Path(secret_path))
            if secret.get("fetch_role", "primary") != publisher_role:
                raise ProviderError("Ahura provider credential is bound to another publisher role")
            runtime_serial = _load_runtime_serial()
            if runtime_serial:
                secret["serial"] = runtime_serial
            connector = aiohttp.TCPConnector(
                resolver=PublicResolver(), limit=1, limit_per_host=1,
                family=socket.AF_UNSPEC)
            timeout = aiohttp.ClientTimeout(total=45, connect=10, sock_read=30)
            async with aiohttp.ClientSession(
                    connector=connector, timeout=timeout, auto_decompress=False,
                    cookie_jar=aiohttp.DummyCookieJar(), trust_env=False,
                    headers={"Accept-Encoding": "gzip, deflate, identity"}) as session:
                request_sent = True
                text = await _request(session, secret)
            try:
                links = extract_links(text, minimum=MIN_LINKS)
            except ProviderError:
                if not record.get("links") or not is_no_change_response(text):
                    raise
                next_serial = extract_serial(text) or secret["serial"]
                if next_serial:
                    _atomic_json(state.STATE_DIR / "ahura-provider-state.json",
                                 {"serial": next_serial})
                raise ProviderCheckpoint(
                    "Ahura returned an empty checkpoint before freshness could be proven")
            next_serial = extract_serial(text) or secret["serial"]
            completed = time.time()
            next_due = completed + interval + random.uniform(0, jitter)
            if next_serial:
                _atomic_json(state.STATE_DIR / "ahura-provider-state.json",
                             {"serial": next_serial})
            installed = api_sources.finish_managed_refresh(
                item, links, completed, next_due, provider="ahura")
            return {"ok": True, "status": installed["status"],
                    "requests": int(request_sent), "api_requests": int(request_sent),
                    "links": len(installed["links"]), "next_check_at": next_due}
        except Exception as exc:
            latest = api_sources.read_record(item)
            status, message, next_due = failure_policy(
                exc, time.time(), int(latest.get("failures", 0)))
            failed = api_sources.fail_managed_refresh(
                item, now, next_due, status, message, provider="ahura")
            return {"ok": False, "status": failed["status"],
                    "requests": int(request_sent), "api_requests": int(request_sent),
                    "links": len(failed.get("links", [])), "next_check_at": next_due}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Refresh the managed Ahura config source")
    parser.add_argument("--secret", type=Path, default=DEFAULT_SECRET)
    parser.add_argument("--source-id", default="ahuravpn")
    parser.add_argument("--publisher-role", choices=("primary", "backup"), default="primary")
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
