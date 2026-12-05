import base64
import gzip
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from zonevpn import api_sources, replica, runner, shah_provider, state
from zonevpn.links import parse_link
from zonevpn.rename import build_output


UUID = "12345678-1234-1234-1234-123456789abc"
ITEM = {
    "id": "shahvpn", "name": "ShahVPN", "url": "", "enabled": True,
    "refresh_minutes": 10, "stale_hours": 24,
}


def ss_outbound(index):
    return {
        "protocol": "shadowsocks",
        "settings": {"servers": [{
            "address": f"node-{index}.invalid", "port": 443,
            "method": "chacha20-ietf-poly1305", "password": f"secret-{index}",
        }]},
        "streamSettings": {"sockopt": {"domainStrategy": "UseIP"}},
    }


def ss_profile(private=False):
    mapped = "127.0.0.1" if private else None
    hosts = {f"node-{i}.invalid": mapped or f"1.1.1.{i + 1}" for i in range(5)}
    return {"dns": {"hosts": hosts}, "outbounds": [ss_outbound(i) for i in range(5)]}


def vless_profile(index=0, insecure=False):
    address = f"smart-{index}.example"
    return {
        "dns": {"hosts": {address: "8.8.8.8"}},
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "address": address, "port": 443,
                "id": UUID if index == 0 else "22345678-1234-1234-1234-123456789abc",
                "encryption": "none", "flow": "", "level": 8,
            },
            "streamSettings": {
                "network": "tcp", "security": "tls",
                "tlsSettings": {
                    "serverName": f"sni-{index}.example", "fingerprint": "chrome",
                    "allowInsecure": insecure, "alpn": ["h2", "http/1.1"],
                    "echConfigList": f"ech-value-{index}",
                },
                "tcpSettings": {"header": {"type": "none"}},
            },
        }],
    }


def payload(private=False, insecure=False):
    normal = [{"config": json.dumps(ss_profile(private))} for _ in range(10)]
    smart = [
        {"config": json.dumps(vless_profile(0, insecure))},
        {"config": json.dumps(vless_profile(1, insecure))},
    ]
    return {"configs": {"normal": normal, "smart": smart, "openvpn": []}}


def wrapper(value, key=b"x" * 32, timestamp=1_000_000_000_000, iv=b"i" * 16):
    plain = gzip.compress(json.dumps(value, separators=(",", ":")).encode())
    encryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    encrypted = iv + encryptor.update(plain) + encryptor.finalize()
    return json.dumps({
        "data": base64.urlsafe_b64encode(encrypted).decode().rstrip("="),
        "timestamp": str(timestamp),
    })


class FakeSession:
    kwargs = None

    def __init__(self, *args, **kwargs):
        type(self).kwargs = kwargs

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class FakeContent:
    def __init__(self, value):
        self.value = value

    async def iter_chunked(self, _size):
        yield self.value


class FakeResponse:
    def __init__(self, value, encoding="identity", status=200):
        self.headers = {"Content-Encoding": encoding}
        self.content_length = len(value)
        self.content = FakeContent(value)
        self.status = status

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class CaptureSession:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def get(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return self.response


class ShahProviderTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self.tmp.name)
        self.patches = [
            patch.object(state, "STATE_DIR", self.state_dir),
            patch.object(shah_provider, "RUNTIME_FILE", self.state_dir / "shah-provider-state.json"),
            patch.object(shah_provider, "LOCK_FILE", self.state_dir / "shah-provider.lock"),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.tmp.cleanup()

    def test_wrapper_round_trip_and_timestamp_validation(self):
        decoded, timestamp, digest = shah_provider.decode_wrapper(
            wrapper(payload()), b"x" * 32, now=1_000_000_000)
        self.assertEqual(decoded, payload())
        self.assertEqual(timestamp, 1_000_000_000_000)
        self.assertEqual(len(digest), 64)
        decoded_magic, _, _ = shah_provider.decode_wrapper(
            wrapper(payload(), iv=b"x" * 16), b"x" * 32, now=1_000_000_000)
        self.assertEqual(decoded_magic, payload())
        with self.assertRaises(shah_provider.ProviderError):
            shah_provider.decode_wrapper(wrapper(payload(), timestamp=1), b"x" * 32, now=1000)

    def test_fixture_keeps_seven_semantically_unique_links(self):
        links = shah_provider.extract_links(payload())
        nodes = [parse_link(link) for link in links]
        self.assertEqual(len(links), 7)
        self.assertEqual({node.protocol for node in nodes}, {"shadowsocks", "vless"})
        self.assertTrue(all(shah_provider._public_ip(node.address) for node in nodes))
        vless = [node for node in nodes if node.protocol == "vless"]
        self.assertEqual(len(vless), 2)
        self.assertEqual(
            {node.outbound["streamSettings"]["tlsSettings"]["echConfigList"] for node in vless},
            {"ech-value-0", "ech-value-1"})

    def test_shah_remark_is_server_only_and_never_public(self):
        node = parse_link(shah_provider.extract_links(payload())[0])
        node.country = "DE"
        node.ping = 100
        node.extra["src"] = "API:ShahVPN"
        public = build_output([node])
        self.assertNotIn("ShahVPN", json.dumps(public, ensure_ascii=False))
        self.assertNotIn("source", public["configs"][0])
        with patch.object(state, "write_servers") as write_servers, \
                patch.object(state, "write_status"):
            runner._write_state([node], public, True, False, True, 1.0)
        internal = write_servers.call_args.args[0][0]
        self.assertEqual(internal["source"], "ShahVPN")
        self.assertNotIn("ShahVPN", internal["config"])

    def test_private_mapping_and_insecure_tls_fail_closed(self):
        with self.assertRaises(shah_provider.ProviderError):
            shah_provider.extract_links(payload(private=True))
        mixed = payload()
        first = json.loads(mixed["configs"]["normal"][0]["config"])
        first["dns"]["hosts"]["node-0.invalid"] = "127.0.0.1"
        mixed["configs"]["normal"][0]["config"] = json.dumps(first)
        with self.assertRaises(shah_provider.ProviderError):
            shah_provider.extract_links(mixed)
        with self.assertRaises(shah_provider.ProviderError):
            shah_provider.extract_links(payload(insecure=True))

    def test_secret_permissions_and_fields_are_validated(self):
        path = self.state_dir / "secret.json"
        path.write_text(json.dumps({
            "api_key": "a" * 36, "decrypt_key_hex": (b"x" * 32).hex(),
            "version": "700.70",
        }), encoding="utf-8")
        os.chmod(path, 0o600)
        loaded = shah_provider.load_secret(path)
        self.assertEqual(loaded["version"], "700.70")
        self.assertEqual(loaded["fetch_role"], "primary")
        self.assertNotIn("a" * 36, json.dumps({"version": loaded["version"]}))
        path.write_text(json.dumps({
            "api_key": "ApiKey leaked", "decrypt_key_hex": (b"x" * 32).hex(),
        }), encoding="utf-8")
        with self.assertRaises(shah_provider.ProviderError):
            shah_provider.load_secret(path)
        path.write_text(json.dumps({
            "api_key": "a" * 36, "decrypt_key_hex": (b"x" * 32).hex(),
            "proxy_url": shah_provider.LOCAL_EGRESS_PROXY,
        }), encoding="utf-8")
        loaded = shah_provider.load_secret(path)
        self.assertEqual(loaded["proxy_url"], shah_provider.LOCAL_EGRESS_PROXY)
        self.assertEqual(loaded["fetch_role"], "primary")
        value = json.loads(path.read_text(encoding="utf-8"))
        value["proxy_url"] = "socks5://65.109.181.36:19090"
        path.write_text(json.dumps(value), encoding="utf-8")
        with self.assertRaises(shah_provider.ProviderError):
            shah_provider.load_secret(path)
        value["proxy_url"] = ""
        value["fetch_role"] = "backup"
        path.write_text(json.dumps(value), encoding="utf-8")
        self.assertEqual(shah_provider.load_secret(path)["fetch_role"], "backup")
        value["fetch_role"] = "secondary"
        path.write_text(json.dumps(value), encoding="utf-8")
        with self.assertRaises(shah_provider.ProviderError):
            shah_provider.load_secret(path)

    def test_only_one_provider_instance_can_hold_the_lock(self):
        with shah_provider._exclusive_lock():
            with self.assertRaises(shah_provider.ProviderBusy):
                with shah_provider._exclusive_lock():
                    self.fail("second lock unexpectedly succeeded")

    async def test_gzip_is_bounded_and_decoded(self):
        encoded = gzip.compress(b"provider-response")
        self.assertEqual(
            await shah_provider._read_limited(FakeResponse(encoded, "gzip"), 1024),
            "provider-response")
        bomb = gzip.compress(b"x" * 2048)
        with self.assertRaises(shah_provider.ProviderError):
            await shah_provider._read_limited(FakeResponse(bomb, "gzip"), 1024)
        with self.assertRaises(shah_provider.ProviderError):
            await shah_provider._read_limited(
                FakeResponse(gzip.compress(b"ok") + b"trailing", "gzip"), 1024)
        with self.assertRaises(shah_provider.ProviderError):
            shah_provider._decompress_bounded(gzip.compress(b"ok") + b"trailing", 1024)

    def test_vless_without_a_peer_fails_closed(self):
        broken = payload()
        profile = json.loads(broken["configs"]["smart"][0]["config"])
        profile["outbounds"][0]["settings"] = {}
        broken["configs"]["smart"][0]["config"] = json.dumps(profile)
        with self.assertRaises(shah_provider.ProviderError):
            shah_provider.extract_links(broken)

    async def test_request_is_exact_get_without_redirects(self):
        session = CaptureSession(FakeResponse(b"{}"))
        text = await shah_provider._request(session, {"api_key": "secret", "version": "700.70"})
        self.assertEqual(text, "{}")
        args, kwargs = session.calls[0]
        self.assertEqual(args, (shah_provider.API_URL,))
        self.assertEqual(kwargs["params"], {"v": "700.70"})
        self.assertFalse(kwargs["allow_redirects"])
        self.assertEqual(kwargs["headers"]["authorization"], "ApiKey secret")

    def test_failures_start_near_five_minutes_then_back_off(self):
        with patch.object(shah_provider.random, "uniform", return_value=0):
            first = shah_provider.failure_policy(
                shah_provider.ProviderHttpError(503), 1000, 0)[2]
            repeated = shah_provider.failure_policy(TimeoutError(), 1000, 10)[2]
        self.assertEqual(first, 1300)
        self.assertEqual(repeated, 2800)
        denied = shah_provider.failure_policy(
            shah_provider.ProviderHttpError(403), 1000, 10)[2]
        self.assertEqual(denied, 4600)
        limited = shah_provider.failure_policy(
            shah_provider.ProviderHttpError(429, "7200"), 1000, 0)[2]
        self.assertEqual(limited, 8200)

    async def test_backup_or_unknown_role_never_reaches_network(self):
        for configured in ({"publisher_role": "backup"}, {}, {"publisher_role": "unknown"}):
            with self.subTest(configured=configured), \
                    patch.object(shah_provider.config, "load", return_value=configured), \
                    patch.object(shah_provider, "_request", new=AsyncMock()) as request:
                result = await shah_provider.refresh(now=1000)
                self.assertEqual(result["status"], "not_primary")
                request.assert_not_awaited()

    async def test_explicit_backup_role_fetches_with_backup_bound_secret(self):
        secret = {"api_key": "a" * 36, "decrypt_key": b"x" * 32,
                  "version": "700.70", "proxy_url": "", "fetch_role": "backup"}
        response = wrapper(payload(), timestamp=1_000_000_000_000)
        with patch.object(shah_provider.config, "load", return_value={
                    "publisher_role": "backup", "api_sources": [ITEM]}), \
                patch.object(api_sources, "effective", return_value=[ITEM]), \
                patch.object(shah_provider, "load_secret", return_value=secret), \
                patch.object(shah_provider.aiohttp, "TCPConnector", return_value=object()), \
                patch.object(shah_provider.aiohttp, "ClientSession", FakeSession), \
                patch.object(shah_provider, "_request", new=AsyncMock(return_value=response)) as request, \
                patch.object(shah_provider.random, "uniform", return_value=0), \
                patch.object(shah_provider.time, "time", return_value=1_000_000_000):
            result = await shah_provider.refresh(
                now=1_000_000_000, publisher_role="backup")
        self.assertTrue(result["ok"])
        self.assertEqual(result["requests"], 1)
        self.assertEqual(result["links"], 7)
        request.assert_awaited_once()

    async def test_backup_rejects_primary_bound_secret_without_request(self):
        secret = {"api_key": "a" * 36, "decrypt_key": b"x" * 32,
                  "version": "700.70", "proxy_url": "", "fetch_role": "primary"}
        with patch.object(shah_provider.config, "load", return_value={
                    "publisher_role": "backup", "api_sources": [ITEM]}), \
                patch.object(api_sources, "effective", return_value=[ITEM]), \
                patch.object(shah_provider, "load_secret", return_value=secret), \
                patch.object(shah_provider, "_request", new=AsyncMock()) as request, \
                patch.object(shah_provider.random, "uniform", return_value=0), \
                patch.object(shah_provider.time, "time", return_value=1_000_000_000):
            result = await shah_provider.refresh(
                now=1_000_000_000, publisher_role="backup")
        self.assertFalse(result["ok"])
        self.assertEqual(result["requests"], 0)
        request.assert_not_awaited()

    def test_cli_passes_explicit_backup_publisher_role(self):
        result = {"ok": True, "status": "cooldown", "requests": 0}
        with patch.object(shah_provider, "refresh", new=AsyncMock(return_value=result)) as refresh, \
                patch("builtins.print"):
            code = shah_provider.main(["--publisher-role", "backup"])
        self.assertEqual(code, 0)
        refresh.assert_awaited_once()
        self.assertEqual(refresh.await_args.kwargs["publisher_role"], "backup")

    async def test_persisted_cooldown_sends_zero_requests(self):
        links = shah_provider.extract_links(payload())
        api_sources.finish_managed_refresh(ITEM, links, 100, 2000, provider="shah")
        with patch.object(shah_provider, "_source_item", return_value=ITEM), \
                patch.object(shah_provider, "load_secret", side_effect=AssertionError("secret read")), \
                patch.object(shah_provider, "_request", new=AsyncMock()) as request:
            result = await shah_provider.refresh(now=1000)
        self.assertEqual(result["status"], "cooldown")
        self.assertEqual(result["requests"], 0)
        request.assert_not_awaited()

    async def test_success_installs_only_unique_links_and_disables_proxy_env(self):
        secret = {"api_key": "a" * 36, "decrypt_key": b"x" * 32, "version": "700.70"}
        response = wrapper(payload(), timestamp=1_000_000_000_000)
        with patch.object(shah_provider, "_source_item", return_value=ITEM), \
                patch.object(shah_provider, "load_secret", return_value=secret), \
                patch.object(shah_provider.aiohttp, "TCPConnector", return_value=object()), \
                patch.object(shah_provider.aiohttp, "ClientSession", FakeSession), \
                patch.object(shah_provider, "_request", new=AsyncMock(return_value=response)) as request, \
                patch.object(shah_provider.random, "uniform", return_value=0), \
                patch.object(shah_provider.time, "time", return_value=1_000_000_000):
            result = await shah_provider.refresh(now=1_000_000_000)
        self.assertTrue(result["ok"])
        self.assertEqual(result["requests"], 1)
        self.assertEqual(result["links"], 7)
        self.assertEqual(len(api_sources.read_record(ITEM)["links"]), 7)
        self.assertFalse(FakeSession.kwargs["trust_env"])
        request.assert_awaited_once()

    async def test_local_proxy_uses_remote_dns_without_direct_fallback(self):
        secret = {"api_key": "a" * 36, "decrypt_key": b"x" * 32,
                  "version": "700.70", "proxy_url": shah_provider.LOCAL_EGRESS_PROXY}
        response = wrapper(payload(), timestamp=1_000_000_000_000)
        with patch.object(shah_provider, "_source_item", return_value=ITEM), \
                patch.object(shah_provider, "load_secret", return_value=secret), \
                patch.object(shah_provider.ProxyConnector, "from_url", return_value=object()) as proxy, \
                patch.object(shah_provider.aiohttp, "TCPConnector") as direct, \
                patch.object(shah_provider.aiohttp, "ClientSession", FakeSession), \
                patch.object(shah_provider, "_request", new=AsyncMock(return_value=response)) as request, \
                patch.object(shah_provider.random, "uniform", return_value=0), \
                patch.object(shah_provider.time, "time", return_value=1_000_000_000):
            result = await shah_provider.refresh(now=1_000_000_000)
        self.assertTrue(result["ok"])
        proxy.assert_called_once_with(
            shah_provider.LOCAL_EGRESS_PROXY, rdns=True, limit=1, limit_per_host=1)
        direct.assert_not_called()
        request.assert_awaited_once()

    async def test_replay_runtime_rejects_rollback_and_keeps_last_good(self):
        shah_provider._atomic_json(
            shah_provider.RUNTIME_FILE,
            {"last_timestamp": 2_000_000, "last_digest": "a" * 64})
        runtime = shah_provider._load_runtime()
        self.assertEqual(runtime["last_timestamp"], 2_000_000)
        self.assertEqual(runtime["last_digest"], "a" * 64)
        links = shah_provider.extract_links(payload())
        api_sources.finish_managed_refresh(ITEM, links, 999, 1000, provider="shah")
        secret = {"api_key": "a" * 36, "decrypt_key": b"x" * 32, "version": "700.70"}
        response = wrapper(payload(), timestamp=1_000_000_000_000)
        with patch.object(shah_provider, "_source_item", return_value=ITEM), \
                patch.object(shah_provider, "load_secret", return_value=secret), \
                patch.object(shah_provider, "_load_runtime", return_value={
                    "last_timestamp": 1_000_000_000_001, "last_digest": "a" * 64}), \
                patch.object(shah_provider.aiohttp, "TCPConnector", return_value=object()), \
                patch.object(shah_provider.aiohttp, "ClientSession", FakeSession), \
                patch.object(shah_provider, "_request", new=AsyncMock(return_value=response)), \
                patch.object(shah_provider.time, "time", return_value=1_000_000_000), \
                patch.object(shah_provider.random, "uniform", return_value=0):
            result = await shah_provider.refresh(now=1000)
        self.assertFalse(result["ok"])
        self.assertEqual(len(api_sources.read_record(ITEM)["links"]), 7)

    async def test_replay_watermark_is_committed_before_cache_publish(self):
        secret = {"api_key": "a" * 36, "decrypt_key": b"x" * 32, "version": "700.70"}
        response = wrapper(payload(), timestamp=1_000_000_000_000)
        with patch.object(shah_provider, "_source_item", return_value=ITEM), \
                patch.object(shah_provider, "load_secret", return_value=secret), \
                patch.object(shah_provider.aiohttp, "TCPConnector", return_value=object()), \
                patch.object(shah_provider.aiohttp, "ClientSession", FakeSession), \
                patch.object(shah_provider, "_request", new=AsyncMock(return_value=response)), \
                patch.object(api_sources, "finish_managed_refresh", side_effect=OSError("disk")), \
                patch.object(shah_provider.time, "time", return_value=1_000_000_000), \
                patch.object(shah_provider.random, "uniform", return_value=0):
            result = await shah_provider.refresh(now=1_000_000_000)
        self.assertFalse(result["ok"])
        runtime = shah_provider._load_runtime()
        self.assertEqual(runtime["last_timestamp"], 1_000_000_000_000)
        self.assertEqual(len(runtime["last_digest"]), 64)

    def test_failure_keeps_last_good_visible_in_health(self):
        now = time.time()
        links = shah_provider.extract_links(payload())
        original = api_sources.finish_managed_refresh(
            ITEM, links, now - 60, now + 600, provider="shah")
        failed = api_sources.fail_managed_refresh(
            ITEM, now, now + 300, "error", "Shah provider request failed", provider="shah")
        self.assertEqual(failed["links"], original["links"])
        health = api_sources.health(ITEM, failed, now + 1)
        self.assertEqual(health["status"], "error")
        self.assertTrue(health["using_cached"])
        self.assertEqual(health["links"], 7)

    async def test_replica_transfers_cache_but_no_credentials(self):
        now = time.time()
        links = shah_provider.extract_links(payload())
        api_sources.finish_managed_refresh(ITEM, links, now, now + 600, provider="shah")
        value = {
            "version": 1, "created_at": now, "sources": [], "blocklist": [], "manual": [],
            "api_sources": [ITEM], "api_source_cache": api_sources.export_cache([ITEM]),
        }
        replica.validate(value)
        serialized = json.dumps(value)
        self.assertNotIn("api_key", serialized)
        self.assertNotIn("decrypt_key", serialized)
        backup = self.state_dir / "backup"
        backup.mkdir()
        with patch.object(state, "STATE_DIR", backup):
            replica.apply(serialized)
            configs = await api_sources.collect([])
        self.assertEqual(len(configs), 7)


if __name__ == "__main__":
    unittest.main()
