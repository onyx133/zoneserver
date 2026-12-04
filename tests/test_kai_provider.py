import json
import gzip
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from zonevpn import api_sources, kai_provider, replica, state


UUID = "12345678-1234-1234-1234-123456789abc"
ITEM = {
    "id": "kaivpn", "name": "KaiVPN", "url": "", "enabled": True,
    "refresh_minutes": 10, "stale_hours": 24,
}


def link(index, name="Kai"):
    return f"vless://{UUID}@1.1.1.{index + 1}:443?security=none&type=tcp#{name}"


def payload():
    rows = [{"config": link(i)} for i in range(10)]
    rows.append({"config": link(0, "Renamed")})
    return {"servers": rows, "splash": []}


class FakeSession:
    def __init__(self, *args, **kwargs):
        pass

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
    def __init__(self, value, encoding="identity"):
        self.headers = {"Content-Encoding": encoding}
        self.content_length = len(value)
        self.content = FakeContent(value)


class KaiProviderTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self.tmp.name)
        self.patches = [
            patch.object(state, "STATE_DIR", self.state_dir),
            patch.object(kai_provider, "RUNTIME_FILE", self.state_dir / "kai-provider-state.json"),
            patch.object(kai_provider, "LOCK_FILE", self.state_dir / "kai-provider.lock"),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.tmp.cleanup()

    def test_routes_are_https_post_and_exactly_allowlisted(self):
        routes = kai_provider.parse_routes({"urls": [
            {"method": "GET", "url": "https://akhtarbuy.cc/"},
            {"method": "POST", "url": "http://akhtarbuy.cc/"},
            {"method": "POST", "url": "https://127.0.0.1/"},
            {"method": "POST", "url": "https://evil.example/"},
            {"method": "POST", "url": "https://akhtarbuy.cc/"},
        ]}, {"akhtarbuy.cc"})
        self.assertEqual(routes, ["https://akhtarbuy.cc/"])

    def test_configs_are_parsed_and_deduplicated_by_endpoint(self):
        self.assertEqual(len(kai_provider.extract_links(payload())), 10)
        with self.assertRaises(kai_provider.ProviderError):
            kai_provider.extract_links({"servers": [{"config": "file:///etc/passwd"}] * 10,
                                        "splash": []})

    def test_secret_permissions_and_fields_are_validated(self):
        path = self.state_dir / "secret.json"
        value = {
            "firebase_token": "token", "device_id": "device",
            "inner_key_hex": (b"x" * 32).hex(),
            "allowed_hosts": ["akhtarbuy.cc"],
            "initial_routes": [{"method": "POST", "url": "https://akhtarbuy.cc/"}],
            "cert_md5": "A" * 32, "app_code": "3", "timezone": "Asia/Tehran",
        }
        path.write_text(json.dumps(value), encoding="utf-8")
        os.chmod(path, 0o600)
        loaded = kai_provider.load_secret(path)
        self.assertEqual(loaded["initial_routes"], ["https://akhtarbuy.cc/"])
        self.assertNotIn("token", json.dumps({"routes": loaded["initial_routes"]}))

    def test_only_one_provider_instance_can_hold_the_lock(self):
        with kai_provider._exclusive_lock():
            with self.assertRaises(kai_provider.ProviderBusy):
                with kai_provider._exclusive_lock():
                    self.fail("second lock unexpectedly succeeded")

    def test_crypto_round_trip_and_form_do_not_contain_plain_credentials(self):
        key = b"x" * 32
        encrypted = kai_provider._encrypt(key, json.dumps(payload()))
        self.assertEqual(kai_provider.decrypt_response(key, encrypted), payload())
        form = kai_provider.build_form({
            "inner_key": key, "firebase_token": "secret-token", "device_id": "secret-device",
            "app_code": "3", "cert_md5": "A" * 32, "timezone": "Asia/Tehran",
        }, 123456)
        self.assertNotIn("secret-token", json.dumps(form))
        self.assertNotIn("secret-device", json.dumps(form))

    async def test_gzip_is_bounded_and_decoded(self):
        encoded = gzip.compress(b"provider-response")
        self.assertEqual(await kai_provider._read_limited(FakeResponse(encoded, "gzip"), 1024),
                         "provider-response")
        bomb = gzip.compress(b"x" * 2048)
        with self.assertRaises(kai_provider.ProviderError):
            await kai_provider._read_limited(FakeResponse(bomb, "gzip"), 1024)

    def test_failures_wait_about_five_minutes_and_honor_retry_after(self):
        status, _, due = kai_provider.failure_policy(
            kai_provider.ProviderHttpError(429, "120"), 1000, 0)
        self.assertEqual(status, "rate_limited")
        self.assertGreaterEqual(due, 1000 + 300)
        status, _, due = kai_provider.failure_policy(
            kai_provider.ProviderHttpError(403), 1000, 0)
        self.assertEqual(status, "access_denied")
        self.assertGreaterEqual(due, 1000 + 300)
        with patch.object(kai_provider.random, "uniform", return_value=0):
            status, _, first_due = kai_provider.failure_policy(
                kai_provider.ProviderHttpError(503), 1000, 0)
            _, _, second_due = kai_provider.failure_policy(
                kai_provider.ProviderHttpError(503), 1000, 1)
        self.assertEqual(status, "error")
        self.assertEqual(first_due, 1000 + 300)
        self.assertEqual(second_due, 1000 + 300)
        with patch.object(kai_provider.random, "uniform", return_value=60):
            _, _, network_due = kai_provider.failure_policy(TimeoutError(), 1000, 99)
        self.assertEqual(network_due, 1000 + 360)
        _, _, retry_due = kai_provider.failure_policy(
            kai_provider.ProviderHttpError(503, "7200"), 1000, 0)
        self.assertEqual(retry_due, 8200)
        _, _, clamped = kai_provider.failure_policy(
            kai_provider.ProviderHttpError(429, "9" * 10000), 1000, 0)
        self.assertEqual(clamped, 1000 + kai_provider.MAX_RETRY_AFTER)

    async def test_backup_role_never_reaches_network(self):
        with patch.object(kai_provider.config, "load", return_value={"publisher_role": "backup"}), \
                patch.object(kai_provider, "_request", new=AsyncMock()) as request:
            result = await kai_provider.refresh(now=1000)
        self.assertEqual(result["status"], "not_primary")
        request.assert_not_awaited()

    async def test_missing_or_unknown_role_never_reaches_network(self):
        for configured in ({}, {"publisher_role": "unknown"}):
            with self.subTest(configured=configured), \
                    patch.object(kai_provider.config, "load", return_value=configured), \
                    patch.object(kai_provider, "_request", new=AsyncMock()) as request:
                result = await kai_provider.refresh(now=1000)
                self.assertEqual(result["status"], "not_primary")
                request.assert_not_awaited()

    def test_private_and_hostname_endpoints_are_never_admitted(self):
        unsafe = [
            f"vless://{UUID}@127.0.0.1:443?security=none&type=tcp#loopback",
            f"vless://{UUID}@169.254.169.254:443?security=none&type=tcp#metadata",
            f"vless://{UUID}@[::1]:443?security=none&type=tcp#ipv6",
            f"vless://{UUID}@internal.example:443?security=none&type=tcp#hostname",
        ]
        value = {"servers": [{"config": link(i)} for i in range(10)]
                 + [{"config": row} for row in unsafe], "splash": []}
        accepted = kai_provider.extract_links(value)
        self.assertEqual(len(accepted), 10)
        self.assertFalse(any(row in accepted for row in unsafe))

    async def test_persisted_cooldown_never_reaches_secret_or_network(self):
        record = {
            "endpoint": api_sources._endpoint(ITEM), "links": [link(0)], "validators": {},
            "digest": "", "last_attempt": 100, "last_success": 100,
            "changed_at": 100, "next_check_at": 2000, "failures": 0,
            "status": "ok", "message": "ok", "imported_snapshot": True,
            "allow_plaintext": True, "managed_provider": "kai",
            "snapshot_label": "kai managed provider",
        }
        api_sources._save(ITEM, record)
        with patch.object(kai_provider, "_source_item", return_value=ITEM), \
                patch.object(kai_provider, "load_secret", side_effect=AssertionError("secret read")), \
                patch.object(kai_provider, "_request", new=AsyncMock()) as request:
            result = await kai_provider.refresh(now=1000)
        self.assertEqual(result["status"], "cooldown")
        self.assertEqual(result["requests"], 0)
        request.assert_not_awaited()

    async def test_recent_reviewed_cache_is_adopted_without_request(self):
        api_sources.import_snapshot(ITEM, [link(i) for i in range(10)], 1000,
                                    label="reviewed", allow_plaintext=True)
        with patch.object(kai_provider, "_source_item", return_value=ITEM), \
                patch.object(kai_provider, "_request", new=AsyncMock()) as request:
            result = await kai_provider.refresh(now=1200)
        self.assertEqual(result["status"], "scheduled")
        self.assertEqual(result["requests"], 0)
        self.assertEqual(api_sources.read_record(ITEM)["managed_provider"], "kai")
        request.assert_not_awaited()

    async def test_one_successful_request_installs_only_unique_links(self):
        secret = {
            "inner_key": b"x" * 32, "firebase_token": "token", "device_id": "device",
            "app_code": "3", "cert_md5": "A" * 32, "timezone": "Asia/Tehran",
            "allowed_hosts": {"akhtarbuy.cc"}, "initial_routes": ["https://akhtarbuy.cc/"],
        }
        encrypted = kai_provider._encrypt(secret["inner_key"], json.dumps(payload()))
        runtime = {"routes": secret["initial_routes"], "last_discovery": 1000,
                   "route_cursor": 0, "last_successful_route": ""}
        with patch.object(kai_provider, "_source_item", return_value=ITEM), \
                patch.object(kai_provider, "load_secret", return_value=secret), \
                patch.object(kai_provider, "_load_runtime", return_value=runtime), \
                patch.object(kai_provider.aiohttp, "TCPConnector", return_value=object()), \
                patch.object(kai_provider.aiohttp, "ClientSession", FakeSession), \
                patch.object(kai_provider, "_request", new=AsyncMock(return_value=encrypted)) as request, \
                patch.object(kai_provider.random, "uniform", return_value=0), \
                patch.object(kai_provider.time, "time", return_value=1001):
            result = await kai_provider.refresh(now=1000)
        self.assertTrue(result["ok"])
        self.assertEqual(result["requests"], 1)
        self.assertEqual(result["links"], 10)
        self.assertEqual(len(api_sources.read_record(ITEM)["links"]), 10)
        request.assert_awaited_once()

    def test_failure_keeps_last_good_and_is_visible_in_health(self):
        captured = time.time() - 60
        original = api_sources.import_snapshot(
            ITEM, [link(i) for i in range(10)], captured,
            label="reviewed", allow_plaintext=True)
        api_sources.adopt_managed_cache(ITEM, captured + 3600,
                                        provider="kai", allow_plaintext=True)
        api_sources.begin_managed_refresh(ITEM, captured + 100, captured + 3700,
                                          provider="kai", allow_plaintext=True)
        failed = api_sources.fail_managed_refresh(
            ITEM, captured + 100, captured + 7300, "error", "Kai provider request failed",
            provider="kai", allow_plaintext=True)
        self.assertEqual(failed["links"], original["links"])
        self.assertEqual(failed["last_success"], original["last_success"])
        health = api_sources.health(ITEM, failed, captured + 200)
        self.assertEqual(health["status"], "error")
        self.assertTrue(health["using_cached"])
        self.assertEqual(health["links"], 10)
        expired = api_sources.health(ITEM, failed, captured + 25 * 3600)
        self.assertEqual(expired["status"], "error")
        self.assertTrue(expired["expired"])
        self.assertEqual(expired["links"], 0)

    async def test_replica_transfers_cache_but_no_provider_credentials(self):
        now = time.time()
        api_sources.finish_managed_refresh(
            ITEM, [link(i) for i in range(10)], now, now + 600,
            provider="kai", allow_plaintext=True)
        value = {
            "version": 1, "created_at": now, "sources": [], "blocklist": [], "manual": [],
            "api_sources": [ITEM], "api_source_cache": api_sources.export_cache([ITEM]),
        }
        replica.validate(value)
        serialized = json.dumps(value)
        self.assertNotIn("firebase_token", serialized)
        self.assertNotIn("device_id", serialized)
        self.assertNotIn("inner_key", serialized)
        backup = self.state_dir / "backup"
        backup.mkdir()
        with patch.object(state, "STATE_DIR", backup):
            replica.apply(serialized)
            configs = await api_sources.collect([])
        self.assertEqual(len(configs), 10)
        self.assertTrue(all(node.extra.get("operator_snapshot") for node in configs))


if __name__ == "__main__":
    unittest.main()
