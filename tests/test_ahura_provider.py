import base64
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from zonevpn import ahura_provider, api_sources, state


ITEM = dict(id="ahuravpn", name="AhuraVPN", url="", enabled=True,
            refresh_minutes=10, stale_hours=24)


def response_with(*profiles):
    wrapped = [{"fullConfig": profile} for profile in profiles]
    encoded = base64.b64encode(json.dumps(wrapped).encode()).decode()
    return json.dumps({"config": encoded, "customConfig": []})


def reality_profile(address="1.1.1.1"):
    return {
        "outbounds": [{
            "protocol": "vless",
            "settings": {"address": address, "port": 443,
                         "id": "12345678-1234-1234-1234-123456789abc",
                         "encryption": "none"},
            "streamSettings": {
                "network": "tcp", "security": "reality",
                "realitySettings": {
                    "serverName": "cdn.example", "fingerprint": "chrome",
                    "publicKey": "public-key", "shortId": "abcd",
                    "spiderX": "/", "allowInsecure": False,
                },
            },
        }],
    }


class AhuraDecodeTests(unittest.TestCase):
    def test_extracts_rotated_server_token_without_exposing_it_in_links(self):
        token = "x" * 998
        value = {"e": token, "configs": [{"fullConfig": reality_profile()}]}
        encoded = base64.b64encode(json.dumps(value).encode()).decode()
        body = json.dumps({"config": encoded})
        self.assertEqual(ahura_provider.extract_serial(body), token)
        self.assertNotIn(token, "\n".join(ahura_provider.extract_links(body)))

    def test_no_change_requires_valid_base64_json(self):
        valid = json.dumps({"config": "", "customConfig": base64.b64encode(b"[]").decode()})
        invalid = json.dumps({"config": "not-base64", "customConfig": "also-bad"})
        self.assertTrue(ahura_provider.is_no_change_response(valid))
        self.assertFalse(ahura_provider.is_no_change_response(invalid))

    def test_rejects_grpc_authority_the_app_cannot_preserve(self):
        stream = {
            "network": "grpc", "security": "tls",
            "tlsSettings": {"serverName": "edge.example", "allowInsecure": False},
            "grpcSettings": {"serviceName": "svc", "authority": "authority.example"},
        }
        self.assertIsNone(ahura_provider._stream_query(stream, "edge.example"))

    def test_rejects_lossy_trojan_and_vmess_security_features(self):
        reality = {
            "network": "tcp", "security": "reality",
            "realitySettings": {"serverName": "edge.example", "publicKey": "key",
                                "shortId": "abcd", "allowInsecure": False},
        }
        trojan = {"protocol": "trojan",
                  "settings": {"address": "1.1.1.1", "port": 443, "password": "pass"},
                  "streamSettings": reality}
        vmess = {"protocol": "vmess",
                 "settings": {"address": "1.1.1.1", "port": 443,
                              "id": "12345678-1234-1234-1234-123456789abc",
                              "security": "auto"},
                 "streamSettings": reality}
        self.assertEqual(ahura_provider._trojan_links({}, trojan, 0), [])
        self.assertEqual(ahura_provider._vmess_links({}, vmess, 0), [])

        vmess["streamSettings"] = {
            "network": "ws", "security": "tls",
            "wsSettings": {"path": "/"},
            "tlsSettings": {"serverName": "edge.example", "allowInsecure": False,
                            "pinnedPeerCertSha256": "pin"},
        }
        self.assertEqual(ahura_provider._vmess_links({}, vmess, 0), [])

    def test_decodes_wrappers_and_semantically_deduplicates_reality(self):
        links = ahura_provider.extract_links(response_with(
            reality_profile(), reality_profile()))
        self.assertEqual(len(links), 1)
        self.assertIn("security=reality", links[0])
        self.assertIn("pbk=public-key", links[0])
        self.assertNotIn("Ahura", links[0])

    def test_converts_xhttp_tls_and_invalid_shadowsocks_alias(self):
        profile = {
            "dns": {"hosts": {"mxui-one.invalid": "8.8.8.8"}},
            "outbounds": [
                {
                    "protocol": "vless",
                    "settings": {"address": "9.9.9.9", "port": 443,
                                 "id": "22345678-1234-1234-1234-123456789abc",
                                 "encryption": "none"},
                    "streamSettings": {
                        "network": "xhttp", "security": "tls",
                        "xhttpSettings": {"host": "edge.example", "path": "/x", "mode": "auto"},
                        "tlsSettings": {"serverName": "edge.example", "fingerprint": "chrome",
                                        "pinnedPeerCertSha256": "pin", "allowInsecure": False},
                    },
                },
                {
                    "protocol": "shadowsocks",
                    "settings": {"servers": [{"address": "mxui-one.invalid", "port": 443,
                                                "method": "aes-256-gcm", "password": "secret"}]},
                    "streamSettings": {"network": "tcp", "security": "none"},
                },
            ],
        }
        links = ahura_provider.extract_links(response_with(profile))
        self.assertEqual(len(links), 2)
        self.assertTrue(any("type=xhttp" in link and "pcs=pin" in link for link in links))
        self.assertTrue(any(link.startswith("ss://") and "@8.8.8.8:443" in link for link in links))

    def test_skips_unsupported_profiles_without_publishing_plain_vless(self):
        plain = reality_profile("2.2.2.2")
        plain["outbounds"][0]["streamSettings"] = {"network": "tcp", "security": "none"}
        masked = reality_profile("3.3.3.3")
        masked["outbounds"][0]["streamSettings"]["finalmask"] = {"tcp": {}}
        hysteria = {"outbounds": [{"protocol": "hysteria", "settings": {
            "address": "4.4.4.4", "port": 443}}]}
        links = ahura_provider.extract_links(response_with(
            plain, masked, hysteria, reality_profile()))
        self.assertEqual(len(links), 1)
        self.assertIn("@1.1.1.1:443", links[0])


class AhuraRefreshTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state_patch = patch.object(state, "STATE_DIR", Path(self.tmp.name))
        self.state_patch.start()

    async def asyncTearDown(self):
        self.state_patch.stop()
        self.tmp.cleanup()

    async def test_success_installs_once_and_cooldown_sends_no_second_request(self):
        body = response_with(reality_profile(), reality_profile("8.8.8.8"),
                             reality_profile("9.9.9.9"))
        secret = ahura_provider.validated_secret({
            "api_url": "https://internal.ahura-app.com/api/sub",
            "device_id": "12345678-1234-1234-1234-123456789abc",
            "android_id": "0123456789abcdef", "mobile": "SM-A505F",
            "android_api": "30", "serial": "opaque", "fingerprint": "A" * 10,
            "fetch_role": "primary",
        })
        request = AsyncMock(return_value=body)
        with patch.object(ahura_provider, "_source_item", return_value=ITEM), \
                patch.object(ahura_provider, "load_secret", return_value=secret), \
                patch.object(ahura_provider, "_request", request), \
                patch.object(ahura_provider.random, "uniform", return_value=0):
            first = await ahura_provider.refresh(now=1000)
            second = await ahura_provider.refresh(now=1001)
        self.assertTrue(first["ok"])
        self.assertEqual(first["links"], 3)
        self.assertEqual(second["status"], "cooldown")
        request.assert_awaited_once()
        record = api_sources.read_record(ITEM)
        self.assertEqual(record["managed_provider"], "ahura")

    async def test_failure_preserves_last_good_and_retries_in_five_minutes(self):
        now = time.time()
        api_sources.finish_managed_refresh(
            ITEM, ahura_provider.extract_links(response_with(
                reality_profile(), reality_profile("8.8.8.8"), reality_profile("9.9.9.9"))),
            now - 700, now - 1, provider="ahura")
        with patch.object(ahura_provider, "_source_item", return_value=ITEM), \
                patch.object(ahura_provider, "load_secret", return_value={"fetch_role": "primary"}), \
                patch.object(ahura_provider, "_request", new=AsyncMock(side_effect=OSError("offline"))), \
                patch.object(ahura_provider.random, "uniform", return_value=0):
            result = await ahura_provider.refresh(now=now)
        self.assertFalse(result["ok"])
        self.assertEqual(result["links"], 3)
        self.assertGreaterEqual(result["next_check_at"], now + 299)

    async def test_empty_checkpoint_keeps_cache_but_never_advances_freshness(self):
        now = time.time()
        links = ahura_provider.extract_links(response_with(
            reality_profile(), reality_profile("8.8.8.8"), reality_profile("9.9.9.9")))
        api_sources.finish_managed_refresh(
            ITEM, links, now - 700, now - 1, provider="ahura")
        no_change = json.dumps({
            "config": "", "customConfig": base64.b64encode(b"[]").decode(),
            "settings": {"timer": 600},
        })
        with patch.object(ahura_provider, "_source_item", return_value=ITEM), \
                patch.object(ahura_provider, "load_secret", return_value={"fetch_role": "primary", "serial": "x"}), \
                patch.object(ahura_provider, "_request", new=AsyncMock(return_value=no_change)), \
                patch.object(ahura_provider.random, "uniform", return_value=0):
            result = await ahura_provider.refresh(now=now)
        self.assertFalse(result["ok"])
        self.assertEqual(result["links"], 3)
        record = api_sources.read_record(ITEM)
        self.assertEqual(record["status"], "error")
        self.assertEqual(record["last_success"], now - 700)


if __name__ == "__main__":
    unittest.main()
