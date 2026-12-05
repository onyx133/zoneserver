import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from zonevpn import api_sources, replica, state


LINKS = [
    f"vless://{prefix}2345678-1234-1234-1234-123456789abc@1.1.1.{index}:443"
    f"?security=tls&type=tcp&sni=relay-{index}.example#{index}"
    for index, prefix in enumerate(("1", "2", "3"), 1)
]


def configured(role):
    return {"publisher_role": role, "api_sources": [dict(replica.SHAH_SOURCE)]}


class ShahRelayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state_dir = self.root / "state"
        self.state_dir.mkdir()
        self.now = time.time()
        self.patches = [
            patch.object(state, "ROOT", self.root),
            patch.object(state, "STATE_DIR", self.state_dir),
        ]
        for item in self.patches:
            item.start()
        api_sources.finish_managed_refresh(
            replica.SHAH_SOURCE, LINKS, self.now, self.now + 600,
            provider="shah")

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.tmp.cleanup()

    def envelope(self):
        with patch("zonevpn.config.load", return_value=configured("backup")):
            return replica.capture_shah(now=self.now)

    def test_round_trip_is_shah_only_and_contains_no_credentials(self):
        value = self.envelope()
        raw = json.dumps(value)
        self.assertNotIn("api_key", raw)
        self.assertNotIn("decrypt_key", raw)
        self.assertNotIn("proxy_url", raw)
        primary = self.root / "primary"
        primary.mkdir()
        with patch.object(state, "STATE_DIR", primary), \
                patch("zonevpn.config.load", return_value=configured("primary")):
            installed = replica.apply_shah(raw, now=self.now)
            cached = api_sources.read_record(replica.SHAH_SOURCE)
        self.assertEqual(installed["links"], LINKS)
        self.assertEqual(cached["links"], LINKS)
        self.assertEqual(cached["managed_provider"], "shah")

    def test_rejects_credentials_unsafe_links_and_stale_envelopes(self):
        value = self.envelope()
        value["record"]["api_key"] = "leak"
        with self.assertRaises(ValueError):
            replica.validate_shah(value, now=self.now)

        for unsafe in (
                "vless://12345678-1234-1234-1234-123456789abc@127.0.0.1:443?security=tls&type=tcp",
                "vless://12345678-1234-1234-1234-123456789abc@1.1.1.1:443?security=none&type=tcp"):
            value = self.envelope()
            value["record"]["links"] = [unsafe, LINKS[1], LINKS[2]]
            value["record"]["digest"] = hashlib.sha256(
                "\n".join(value["record"]["links"]).encode()).hexdigest()
            with self.assertRaises(ValueError):
                replica.validate_shah(value, now=self.now)

        value = self.envelope()
        value["created_at"] = self.now - 901
        with self.assertRaises(ValueError):
            replica.validate_shah(value, now=self.now)

    def test_primary_refuses_rollback_or_same_time_mutation(self):
        value = self.envelope()
        primary = self.root / "primary"
        primary.mkdir()
        with patch.object(state, "STATE_DIR", primary), \
                patch("zonevpn.config.load", return_value=configured("primary")):
            replica.apply_shah(json.dumps(value), now=self.now)
            older = json.loads(json.dumps(value))
            older["record"]["last_success"] -= 1
            with self.assertRaises(ValueError):
                replica.apply_shah(json.dumps(older), now=self.now)
            changed = json.loads(json.dumps(value))
            changed["record"]["links"] = list(reversed(changed["record"]["links"]))
            changed["record"]["digest"] = hashlib.sha256(
                "\n".join(changed["record"]["links"]).encode()).hexdigest()
            with self.assertRaises(ValueError):
                replica.apply_shah(json.dumps(changed), now=self.now)

    def test_push_uses_fixed_ssh_arguments_and_existing_replica_key(self):
        client = {
            "host": "root@193.39.9.182",
            "key": "/opt/zonevpn-backup/replica-key",
            "known_hosts": "/opt/zonevpn-backup/replica-known-hosts",
        }
        (self.root / "replica-client.json").write_text(json.dumps(client))
        run = Mock(return_value=Mock(
            returncode=0,
            stdout=json.dumps({"ok": True, "links": len(LINKS)}).encode(),
            stderr=b""))
        with patch("zonevpn.config.load", return_value=configured("backup")), \
                patch.object(replica.subprocess, "run", run):
            self.assertTrue(replica.push_shah(now=self.now))
        args, kwargs = run.call_args
        command = args[0]
        self.assertEqual(command[-2:], [client["host"], "import-shah"])
        self.assertNotIn("shell", kwargs)
        self.assertTrue(kwargs["check"])
        serialized = kwargs["input"].decode()
        self.assertNotIn("api_key", serialized)
        self.assertEqual(json.loads(serialized)["record"]["links"], LINKS)

    def test_push_rejects_an_old_export_response_as_false_success(self):
        client = {
            "host": "root@193.39.9.182",
            "key": "/opt/zonevpn-backup/replica-key",
            "known_hosts": "/opt/zonevpn-backup/replica-known-hosts",
        }
        (self.root / "replica-client.json").write_text(json.dumps(client))
        old_export = json.dumps({"version": 1, "created_at": self.now,
                                 "sources": [], "blocklist": [], "manual": []}).encode()
        with patch("zonevpn.config.load", return_value=configured("backup")), \
                patch.object(replica.subprocess, "run", return_value=Mock(
                    returncode=0, stdout=old_export, stderr=b"")):
            with self.assertRaises(ValueError):
                replica.push_shah(now=self.now)

    def test_option_like_host_and_unknown_gate_command_are_rejected(self):
        (self.root / "replica-client.json").write_text(json.dumps({
            "host": "-oProxyCommand=bad", "key": "/key", "known_hosts": "/hosts"}))
        with self.assertRaises(ValueError):
            replica._client_config()
        with self.assertRaises(ValueError):
            replica.gate("anything-else")


if __name__ == "__main__":
    unittest.main()
