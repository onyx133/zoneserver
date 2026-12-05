import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from zonevpn import source_store
from zonevpn.source_policy import (
    BACKUP_ONLY_SOURCES,
    RETIRED_SOURCES,
    apply_files,
    apply_policy,
)


KEEP = "https://raw.githubusercontent.com/example/healthy/main/sub.txt"
CUSTOM = "https://t.me/s/example_channel"


class SourcePolicyTests(unittest.TestCase):
    def test_primary_removes_retired_and_backup_only_sources(self):
        configured = [KEEP, RETIRED_SOURCES[0], BACKUP_ONLY_SOURCES[0]]
        custom = [CUSTOM, RETIRED_SOURCES[1], BACKUP_ONLY_SOURCES[1]]
        excluded = ["https://example.com/already-excluded"]

        result = apply_policy("primary", configured, custom, excluded)

        self.assertEqual(result.configured, [KEEP])
        self.assertEqual(result.custom, [CUSTOM])
        self.assertTrue(set(RETIRED_SOURCES + BACKUP_ONLY_SOURCES)
                        .issubset(result.excluded))

    def test_backup_keeps_policy_sources_only_in_custom_overlay(self):
        configured = [KEEP, RETIRED_SOURCES[0], BACKUP_ONLY_SOURCES[0]]
        custom = [CUSTOM, RETIRED_SOURCES[1], BACKUP_ONLY_SOURCES[1]]
        excluded = [BACKUP_ONLY_SOURCES[2], "https://example.com/other"]

        result = apply_policy("backup", configured, custom, excluded)

        self.assertEqual(result.configured, [KEEP])
        self.assertEqual(result.custom[0], CUSTOM)
        self.assertEqual(set(result.custom[1:]), set(BACKUP_ONLY_SOURCES))
        self.assertEqual(len(result.custom), 1 + len(BACKUP_ONLY_SOURCES))
        self.assertTrue(set(RETIRED_SOURCES).issubset(result.excluded))
        self.assertFalse(set(BACKUP_ONLY_SOURCES) & set(result.excluded))

        stale_primary = [KEEP, RETIRED_SOURCES[2], BACKUP_ONLY_SOURCES[3]]
        with patch("zonevpn.replica.read", return_value={"sources": stale_primary}):
            effective = source_store.effective(
                result.configured, result.custom, result.excluded)
        self.assertIn(KEEP, effective)
        self.assertTrue(set(BACKUP_ONLY_SOURCES).issubset(effective))
        self.assertFalse(set(RETIRED_SOURCES) & set(effective))

    def test_policy_is_idempotent_and_preserves_unrelated_config(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            config_path = root / "config.json"
            store_path = root / "sources.json"
            config_path.write_text(json.dumps({
                "publisher_role": "backup",
                "github_token": "secret-stays-local",
                "sources": [KEEP, RETIRED_SOURCES[0], BACKUP_ONLY_SOURCES[0]],
            }))
            store_path.write_text(json.dumps({
                "version": 2,
                "custom": [CUSTOM, RETIRED_SOURCES[1]],
                "excluded": [BACKUP_ONLY_SOURCES[1]],
            }))

            first = apply_files(config_path, store_path)
            first_config = config_path.read_bytes()
            first_store = store_path.read_bytes()
            second = apply_files(config_path, store_path)

            self.assertTrue(first.changed)
            self.assertFalse(second.changed)
            self.assertEqual(config_path.read_bytes(), first_config)
            self.assertEqual(store_path.read_bytes(), first_store)
            self.assertEqual(json.loads(first_config)["github_token"],
                             "secret-stays-local")

    def test_example_defaults_contain_no_retired_or_backup_only_sources(self):
        example = json.loads((Path(__file__).parents[1] / "config.example.json")
                             .read_text(encoding="utf-8"))
        self.assertEqual(len(RETIRED_SOURCES), 5)
        self.assertEqual(len(BACKUP_ONLY_SOURCES), 8)
        self.assertFalse(set(RETIRED_SOURCES) & set(BACKUP_ONLY_SOURCES))
        self.assertFalse((set(RETIRED_SOURCES) | set(BACKUP_ONLY_SOURCES))
                         & set(example["sources"]))


if __name__ == "__main__":
    unittest.main()
