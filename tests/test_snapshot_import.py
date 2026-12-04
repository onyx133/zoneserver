import unittest

from zonevpn.snapshot_import import parse_kai_snapshot


LINK = 'vless://12345678-1234-1234-1234-123456789abc@node.example:443?security=none&type=tcp#Kai'


class SnapshotImportTests(unittest.TestCase):
    def test_reads_both_kai_groups_and_capture_time(self):
        value = {
            'package': 'com.virtupn.kai',
            'captured_utc': '2026-12-04T18:20:37+03:30',
            'groups': {'MAIN_SERVERS': [{'config': LINK}],
                       'SPLASH_SERVERS': [{'config': LINK.replace('node.example', 'two.example')}]},
        }
        links, captured = parse_kai_snapshot(value)
        self.assertEqual(len(links), 2)
        self.assertGreater(captured, 0)

    def test_rejects_unrelated_json(self):
        with self.assertRaises(ValueError):
            parse_kai_snapshot({'package': 'other', 'groups': []})

    def test_reads_standalone_direct_fetch(self):
        value = {
            'fetched_at': '2026-12-04T20:53:32+03:30',
            'counts': {'main': 1, 'splash': 1, 'all': 2},
            'configs': [
                {'group': 'servers', 'config': LINK},
                {'group': 'splash', 'config': LINK.replace('node.example', 'two.example')},
            ],
        }
        links, captured = parse_kai_snapshot(value, direct_fetch=True)
        self.assertEqual(len(links), 2)
        self.assertGreater(captured, 0)

    def test_rejects_standalone_count_mismatch(self):
        value = {
            'fetched_at': '2026-12-04T20:53:32+03:30',
            'counts': {'main': 1, 'splash': 0, 'all': 2},
            'configs': [{'group': 'servers', 'config': LINK}],
        }
        with self.assertRaisesRegex(ValueError, 'count does not match'):
            parse_kai_snapshot(value, direct_fetch=True)

    def test_rejects_standalone_unknown_group(self):
        value = {
            'fetched_at': '2026-12-04T20:53:32+03:30',
            'counts': {'main': 1, 'splash': 0, 'all': 1},
            'configs': [{'group': 'other', 'config': LINK}],
        }
        with self.assertRaisesRegex(ValueError, 'direct-fetch row'):
            parse_kai_snapshot(value, direct_fetch=True)

    def test_direct_fetch_requires_explicit_opt_in(self):
        value = {
            'fetched_at': '2026-12-04T20:53:32+03:30',
            'counts': {'main': 1, 'splash': 0, 'all': 1},
            'configs': [{'group': 'servers', 'config': LINK}],
        }
        with self.assertRaisesRegex(ValueError, 'Not a KaiVPN snapshot'):
            parse_kai_snapshot(value)

    def test_rejects_capture_time_without_timezone(self):
        value = {
            'fetched_at': '2026-12-04T20:53:32',
            'counts': {'main': 1, 'splash': 0, 'all': 1},
            'configs': [{'group': 'servers', 'config': LINK}],
        }
        with self.assertRaisesRegex(ValueError, 'include a timezone'):
            parse_kai_snapshot(value, direct_fetch=True)


if __name__ == '__main__':
    unittest.main()
