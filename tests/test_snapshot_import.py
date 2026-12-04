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


if __name__ == '__main__':
    unittest.main()
