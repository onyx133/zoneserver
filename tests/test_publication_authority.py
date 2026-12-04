import io
import json
from pathlib import Path
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

from zonevpn import edge, runner, state
from zonevpn.links import parse_link

LINK = 'vless://12345678-1234-1234-1234-123456789abc@node.example:443?security=tls&type=tcp#Test'


class Response(io.BytesIO):
    status = 200


class PublicationAuthorityTests(unittest.TestCase):
    def decision(self, value=None, error=None):
        with tempfile.TemporaryDirectory() as tmp, patch.object(state, 'STATE_DIR', Path(tmp)), \
                patch.object(edge, '_key', return_value='fixture-key'), \
                patch.object(edge.urllib.request, 'urlopen',
                             side_effect=error, return_value=Response(json.dumps(value).encode())) as request:
            allowed = edge.may_publish({'publisher_role': 'backup', 'edge_url': 'https://edge.example'})
            saved = json.loads((Path(tmp) / 'publication.json').read_text())
            return allowed, saved, request.call_count

    def test_healthy_primary_blocks_backup_and_persists_visible_standby(self):
        allowed, saved, calls = self.decision(dict(policy='primary-first-v1', backup_allowed=False,
                                                  active='primary', reason='fresh_primary'))
        self.assertFalse(allowed)
        self.assertEqual(saved['mode'], 'standby')
        self.assertEqual(saved['active'], 'primary')
        self.assertEqual(calls, 1)

    def test_expired_primary_allows_backup(self):
        allowed, saved, _ = self.decision(dict(policy='primary-first-v1', backup_allowed=True,
                                              active='backup', reason='primary_publication_expired'))
        self.assertTrue(allowed)
        self.assertEqual(saved['mode'], 'active')

    def test_unreachable_or_unknown_authority_never_grants_backup_publication(self):
        allowed, saved, _ = self.decision(error=urllib.error.URLError('unavailable'))
        self.assertFalse(allowed)
        self.assertEqual(saved['reason'], 'arbiter_unavailable')
        self.assertFalse(self.decision({'backup_allowed': True})[0])

    def test_primary_keeps_publishing_without_backup_permission_requests(self):
        with patch.object(edge.urllib.request, 'urlopen') as request:
            self.assertTrue(edge.may_publish({}))
            request.assert_not_called()

    def test_prepared_backup_uses_only_the_private_readiness_route(self):
        with patch.object(edge, '_key', return_value='fixture-key'), \
                patch.object(edge.urllib.request, 'urlopen', return_value=Response(b'{}')) as request:
            self.assertTrue(edge.prepare_standby({'publisher_role': 'backup', 'edge_url': 'https://edge.example'}, 'signed-fixture'))
            self.assertEqual(request.call_args.args[0].full_url, 'https://edge.example/v1/c')
            self.assertEqual(request.call_args.args[0].data, b'signed-fixture')
            self.assertFalse(edge.prepare_standby({'edge_url': 'https://edge.example'}, 'signed-fixture'))
            self.assertEqual(request.call_count, 1)

    def test_recovery_between_permission_and_put_records_standby(self):
        body = json.dumps(dict(policy='primary-first-v1', backup_allowed=False,
                               active='primary', reason='fresh_primary')).encode()
        error = urllib.error.HTTPError('https://edge.example/v1/b', 409, 'standby', {}, io.BytesIO(body))
        with tempfile.TemporaryDirectory() as tmp, patch.object(state, 'STATE_DIR', Path(tmp)), \
                patch.object(edge, '_key', return_value='fixture-key'), \
                patch.object(edge.urllib.request, 'urlopen', side_effect=error):
            self.assertFalse(edge.publish_list({'publisher_role': 'backup', 'edge_url': 'https://edge.example'}, 'signed-fixture'))
            self.assertEqual(json.loads((Path(tmp) / 'publication.json').read_text())['mode'], 'standby')

    def test_overlapping_api_subscription_and_manual_pools_only_keep_one_endpoint(self):
        api = parse_link(LINK)
        other = parse_link(LINK.replace('#Test', '#Renamed'))
        api.extra['src'] = 'API:sample'
        result = runner._dedupe_candidates([api], [other, api], [other])
        self.assertEqual(result, [api])
        self.assertEqual(result[0].extra['src'], 'API:sample')


if __name__ == '__main__':
    unittest.main()
