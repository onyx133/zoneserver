import asyncio
import json
from datetime import datetime, timezone
from email.utils import format_datetime
from pathlib import Path
import socket
import tempfile
import time
import unittest
from unittest.mock import patch

import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from zonevpn import api_sources as apis, dashboard, replica, sources, state

LINK = 'vless://12345678-1234-1234-1234-123456789abc@node.example:443?security=tls&type=tcp#Test'
OTHER = LINK.replace('node.example', 'new.example')


class LocalResolver(aiohttp.abc.AbstractResolver):
    async def resolve(self, host, port=0, family=socket.AF_INET):
        return [dict(hostname=host, host='127.0.0.1', port=port,
                     family=socket.AF_INET, proto=0, flags=0)]

    async def close(self):
        pass


class ApiCollectionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.now = 1800000000
        self.status, self.body, self.headers = 200, LINK, {'ETag': '"v1"'}
        self.requests = []
        self.patches = [patch.object(state, 'STATE_DIR', Path(self.tmp.name)),
                        patch.object(sources, 'PublicResolver', LocalResolver),
                        patch.object(apis.time, 'time', side_effect=lambda: self.now)]
        for p in self.patches:
            p.start()
        async def handler(request):
            self.requests.append(dict(request.headers))
            return web.Response(status=self.status, text=self.body, headers=self.headers)
        app = web.Application()
        app.router.add_get('/sub', handler)
        self.server = TestServer(app)
        await self.server.start_server()
        self.item = dict(id='sample', name='Sample API', enabled=True,
                         url=f'http://source.example:{self.server.port}/sub', refresh_minutes=60, stale_hours=24)

    async def asyncTearDown(self):
        await self.server.close()
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    async def collect(self):
        return await apis.collect([self.item])

    def record(self):
        return apis.read_record(self.item)

    async def test_unconfigured_and_disabled_sources_send_no_requests(self):
        for item, status in [({**self.item, 'url': ''}, 'setup_required'),
                             ({**self.item, 'enabled': False}, 'disabled')]:
            self.assertEqual(await apis.collect([item]), [])
            self.assertEqual(apis.payload([item])[0]['health']['status'], status)
        self.assertEqual(self.requests, [])

    async def test_offline_snapshot_is_collected_without_requests_and_expires(self):
        item = {**self.item, 'url': ''}
        record = apis.import_snapshot(item, [LINK, LINK], self.now,
                                      label='KaiVPN test capture', allow_plaintext=True)
        self.assertEqual(len(record['links']), 1)
        nodes = await apis.collect([item])
        self.assertEqual([n.address for n in nodes], ['node.example'])
        self.assertTrue(nodes[0].extra['allow_plaintext_source'])
        self.assertTrue(nodes[0].extra['operator_snapshot'])
        self.assertEqual(nodes[0].extra['source_label'], 'Sample API')
        self.assertEqual(apis.payload([item])[0]['health']['status'], 'snapshot_active')
        self.assertEqual(self.requests, [])
        self.now += 86401
        self.assertEqual(await apis.collect([item]), [])
        self.assertEqual(apis.payload([item])[0]['health']['status'], 'snapshot_expired')
        self.assertEqual(self.requests, [])

    async def test_restart_uses_persistent_schedule_and_replaces_removed_nodes(self):
        self.assertEqual([c.address for c in await self.collect()], ['node.example'])
        original = self.record()
        self.assertGreaterEqual(original['next_check_at'], self.now + 3600)
        self.assertEqual(len(await self.collect()), 1)
        self.assertEqual(len(self.requests), 1)
        # No process-local API cache exists; every call reopens on-disk state.
        self.now += 7200
        self.body = json.dumps({'configs': [{'config': OTHER}]})
        self.assertEqual([c.address for c in await self.collect()], ['new.example'])
        self.assertEqual(self.record()['links'], [OTHER])
        self.assertGreater(self.record()['changed_at'], original['changed_at'])
        self.assertEqual(len(self.requests), 2)

    async def test_304_revalidates_without_changing_content_timestamp(self):
        await self.collect()
        changed_at = self.record()['changed_at']
        self.now += 7200
        self.status, self.body = 304, ''
        self.assertEqual(len(await self.collect()), 1)
        self.assertEqual(self.requests[1]['If-None-Match'], '"v1"')
        self.assertEqual(self.record()['last_success'], self.now)
        self.assertEqual(self.record()['changed_at'], changed_at)

    async def test_invalid_response_preserves_cache_but_never_extends_its_life(self):
        await self.collect()
        last_success = self.record()['last_success']
        self.now += 7200
        self.body = '<html>Sign in</html>'
        self.assertEqual(len(await self.collect()), 1)
        self.assertEqual(self.record()['links'], [LINK])
        self.assertEqual(self.record()['last_success'], last_success)
        self.assertTrue(apis.payload([self.item])[0]['health']['using_cached'])
        self.now = last_success + 86401
        self.assertEqual(await self.collect(), [])
        self.assertTrue(apis.payload([self.item])[0]['health']['expired'])

    async def test_rate_limit_survives_restart_and_honors_retry_after(self):
        await self.collect()
        self.now += 7200
        self.status, self.headers = 429, {'Retry-After': '10800'}
        self.assertEqual(len(await self.collect()), 1)
        due = self.record()['next_check_at']
        self.assertEqual(due, self.now + 10800)
        self.assertEqual(self.record()['status'], 'rate_limited')
        self.now = due - 1
        await self.collect()
        self.assertEqual(len(self.requests), 2)
        self.now = due
        self.status, self.body, self.headers = 200, OTHER, {}
        self.assertEqual([c.address for c in await self.collect()], ['new.example'])
        self.assertEqual(len(self.requests), 3)

    async def test_http_date_retry_after_and_access_denied_long_cooldown(self):
        self.status = 503
        self.headers = {'Retry-After': format_datetime(datetime.fromtimestamp(self.now + 21600, timezone.utc), usegmt=True)}
        await self.collect()
        self.assertEqual(self.record()['next_check_at'], self.now + 21600)
        self.now += 21600
        self.status, self.headers = 403, {}
        await self.collect()
        self.assertGreaterEqual(self.record()['next_check_at'], self.now + 86400)
        self.assertEqual(self.record()['status'], 'access_denied')
        self.now += 3600
        await self.collect()
        self.assertEqual(len(self.requests), 2)

    async def test_new_url_does_not_inherit_old_subscription_or_validators(self):
        await self.collect()
        self.item['url'] += '?new-endpoint=1'
        self.body = OTHER
        self.assertEqual([c.address for c in await self.collect()], ['new.example'])
        self.assertNotIn('If-None-Match', self.requests[1])

    async def test_fresh_replica_avoids_duplicate_fetch_and_outage_falls_back(self):
        await self.collect()
        record = self.record()
        record['next_check_at'] = self.now - 1
        snapshot = dict(version=1, created_at=self.now, sources=[], manual=[], blocklist=[],
                        api_sources=[self.item], api_source_cache={self.item['id']: record})
        replica.apply(json.dumps(snapshot).encode())
        self.requests.clear()
        self.assertEqual(len(await self.collect()), 1)
        self.assertEqual(self.requests, [])
        self.now += apis.REPLICA_FRESH_SECONDS + 1
        self.body = OTHER
        self.assertEqual([c.address for c in await self.collect()], ['new.example'])
        self.assertEqual(len(self.requests), 1)

    async def test_replica_transfers_cooldown_even_during_primary_outage(self):
        self.status, self.headers = 429, {'Retry-After': '21600'}
        await self.collect()
        snapshot = dict(version=1, created_at=self.now, sources=[], manual=[], blocklist=[],
                        api_sources=[self.item], api_source_cache={self.item['id']: self.record()})
        replica.apply(json.dumps(snapshot).encode())
        self.now += 1800
        await self.collect()
        self.assertEqual(len(self.requests), 1)

    async def test_cancelled_request_persists_cooldown_before_restart(self):
        started = asyncio.Event()
        async def stalled(*args):
            started.set()
            await asyncio.Future()
        with patch.object(sources, '_download', stalled):
            task = asyncio.create_task(self.collect())
            await started.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertEqual(self.record()['status'], 'error')
        self.assertGreaterEqual(self.record()['next_check_at'], self.now + 3600)
        await self.collect()
        self.assertEqual(self.requests, [])

    async def test_disk_failure_prevents_request_without_losing_other_cycle_work(self):
        with patch.object(state, '_atomic_write', side_effect=OSError('disk full')):
            self.assertEqual(await self.collect(), [])
        self.assertEqual(self.requests, [])

    async def test_invalid_api_replica_is_rejected_without_overwriting_previous(self):
        snapshot = dict(version=1, created_at=self.now, sources=[], manual=[], blocklist=[],
                        api_sources=[self.item], api_source_cache={})
        replica.apply(json.dumps(snapshot).encode())
        snapshot['api_source_cache'] = {'sample': {'endpoint': 'bad'}}
        with self.assertRaises(ValueError):
            replica.apply(json.dumps(snapshot).encode())
        self.assertEqual(replica.read()['api_source_cache'], {})


class ApiValidationTests(unittest.TestCase):
    def test_share_link_json_text_and_base64_only(self):
        import base64
        for body in [LINK, base64.b64encode(LINK.encode()).decode(), json.dumps([LINK]),
                     json.dumps({'raw': LINK}), json.dumps({'servers': [{'link': LINK}]})]:
            self.assertEqual(apis.extract_links(body), [LINK])
        for body in ['<html>no links</html>', '{}', '{broken', json.dumps({'outbounds': []})]:
            with self.assertRaises(ValueError):
                apis.extract_links(body)

    def test_oversized_new_response_is_rejected(self):
        with patch.object(apis, 'MAX_LINK_BYTES', 32), self.assertRaises(ValueError):
            apis.extract_links(LINK)

    def test_unsafe_urls_and_too_short_refresh_rejected(self):
        for settings in [{'url': 'http://127.0.0.1/'}, {'refresh_minutes': 1},
                         {'id': '../escape'}, {'enabled': 'yes'}]:
            with self.assertRaises(ValueError):
                apis.validate_items([dict({'id': 'a', 'name': 'A'}, **settings)])

    def test_duplicate_enabled_urls_cannot_double_request_same_subscription(self):
        with self.assertRaises(ValueError):
            apis.validate_items([dict(id='a', name='A', url='https://public.example/sub'),
                                 dict(id='b', name='B', url='https://public.example/sub')])

    def test_endpoint_duplicates_with_changed_names_are_not_cached_twice(self):
        renamed = LINK.replace('#Test', '#DifferentName')
        self.assertEqual(apis.extract_links(LINK + '\n' + renamed), [LINK])

    def test_same_endpoint_with_different_credentials_is_not_a_duplicate(self):
        distinct = LINK.replace('12345678-1234-1234-1234-123456789abc',
                                '22345678-1234-1234-1234-123456789abc')
        self.assertEqual(apis.extract_links(LINK + '\n' + distinct), [LINK, distinct])


class ApiDashboardTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config = {'api_sources': [dict(id='kaivpn', name='KaiVPN', url='')]}
        self.patches = [patch.object(state, 'STATE_DIR', Path(self.tmp.name)),
                        patch.object(dashboard.cfgmod, 'load_lenient', return_value=(self.config, None))]
        for p in self.patches:
            p.start()
        self.client = TestClient(TestServer(dashboard.build_app()))
        await self.client.start_server()
        dashboard._sessions['api-test'] = time.time() + 60
        self.headers = {'Cookie': dashboard.SESSION_COOKIE + '=api-test'}

    async def asyncTearDown(self):
        await self.client.close()
        dashboard._sessions.pop('api-test', None)
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    async def test_authentication_and_pending_visibility(self):
        for method in ('get', 'post'):
            self.assertEqual((await getattr(self.client, method)('/api/api-sources')).status, 404)
        result = await self.client.get('/api/api-sources', headers=self.headers)
        data = await result.json()
        self.assertEqual(data['sources'][0]['health']['status'], 'setup_required')
        self.assertEqual(data['sources'][0]['health']['last_attempt'], 0)

    async def test_edit_pending_source_and_pause_persist_across_reads(self):
        body = dict(id='kaivpn', name='KaiVPN', url='https://public.example/sub',
                    refresh_minutes=60, stale_hours=24, enabled=True)
        response = await self.client.post('/api/api-sources', json=body, headers=self.headers)
        self.assertEqual(response.status, 200)
        self.assertEqual(apis.read_store()[0]['url'], body['url'])
        body['enabled'] = False
        response = await self.client.post('/api/api-sources', json=body, headers=self.headers)
        self.assertEqual((await response.json())['sources'][0]['health']['status'], 'disabled')

    async def test_invalid_edit_and_failed_write_keep_previous_settings(self):
        body = dict(id='kaivpn', name='KaiVPN', url='http://127.0.0.1/')
        response = await self.client.post('/api/api-sources', json=body, headers=self.headers)
        self.assertEqual(response.status, 400)
        self.assertEqual(apis.read_store(), [])
        body['url'] = 'https://public.example/sub'
        with patch.object(state, '_atomic_write', side_effect=OSError('disk full')):
            response = await self.client.post('/api/api-sources', json=body, headers=self.headers)
        self.assertEqual(response.status, 503)
        self.assertEqual(apis.read_store(), [])

    async def test_json_content_type_and_size_limits(self):
        response = await self.client.post('/api/api-sources', data='name=x', headers=self.headers)
        self.assertEqual(response.status, 415)
        response = await self.client.post('/api/api-sources', data='x' * 9000,
                                         headers={**self.headers, 'Content-Type': 'application/json'})
        self.assertEqual(response.status, 413)


if __name__ == '__main__':
    unittest.main()
