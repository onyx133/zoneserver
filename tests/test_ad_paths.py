import unittest
from unittest.mock import patch
import asyncio
import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestServer
from zonevpn.tester import Tester
from zonevpn.links import ParsedConfig

class AdPathTests(unittest.IsolatedAsyncioTestCase):
    async def test_working_web_with_closed_ad_path_is_not_publishable(self):
        async def handler(request):
            if request.path == '/closed':
                request.transport.close()
                return web.Response()
            if request.path == '/ad':
                self.assertEqual(request.method, 'HEAD')
                return web.Response(status=404)
            await asyncio.sleep(.003)
            return web.Response(status=204)
        app = web.Application()
        app.router.add_route('*', '/{path:.*}', handler)
        async with TestServer(app) as server:
            tester = Tester('/unused', {'test_url':str(server.make_url('/ok')),
                'require_censored':False, 'geo_via_tunnel':False})
            tester.ad_path_urls = [str(server.make_url('/ad')),str(server.make_url('/closed'))]
            node = ParsedConfig('vless', 'test.example', 443, {}, '')
            with patch('zonevpn.tester.ProxyConnector.from_url',side_effect=lambda url:aiohttp.TCPConnector()):
                self.assertIsNone(await tester._measure_one(1234,node))
                tester.ad_path_urls = [str(server.make_url('/ad'))]
                self.assertIs(await tester._measure_one(1234,node),node)

    async def test_http_blocks_and_intermittent_paths_are_rejected(self):
        hits = {}
        async def handler(request):
            self.assertEqual(request.method, 'HEAD')
            hits[request.path] = hits.get(request.path, 0) + 1
            if request.path == '/unstable':
                return web.Response(status=404 if hits[request.path] == 1 else 503)
            return web.Response(status=int(request.path[1:]))
        app = web.Application()
        app.router.add_route('*', '/{path:.*}', handler)
        async with TestServer(app) as server:
            tester = Tester('/unused', {})
            async with aiohttp.ClientSession() as session:
                for path in ['/403', '/429', '/500', '/503', '/unstable']:
                    tester.ad_path_urls = [str(server.make_url(path))]
                    self.assertFalse(await tester._passes_ad_paths(session), path)
                tester.ad_path_urls = [str(server.make_url('/404')), str(server.make_url('/204'))]
                self.assertTrue(await tester._passes_ad_paths(session))
                self.assertGreaterEqual(hits['/204'], 2)

    async def test_unreachable_or_empty_path_set_fails_closed(self):
        tester = Tester('/unused', {})
        async with aiohttp.ClientSession() as session:
            tester.ad_path_urls = []
            self.assertFalse(await tester._passes_ad_paths(session))
            tester.ad_path_urls = ['http://127.0.0.1:1/']
            self.assertFalse(await tester._passes_ad_paths(session))
