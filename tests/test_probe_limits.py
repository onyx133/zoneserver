import unittest
from unittest.mock import patch

import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestServer

from zonevpn.links import ParsedConfig
from zonevpn.tester import Tester


class ProbeLimitsTests(unittest.IsolatedAsyncioTestCase):
    async def test_large_unexpected_probe_body_cannot_pass_as_healthy(self):
        async def oversized(request):
            response = web.StreamResponse(status=200)
            await response.prepare(request)
            try:
                for _ in range(256):
                    await response.write(b'x' * 8192)
                await response.write_eof()
            except ConnectionResetError:
                pass
            return response

        app = web.Application()
        app.router.add_get('/', oversized)
        async with TestServer(app) as server:
            tester = Tester('/unused', {'test_url': str(server.make_url('/'))})
            tester.test_url = str(server.make_url('/'))
            with patch('zonevpn.tester.ProxyConnector.from_url',
                       side_effect=lambda url: aiohttp.TCPConnector()):
                result = await tester._screen_one(1234,
                    ParsedConfig('vless', 'test.example', 443, {}, ''))
            self.assertIsNone(result)

    async def test_small_probe_response_still_passes(self):
        async def small(request):
            return web.Response(status=204)
        app = web.Application()
        app.router.add_get('/', small)
        async with TestServer(app) as server:
            tester = Tester('/unused', {})
            tester.test_url = str(server.make_url('/'))
            node = ParsedConfig('vless', 'test.example', 443, {}, '')
            with patch('zonevpn.tester.ProxyConnector.from_url',
                       side_effect=lambda url: aiohttp.TCPConnector()):
                self.assertIs(await tester._screen_one(1234, node), node)
