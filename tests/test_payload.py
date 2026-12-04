"""Does one connection through a server deliver a real file?

Measured 2026-11-11, from a phone and from the collector's box on a quiet
link: 69 of 70 published servers delivered the first 3-37 KB of an 87 KB file
and then nothing, on every connection. All of them passed every check the
collector had, because every check was a few bytes.
"""
import asyncio
import time
import unittest

from zonevpn import rename, runner
from zonevpn.links import ParsedConfig
from zonevpn.tester import Tester


class Body:
    """`length` bytes at once, then - if `then_silent` - nothing, forever."""

    def __init__(self, length, then_silent=False):
        self.length = length
        self.then_silent = then_silent

    async def iter_chunked(self, size):
        remaining = self.length
        while remaining:
            chunk = min(size, remaining)
            yield b'x' * chunk
            remaining -= chunk
        if self.then_silent:
            await asyncio.sleep(3600)


class Response:
    def __init__(self, status, body):
        self.status = status
        self.content = body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class Session:
    def __init__(self, status, body):
        self.response = Response(status, body)
        self.asked = []

    def get(self, url, **kwargs):
        self.asked.append((url, kwargs))
        return self.response


def node(host, ping=100, carries=None):
    c = ParsedConfig('vless', host, 443, {}, f'vless://id@{host}:443', ping=ping,
                     country='NL')
    if carries is not None:
        c.extra['carries'] = carries
    return c


class PayloadTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tester = Tester('/unused', {'payload_stall': 0.2,
                                         'payload_timeout': 2})

    async def test_a_whole_file_on_one_connection_carries(self):
        self.assertTrue(await self.tester._carries_payload(
            Session(200, Body(87533))))

    async def test_a_connection_that_stalls_does_not(self):
        # The measured case: a burst, then the connection stays open, silent.
        started = time.monotonic()
        self.assertFalse(await self.tester._carries_payload(
            Session(200, Body(22000, then_silent=True))))
        self.assertLess(time.monotonic() - started, 1.0,
                        'a silent connection is cut off, not waited out')

    async def test_a_short_file_does_not(self):
        self.assertFalse(await self.tester._carries_payload(
            Session(200, Body(20000))))

    async def test_an_error_page_does_not(self):
        self.assertFalse(await self.tester._carries_payload(
            Session(403, Body(87533))))

    async def test_it_asks_for_the_bytes_as_they_are(self):
        session = Session(200, Body(87533))
        await self.tester._carries_payload(session)
        url, kwargs = session.asked[0]
        self.assertTrue(url.startswith('https://'))
        self.assertEqual(kwargs['headers']['Accept-Encoding'], 'identity')
        self.assertFalse(kwargs['auto_decompress'])

    async def test_few_run_at_once(self):
        # The box is shaped to 700 kbit/s: many at once all look stalled.
        tester = Tester('/unused', {'payload_concurrency': 2,
                                    'payload_stall': 0.3, 'payload_timeout': 1})
        tester._payload_sem = asyncio.Semaphore(tester.payload_concurrency)
        running = peak = 0

        class Counting(Session):
            def get(self, url, **kwargs):
                nonlocal running, peak
                running += 1
                peak = max(peak, running)
                outer = self

                class R(Response):
                    async def __aexit__(self, *args):
                        nonlocal running
                        running -= 1
                        return False

                return R(200, Body(10000, then_silent=True))

        await asyncio.gather(*[
            tester._carries_payload(Counting(200, Body(0))) for _ in range(6)])
        self.assertEqual(peak, 2)


class PublishingTests(unittest.TestCase):
    def test_a_poor_record_on_small_checks_does_not_drop_a_server_that_carries(self):
        # What happened on the first cycle that found one: 1 of 37 survivors
        # delivered a file, and the reliability filter dropped it.
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from zonevpn import state
        from zonevpn.reliability import Reliability

        cfg = {'test': {'reliability_window': 6, 'min_reliability': 0.5,
                        'reliability_min_samples': 3}}
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(state, 'STATE_DIR', Path(tmp)), \
                patch('zonevpn.reliability.HISTORY_FILE', Path(tmp) / 'reliability.json'):
            flaky = node('flaky.example')
            carrier = node('carrier.example', carries=True)
            rel = Reliability.load(6)
            for n in (flaky, carrier):
                for _ in range(4):
                    rel.record(state.block_key(n.address, n.port), False)
            rel.save()
            nodes = [flaky, carrier]
            kept = runner._apply_reliability(cfg, nodes, nodes, nodes)
        self.assertEqual([n.address for n in kept], ['carrier.example'])

    def test_a_marked_server_says_so_and_an_unmarked_one_is_unchanged(self):
        out = rename.build_output([node('a.example', carries=True),
                                   node('b.example', carries=False),
                                   node('c.example')])
        first, second, third = out['configs']
        self.assertEqual(first.get('carries'), 1)
        self.assertNotIn('carries', second)
        self.assertEqual(sorted(third), ['config', 'country', 'flag', 'name',
                                         'ping', 'protocol'])

    def test_plaintext_snapshot_is_visibly_labeled(self):
        candidate = node('kai.example')
        candidate.extra.update(allow_plaintext_source=True, source_label='KaiVPN')
        item = rename.build_output([candidate])['configs'][0]
        self.assertIn('kaivpn-plain-', item['name'])
        self.assertEqual(item['source'], 'KaiVPN')
        self.assertEqual(item['transport_security'], 'none')

    def test_marked_servers_are_published_first(self):
        nodes = [node('fast.example', ping=90),
                 node('carries.example', ping=700, carries=True),
                 node('mid.example', ping=200)]
        nodes.sort(key=lambda c: (
            0 if c.extra.get("carries") else 1,
            -runner._combined_score(c),
            c.ping if c.ping and c.ping > 0 else 10 ** 9,
        ))
        self.assertEqual([n.address for n in nodes],
                         ['carries.example', 'fast.example', 'mid.example'])


if __name__ == '__main__':
    unittest.main()
