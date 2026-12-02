import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

from zonevpn import runner, state
from zonevpn.links import ParsedConfig


def node(name, manual=False, ping=100):
    return ParsedConfig('vless', name, 443, {'streamSettings': {'security': 'tls'}}, '', ping=ping,
                        country='DE', manual=manual)


class PublicationQualityTests(unittest.IsolatedAsyncioTestCase):
    async def cycle(self, collected, passed, filtered=None, blocked=None):
        tester = Mock()
        tester.sift = AsyncMock(side_effect=lambda nodes: (nodes, []))
        tester.run = AsyncMock(return_value=passed)
        tester.filtered_out = filtered or []
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            stack.enter_context(patch.object(state, 'STATE_DIR', Path(tmp)))
            for name, value in {
                'sources.collect': AsyncMock(return_value=collected),
                '_merge_manual': lambda nodes: nodes,
                '_select_for_testing': lambda cfg, nodes: nodes,
                '_app_core': lambda cfg: None,
                'state.read_rejects': lambda *a, **k: set(),
                'state.load_blocklist': lambda: blocked or [],
                'replica.read': lambda: {},
                'Tester': Mock(return_value=tester),
                '_apply_reliability': lambda cfg, tested, alive, pool: alive,
                '_apply_field_reports': lambda cfg, test, alive: alive,
                '_write_state': Mock(),
                'sign.load_private_key': lambda cfg: None,
                'edge.list_url': lambda cfg: '',
                'edge.report_url': lambda cfg: '',
                'gist.render': Mock(return_value='payload'),
            }.items():
                stack.enter_context(patch('zonevpn.runner.' + name, value))
            publish = stack.enter_context(patch('zonevpn.runner.gist.update_gist', return_value=True))
            output = stack.enter_context(patch('zonevpn.runner.build_output',
                side_effect=lambda nodes, prefix: {'count': len(nodes)}))
            result = await runner.run_cycle({'github_token': '', 'gist_id': '',
                'gist_filename': '', 'test': {}}, '/unused', AsyncMock())
            shipped = output.call_args.args[0] if output.called else []
            return result, shipped, publish.call_count

    async def test_failed_manual_node_is_not_resurrected(self):
        failed, good = node('failed', True), node('good')
        _, shipped, _ = await self.cycle([failed, good], [good])
        self.assertEqual([n.address for n in shipped], ['good'])

    async def test_blocked_manual_node_cannot_reenter_output(self):
        blocked, good = node('blocked', True), node('good')
        _, shipped, _ = await self.cycle([blocked, good], [good], blocked=['blocked:443'])
        self.assertEqual([n.address for n in shipped], ['good'])

    async def test_all_failed_required_checks_do_not_publish(self):
        failed = node('filtered')
        result, _, calls = await self.cycle([failed], [], [failed])
        self.assertFalse(result)
        self.assertEqual(calls, 0)

    async def test_slow_manual_node_obeys_quality_threshold(self):
        slow, good = node('slow', True, 1800), node('good')
        _, shipped, _ = await self.cycle([slow, good], [slow, good])
        self.assertEqual([n.address for n in shipped], ['good'])

    async def test_healthy_manual_node_is_kept(self):
        good = node('good', True)
        result, shipped, calls = await self.cycle([good], [good])
        self.assertTrue(result)
        self.assertEqual(shipped, [good])
        self.assertEqual(calls, 1)
