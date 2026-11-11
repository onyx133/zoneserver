"""What phones report about a connect that carried too little to use.

Measured on 2026-11-11: nearly every published server passed every check this
box runs and stalled, on a phone, after the first forty kilobytes of each
connection. The app now reports that as its own outcome ("sl"). These cover
how the collector reads it: it is an attempt that did not succeed, background
checks cannot outvote it, and it can never empty the list.
"""
import unittest
from unittest.mock import patch

from zonevpn import edge, runner
from zonevpn.links import ParsedConfig
from zonevpn.rename import node_suffix


def node(host):
    # The suffix phones report a node by is a hash of its link.
    return ParsedConfig('shadowsocks', host, 443, {}, f'ss://secret@{host}:443',
                        ping=100, country='NL')


def stats(**counts):
    base = {k: 0 for k in ("ok", "hs", "vf", "sl", "pok", "pfail",
                           "ms_sum", "ms_n", "cell_ok", "cell_n")}
    base.update(counts)
    return base


class FieldRateTests(unittest.TestCase):
    def test_slow_connect_is_an_attempt(self):
        self.assertEqual(edge.attempts(stats(ok=2, hs=1, vf=1, sl=4)), 8)

    def test_stats_from_a_worker_that_predates_the_column(self):
        old = stats(ok=3, hs=1)
        del old["sl"]
        self.assertEqual(edge.attempts(old), 4)
        self.assertIsNotNone(edge.field_rate(old))

    def test_a_server_that_only_crawls_ranks_far_below_one_that_works(self):
        crawls = edge.field_rate(stats(sl=10))
        works = edge.field_rate(stats(ok=10))
        dead = edge.field_rate(stats(vf=10))
        self.assertLess(crawls, 0.4)
        self.assertGreater(works, 0.9)
        self.assertGreater(crawls, dead, "it did carry something")

    def test_background_checks_cannot_outvote_real_connects(self):
        # The case from the device: the empty-reply check passes on a server
        # that stalls, from every phone, every two minutes.
        stalls = edge.field_rate(stats(sl=6, pok=200))
        self.assertLess(stalls, 0.4)

    def test_background_checks_still_speak_for_a_node_nobody_connected_to(self):
        untried = edge.field_rate(stats(pok=20))
        self.assertGreater(untried, 0.8)


class FieldDropTests(unittest.TestCase):
    def apply(self, nodes, by_host, **test_cfg):
        report = {node_suffix(n): by_host[n.address]
                  for n in nodes if n.address in by_host}
        with patch.object(edge, 'field_stats', return_value=report):
            return runner._apply_field_reports({}, test_cfg, list(nodes))

    def test_a_server_that_only_crawls_on_phones_is_not_published(self):
        nodes = [node(f'h{i}.example') for i in range(12)]
        kept = self.apply(nodes, {'h0.example': stats(sl=9),
                                  'h1.example': stats(ok=9)})
        hosts = [n.address for n in kept]
        self.assertNotIn('h0.example', hosts)
        self.assertIn('h1.example', hosts)
        self.assertEqual(len(kept), 11)

    def test_reports_never_empty_the_list(self):
        # One phone on a bad network: every server it tried crawled.
        nodes = [node(f'h{i}.example') for i in range(10)]
        kept = self.apply(nodes, {n.address: stats(sl=8 + i)
                                  for i, n in enumerate(nodes)},
                          field_keep_min=4)
        self.assertEqual(len(kept), 4)

    def test_the_floor_keeps_the_least_bad(self):
        nodes = [node(f'h{i}.example') for i in range(6)]
        seen = {n.address: stats(sl=20) for n in nodes}
        seen['h3.example'] = stats(ok=1, sl=19)   # 5%: dropped, but the best
        kept = self.apply(nodes, seen, field_keep_min=1)
        self.assertEqual([n.address for n in kept], ['h3.example'])

    def test_no_floor_is_needed_when_enough_survive(self):
        nodes = [node(f'h{i}.example') for i in range(12)]
        kept = self.apply(nodes, {'h0.example': stats(vf=9)}, field_keep_min=8)
        self.assertEqual(len(kept), 11)


if __name__ == '__main__':
    unittest.main()
