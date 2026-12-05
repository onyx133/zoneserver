import unittest
from unittest.mock import patch
from zonevpn.links import ParsedConfig
from zonevpn.reliability import Reliability
from zonevpn.runner import _cap_output, _select_for_testing

class CycleBudgetTests(unittest.TestCase):
    def test_history_cannot_overrun_budget_and_current_nodes_stay_prioritized(self):
        nodes=[ParsedConfig('vless',f'n{i}.example',443,{},'') for i in range(50)]
        history=Reliability({f'n{i}.example:443':[1,1,1] for i in range(40)})
        with patch('zonevpn.runner.Reliability.load',return_value=history), \
             patch('zonevpn.runner.state.read_servers',return_value=[{'block_key':'n39.example:443'}]), \
             patch('zonevpn.runner.state.read_cursor',return_value=7), \
             patch('zonevpn.runner.state.write_cursor'):
            selected=_select_for_testing({'max_configs_to_test':10},nodes)
        self.assertLessEqual(len(selected),10)
        self.assertIn(nodes[39],selected)
        self.assertEqual(len({id(n) for n in selected}),len(selected))

    def test_operator_snapshot_is_always_inside_the_bounded_budget(self):
        snapshot=[ParsedConfig('vless',f'kai{i}.example',443,{},'') for i in range(5)]
        for node in snapshot:
            node.extra['operator_snapshot']=True
        others=[ParsedConfig('vless',f'other{i}.example',443,{},'') for i in range(30)]
        history=Reliability({f'other{i}.example:443':[1,1,1] for i in range(20)})
        with patch('zonevpn.runner.Reliability.load',return_value=history), \
             patch('zonevpn.runner.state.read_servers',return_value=[]), \
             patch('zonevpn.runner.state.read_cursor',return_value=0), \
             patch('zonevpn.runner.state.write_cursor'):
            selected=_select_for_testing({'max_configs_to_test':10},snapshot+others)
        self.assertLessEqual(len(selected),10)
        self.assertTrue(all(node in selected for node in snapshot))

    def test_managed_api_configs_are_not_evicted_by_output_cap(self):
        managed=[ParsedConfig('shadowsocks',f'shah{i}.example',443,{},'',ping=300+i)
                 for i in range(4)]
        for node in managed:
            node.extra['src']='API:ShahVPN'
        ordinary=[ParsedConfig('vless',f'fast{i}.example',443,{},'',ping=10+i)
                  for i in range(8)]

        selected=_cap_output(managed+ordinary,3,0)

        self.assertTrue(all(node in selected for node in managed))
        self.assertEqual(selected,managed)
