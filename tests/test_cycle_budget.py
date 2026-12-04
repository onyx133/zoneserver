import unittest
from unittest.mock import patch
from zonevpn.links import ParsedConfig
from zonevpn.reliability import Reliability
from zonevpn.runner import _select_for_testing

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
