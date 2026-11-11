import importlib.util
from pathlib import Path
import unittest
spec=importlib.util.spec_from_file_location('profile_import',Path(__file__).resolve().parents[1]/'tools/profile_import.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class ProfileImportTest(unittest.TestCase):
    def test_deduplicates_public_configs(self):
        uri='trojan://secret@8.8.8.8:443?security=tls&sni=example.com'
        self.assertEqual(m.extract(uri+'\n'+uri)['links'],[uri])
    def test_private_endpoint_rejected(self):
        for host in ('127.0.0.1','10.0.0.1','localhost','router.internal'):
            self.assertFalse(m.extract('trojan://secret@'+host+':443')['links'])
    def test_ech_never_silently_dropped(self):
        result=m.extract('trojan://secret@8.8.8.8:443?ech=example.com&type=ws')
        self.assertFalse(result['links']);self.assertTrue(result['rejected'])
    def test_complex_json_kept_for_review(self):
        result=m.extract('// creator notes\n{"outbounds":[{"protocol":"trojan"}]}')
        self.assertTrue(result['custom_json_requires_review']);self.assertFalse(result['links'])
    def test_insecure_tls_rejected(self):
        self.assertFalse(m.extract('trojan://secret@8.8.8.8:443?allowInsecure=1')['links'])
    def test_output_bounded(self):
        with self.assertRaises(ValueError):m.extract('a'*(m.MAX_OUTPUT+1))
if __name__=='__main__':unittest.main()
