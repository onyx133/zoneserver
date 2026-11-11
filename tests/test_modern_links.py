import json
import unittest
from urllib.parse import quote

from zonevpn.links import parse_link


class ModernLinksTests(unittest.TestCase):
    def test_ech_is_not_silently_dropped(self):
        config = parse_link('trojan://test@example.com:443?security=tls&fp=chrome'
                            '&ech=cloudflare-ech.com%2Bhttps%3A%2F%2F1.1.1.1%2Fdns-query'
                            '&pcs=' + 'ab' * 32 + '&vcn=origin.example')
        tls = config.outbound['streamSettings']['tlsSettings']
        self.assertEqual(tls['echConfigList'], 'cloudflare-ech.com+https://1.1.1.1/dns-query')
        self.assertEqual(tls['pinnedPeerCertSha256'], 'ab' * 32)
        self.assertEqual(tls['verifyPeerCertByName'], 'origin.example')

    def test_xhttp_preserves_extra(self):
        extra = {'noGRPCHeader': True, 'xmux': {'maxConcurrency': '4-8'}}
        config = parse_link('vless://test@example.com:443?type=xhttp&security=tls'
                            '&host=cdn.example&path=%2Fx&mode=packet-up&extra=' + quote(json.dumps(extra)))
        self.assertEqual(config.outbound['streamSettings']['xhttpSettings'],
                         {'host': 'cdn.example', 'path': '/x', 'mode': 'packet-up', 'extra': extra})

    def test_httpupgrade(self):
        config = parse_link('trojan://test@example.com:443?type=httpupgrade&host=cdn.example&path=%2Fup')
        self.assertEqual(config.outbound['streamSettings']['httpupgradeSettings'],
                         {'host': 'cdn.example', 'path': '/up'})
