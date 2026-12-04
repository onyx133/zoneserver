import unittest

from zonevpn import runner
from zonevpn.links import encrypted_tunnel, parse_link


class TransportEncryptionTests(unittest.TestCase):
    def test_plaintext_does_not_qualify_for_publication(self):
        for scheme in ("vless", "trojan"):
            for transport in ("tcp", "ws"):
                uri = f"{scheme}://sample@node.example:443?type={transport}&security=none"
                self.assertFalse(encrypted_tunnel(parse_link(uri)))
                self.assertTrue(encrypted_tunnel(parse_link(uri.replace("security=none", "security=tls"))))
        self.assertFalse(encrypted_tunnel(parse_link("ss://none:pw@node.example:443")))
        self.assertTrue(encrypted_tunnel(parse_link("ss://aes-128-gcm:pw@node.example:443")))

    def test_operator_snapshot_opt_in_is_narrow(self):
        node = parse_link("vless://sample@node.example:443?type=tcp&security=none")
        self.assertFalse(runner._transport_allowed(node))
        node.extra["allow_plaintext_source"] = True
        self.assertTrue(runner._transport_allowed(node))
