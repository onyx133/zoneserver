import unittest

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
