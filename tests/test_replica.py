import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zonevpn import replica, state, source_store, edge

class ReplicaTests(unittest.TestCase):
    def test_refresh_and_primary_outage_preserve_local_edits(self):
        with tempfile.TemporaryDirectory() as d, patch.object(state, 'STATE_DIR', Path(d)):
            source_store.write_store(['https://local.example/new'], ['https://primary.example/old'])
            original = (Path(d)/'sources.json').read_bytes()
            snap = dict(version=1, created_at=10, sources=['https://primary.example/old','https://primary.example/new'], blocklist=[], manual=[])
            replica.apply(json.dumps(snap).encode())
            custom, excluded = source_store.read_store()
            self.assertEqual(source_store.effective([],custom,excluded), ['https://primary.example/new','https://local.example/new'])
            with self.assertRaises(ValueError): replica.apply(b'incomplete network response')
            self.assertEqual(replica.read()['created_at'],10)
            self.assertEqual((Path(d)/'sources.json').read_bytes(),original)
            snap['created_at']=9
            with self.assertRaises(ValueError):replica.apply(json.dumps(snap).encode())

    def test_publication_lanes_are_distinct(self):
        self.assertEqual(edge.list_url({'edge_url':'https://edge.example'}),'https://edge.example/v1/l')
        self.assertEqual(edge.list_url({'edge_url':'https://edge.example','publisher_role':'backup'}),'https://edge.example/v1/b')
