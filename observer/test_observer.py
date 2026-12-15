import json
import sqlite3
import unittest
from unittest.mock import patch, MagicMock
import hashlib
import sys
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).resolve().parent))
import checkpoint
import observer
import verify_checkpoint
import verify_observer


class IndependentObserver(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        self.snapshot = {'source':'colo211', 'observed':1000,
                         'heads':{'a'*64: [4,'b'*64]}}
        self.config = {'observer':'demo','targets':{'mock':{'sha256':'a'*64}}}

    def pair(self, data):
        return data, checkpoint.register(self.db, data, self.key, data['observed'])

    def test_repeated_sequence_distinct_observations(self):
        first = self.pair(self.snapshot)
        second = self.pair(dict(self.snapshot, observed=1001))
        head = verify_checkpoint.verify(self.public, [first, second])
        self.assertEqual(head['delta']['unchanged'], 1)
        with self.assertRaises(ValueError):
            verify_checkpoint.verify(self.public, [first], head)
        with self.assertRaises(ValueError):
            self.pair(self.snapshot)

    def test_swapped_records_or_forged_receipt(self):
        first = self.pair(self.snapshot)
        second = self.pair(dict(self.snapshot, observed=1001))
        with self.assertRaises(ValueError):
            verify_checkpoint.verify(self.public, [(first[0],second[1])])
        with self.assertRaises(InvalidSignature):
            verify_checkpoint.verify(self.public, [(first[0], [first[1][0], '0'*128])])

    def test_conflict_is_recorded_and_blocks_a_clean_successor(self):
        first = self.pair(self.snapshot)
        fork = self.pair(dict(self.snapshot, observed=1001, heads={'a'*64:[4,'c'*64]}))
        with self.assertRaisesRegex(ValueError, 'conflict'):
            verify_checkpoint.verify(self.public, [first, fork])
        with self.assertRaisesRegex(ValueError, 'reconciled'):
            self.pair(dict(self.snapshot, observed=1002))
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM checkpoints').fetchone()[0], 2)

    def test_missing_and_regressed_sessions(self):
        stats = checkpoint.deltas({'a':[1,'h'],'b':[2,'j']},{'b':[1,'z']})
        self.assertEqual((stats['missing'],stats['regressed']), (1,1))

    def test_disabled_target_never_contacts_endpoint(self):
        with patch.object(observer.socket, 'create_connection') as connect:
            self.assertEqual(observer.measure({'enabled':False}), {'state':'not_configured'})
            connect.assert_not_called()

    def test_pin_change_stops_before_http(self):
        ctx = MagicMock()
        conn = ctx.wrap_socket.return_value.__enter__.return_value
        conn.getpeercert.return_value = b"unexpected"
        with patch.object(observer.ssl, "SSLContext", return_value=ctx), \
             patch.object(observer.socket, "create_connection"):
            result = observer.measure({"address":"192.0.2.1", "sha256":"0"*64})
            self.assertEqual(result["state"],"certificate_changed")
            conn.sendall.assert_not_called()

    def test_higher_sequence_is_only_reported_as_advanced(self):
        first = self.pair(self.snapshot)
        second = self.pair(dict(self.snapshot,observed=1001,heads={'a'*64:[5,'e'*64]}))
        head = verify_checkpoint.verify(self.public, [first,second])
        self.assertEqual(head['delta']['advanced'],1)
        self.assertEqual(head['delta']['unchanged'],0)

    def test_wrong_signer_rejected(self):
        pair = self.pair(self.snapshot)
        other = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        with self.assertRaises(InvalidSignature):
            verify_checkpoint.verify(other.hex(),[pair])

    def test_stale_snapshot(self):
        with self.assertRaises(ValueError):
            checkpoint.register(self.db, self.snapshot, self.key, 2000)

    def test_linked_sample_health_and_rollback(self):
        samples = []
        previous = '0'*64
        for n in (1,2):
            body = observer.canonical(dict(seq=n, schema=observer.SCHEMA, previous=previous,
                at=100+n, observer='demo', results={'mock':{'state':'reachable',
                'cert_sha256':'a'*64,'status':302}}))
            sig = self.key.sign(body)
            samples.append(json.dumps([body.decode(),sig.hex()]))
            previous = hashlib.sha256(body+sig).hexdigest()
        head = verify_observer.verify(samples, self.public, self.config, 103)
        self.assertEqual(head['hash'],previous)
        for rows, now in [(samples[:1],103),(samples[1:],103),(samples,1200)]:
            with self.assertRaises(ValueError):
                verify_observer.verify(rows,self.public,self.config,now,head)

    def test_endpoint_availability_never_implies_count_agreement(self):
        result = verify_observer.compare({'at':100,'endpoints':{'wazuh':'reachable'}},
            {'node':'virp-lab','published_at':100,'alerts':0,'observed':{}},101)
        self.assertEqual(result['primary_metrics']['wazuh_active'],'unavailable')
        self.assertEqual(result['count_comparison'],'unavailable')


if __name__ == '__main__':
    unittest.main()
