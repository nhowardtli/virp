import json
import sqlite3
import tempfile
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
import reconcile
import observer
import verify_checkpoint
import verify_observer
from reduce_primary import reduce_summary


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

    def test_rejection_releases_writer_and_next_fresh_snapshot_succeeds(self):
        first = self.pair(self.snapshot)
        with self.assertRaisesRegex(ValueError, 'replay'):
            self.pair(self.snapshot)
        self.assertFalse(self.db.in_transaction)
        second = self.pair(dict(self.snapshot, observed=1001))
        head = verify_checkpoint.verify(self.public, [first, second])
        self.assertEqual(head['seq'], 2)

    def test_caller_transaction_is_not_committed_or_rolled_back(self):
        self.pair(self.snapshot)
        self.db.execute('BEGIN')
        with self.assertRaises(sqlite3.OperationalError):
            self.pair(dict(self.snapshot, observed=1001))
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM checkpoints').fetchone()[0], 1)

    def test_signing_failure_preserves_prior_receipt(self):
        first = self.pair(self.snapshot)
        signer = MagicMock()
        signer.public_key.return_value = self.key.public_key()
        signer.sign.side_effect = OSError('fixture failure')
        with self.assertRaises(OSError):
            checkpoint.register(self.db, dict(self.snapshot, observed=1001), signer, 1001)
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM checkpoints').fetchone()[0], 1)
        second = self.pair(dict(self.snapshot, observed=1002))
        self.assertEqual(verify_checkpoint.verify(self.public, [first, second])['seq'], 2)

    def lookup(self, anchor, snapshot):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'checkpoints.db'
            copy = sqlite3.connect(path)
            try:
                self.db.backup(copy)
            finally:
                copy.close()
            before = path.read_bytes()
            try:
                return reconcile.reconcile(path, self.public, anchor, snapshot)
            finally:
                self.assertEqual(path.read_bytes(), before)

    def test_lost_reply_recovered_after_a_later_submission(self):
        first = self.pair(self.snapshot)
        anchor = verify_checkpoint.verify(self.public, [first])
        saved, receipt = self.pair(dict(self.snapshot, observed=1001))
        self.pair(dict(self.snapshot, observed=1002))
        result = self.lookup(anchor, saved)
        self.assertEqual(result['matched'], dict(seq=2, receipt=receipt))
        self.assertEqual(result['verified_head']['seq'], 3)
        self.assertEqual(result['status'], 'recorded')
        self.assertNotIn('a'*64, json.dumps(result))

    def test_missing_reply_stays_uncertain(self):
        first = self.pair(self.snapshot)
        anchor = verify_checkpoint.verify(self.public, [first])
        result = self.lookup(anchor, dict(self.snapshot, observed=1001))
        self.assertEqual(result['status'], 'unconfirmed')
        self.assertIsNone(result['matched'])

    def test_recovery_rejects_rollback_and_damaged_later_row(self):
        first = self.pair(self.snapshot)
        second = self.pair(dict(self.snapshot, observed=1001))
        anchor = verify_checkpoint.verify(self.public, [first, second])
        self.db.execute("UPDATE checkpoints SET digest='invalid' WHERE seq=2")
        self.db.commit()
        with self.assertRaises(ValueError):
            self.lookup(anchor, self.snapshot)
        self.db.execute('DELETE FROM checkpoints WHERE seq=2')
        self.db.commit()
        with self.assertRaisesRegex(ValueError, 'truncated'):
            self.lookup(anchor, self.snapshot)

    def test_recovery_holds_on_signed_conflict(self):
        first = self.pair(self.snapshot)
        anchor = verify_checkpoint.verify(self.public, [first])
        self.pair(dict(self.snapshot, observed=1001, heads={'a'*64:[1,'b'*64]}))
        with self.assertRaisesRegex(ValueError, 'conflict'):
            self.lookup(anchor, self.snapshot)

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
        self.assertFalse(self.db.in_transaction)
        with self.assertRaisesRegex(ValueError, 'reconciled'):
            self.pair(dict(self.snapshot, observed=1003))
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

    def test_projection_keeps_reasons_and_excludes_private_details(self):
        source = dict(node='virp-lab', published_at=20, alerts=1, chain_head='private',
                      observed=dict(wazuh_active=0, wazuh_total=6, unused='private'),
                      collection_issues=dict(librenms_devices='reported_policy_refusal',
                                             unused='private'))
        reduced = reduce_summary(json.dumps(source), 22)
        self.assertNotIn('private', json.dumps(reduced))
        self.assertEqual(reduce_summary(json.dumps(reduced), 1000), reduced)
        report = verify_observer.compare_export(dict(at=21, endpoints={'mock':'timeout'}),
                                               json.dumps(reduced).encode(), 1000, True)
        self.assertEqual(report['primary_issues'], {'librenms_devices':'reported_policy_refusal'})
        self.assertEqual(report['primary_values']['wazuh_active'], 0)

    def test_projection_rejects_invalid_export_without_retimestamping(self):
        source = dict(node='virp-lab', published_at=20, alerts=0, observed={})
        for changes in (dict(node='other'), dict(read_at=19), dict(read_at=24),
                        dict(observed={'wazuh_active':False}), dict(alerts=-1),
                        dict(collection_issues={'librenms_devices':'private'}),
                        dict(observed={'wazuh_total':6}, collection_issues={'wazuh_total':'gate_error'})):
            with self.assertRaises(ValueError):
                reduce_summary(json.dumps(dict(source, **changes)), 23)
        duplicate = json.dumps(source)[:-1] + ', "alerts": 3}'
        with self.assertRaises(ValueError):
            reduce_summary(duplicate, 23)

    def test_endpoint_availability_never_implies_count_agreement(self):
        result = verify_observer.compare({'at':100,'endpoints':{'wazuh':'reachable'}},
            {'node':'virp-lab','published_at':100,'alerts':0,'observed':{}},101)
        self.assertEqual(result['primary_metrics']['wazuh_active'],'unavailable')
        self.assertEqual(result['count_comparison'],'unavailable')


if __name__ == '__main__':
    unittest.main()
