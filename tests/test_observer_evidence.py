"""Exercise the offline bridge through a disposable VIRP database."""
import hashlib
import hmac
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

here = Path(__file__).resolve().parent
sys.path[:0] = [str(here.parent/'observer'), str(here)]
import test_autopilot as publisher
import test_evidence as fixture
import evidence
import chain_read
import evidence_receipts
import verify
from observer import canonical


def round_trip(items, key, config, now, anchor):
    with tempfile.TemporaryDirectory() as d:
        path = str(Path(d)/'observer.db')
        builder = fixture.ChainBuilder(path)
        try:
            for item in items:
                builder.append(item['session_id'], item['artifact_type'], item['artifact_id'],
                               item['artifact_hash'], item['artifact_content'])
            (sid, (seq, digest)), = builder.heads.items()
            body = verify.head_canonical(sid, seq, digest).encode()
            tag = hmac.new(fixture.TEST_CHAIN_KEY, body, hashlib.sha256).hexdigest()
            builder.conn.execute('CREATE TABLE chain_heads(session_id TEXT PRIMARY KEY,'
                                 'last_sequence INTEGER,last_entry_hash TEXT,head_hmac TEXT)')
            builder.conn.execute('INSERT INTO chain_heads VALUES(?,?,?,?)',(sid,seq,digest,tag))
            builder.conn.commit()
        finally:
            builder.close()
        with chain_read.open_chain(path) as reader:
            entries, artifacts, head = evidence_receipts.load_session(reader, sid)
        checks, summary = verify.verify_chain(entries, artifacts, chain_key=fixture.TEST_CHAIN_KEY,
                                              heads={sid:head}, selection_complete=True)
        if (summary['failed_entries'] or summary['heads']['per_session'][sid][0]!=verify.PASS
                or len(checks)!=len(items) or any(c.rollup != verify.PASS for c in checks)):
            raise ValueError('chain verification failed')
        saved = [{k:v.entry[k] for k in ('session_id','artifact_type','artifact_id','artifact_hash')}
                 | {'artifact_content': v.artifact_raw.decode()} for v in checks]
        return evidence.verify_items(saved, key, config, now, anchor)


class ObserverReadback(unittest.TestCase):
    def setUp(self):
        sk = Ed25519PrivateKey.generate()
        key = sk.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
        config = {'observer':'test', 'targets':{'a':{'sha256':'a'*64}}}
        rows, prev = [], '0'*64
        for seq in (1,2):
            body = canonical(dict(schema='tli.observer.https.v1',seq=seq,previous=prev,
                                  observer='test',at=100+seq,results={'a':{'state':'timeout'}}))
            sig = sk.sign(body)
            rows.append(json.dumps([body.decode(),sig.hex()]))
            prev = hashlib.sha256(body+sig).hexdigest()
        self.rows = rows
        self.signer = sk
        self.args = (key,config,103,{'seq':2,'hash':prev})
        self.items = evidence.package(rows,*self.args)

    def test_invalid_history_cannot_hide_behind_a_valid_head(self):
        for invalid in ({}, {'a': {'state': 'unknown'}},
                        {'a': {'state': 'timeout', 'status': 200}},
                        {'a': {'state': 'reachable', 'status': 302, 'cert_sha256': 'b'*64}},
                        {'a': {'state': 'unexpected_status', 'status': 200, 'cert_sha256': 'a'*64}}):
            with self.subTest(results=invalid):
                rows, prev = [], '0'*64
                for index, line in enumerate(self.rows):
                    record = json.loads(json.loads(line)[0])
                    if index == 0:
                        record['results'] = invalid
                    body = canonical(dict(record, previous=prev))
                    sig = self.signer.sign(body)
                    rows.append(json.dumps([body.decode(), sig.hex()]))
                    prev = hashlib.sha256(body+sig).hexdigest()
                with self.assertRaisesRegex(ValueError, 'coverage|state|fields|mismatch'):
                    evidence.package(rows, *self.args[:3], {'seq':2, 'hash':prev})

    def test_archive_requires_exact_head_and_does_not_disable_default_freshness(self):
        key, config, _, anchor = self.args
        anchor = dict(anchor, at=102)
        with self.assertRaisesRegex(ValueError, 'stale'):
            evidence.convert('pack', self.rows, key, config, anchor, 2000)
        items = evidence.convert('pack', self.rows, key, config, anchor, 2000, True)
        lines = [json.dumps(item) for item in items]
        with self.assertRaisesRegex(ValueError, 'stale'):
            evidence.convert('verify', lines, key, config, anchor, 2000)
        head, = evidence.convert('verify', lines, key, config, anchor, 2000, True)
        self.assertEqual((head['validation'], head['hash']), ('archive', anchor['hash']))
        earlier = json.loads(json.loads(self.rows[1])[0])['previous']
        for wrong in (dict(anchor, at=103), dict(anchor, hash='f'*64),
                      dict(seq=1, hash=earlier, at=101)):
            with self.assertRaises(ValueError):
                evidence.convert('verify', lines, key, config, wrong, 2000, True)

    def comparison(self, primary, archive=False):
        key, config, now, anchor = self.args
        head, = evidence.convert('verify', map(json.dumps, self.items), key, config,
                                 dict(anchor, at=102), 2000 if archive else now,
                                 archive, json.dumps(primary).encode())
        self.assertEqual(head['validation'], 'archive' if archive else 'current')
        self.assertEqual(head['observer_key_id'], hashlib.sha256(bytes.fromhex(key)).hexdigest())
        result = head['comparison']
        self.assertEqual(result['primary_provenance'], 'unsigned_summary')
        self.assertEqual(result['count_comparison'], 'unavailable')
        self.assertEqual(result['observer'], {'a': 'timeout'})
        return result

    def test_real_publisher_preserves_zero_and_filtered_counts(self):
        ap = publisher.ap
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(ap, 'PUBLISHED_FILE', str(Path(tmp)/'published.json')), \
             mock.patch.object(ap, 'NODE', {'node':'virp-lab'}), \
             mock.patch.object(ap, 'chain_head', return_value='private-chain-head'), \
             mock.patch.object(ap.time, 'time', return_value=101):
            for total in (6, 0):
                ap.publish_summary({'wazuh_summary':[publisher.wazuh_summary_payload(0, total)],
                                    'librenms_devices':[publisher.librenms_payload('devices', 0)]}, 0)
                primary = json.loads(Path(ap.PUBLISHED_FILE).read_text())
                result = self.comparison(primary)
                self.assertEqual(result['primary_alerts'], 0)
                self.assertEqual(result['primary_values'], {
                    'librenms_devices':0, 'wazuh_active':0 if total else None,
                    'wazuh_total':total or None})
                self.assertNotIn('private-chain-head', json.dumps(result))

    def test_archive_primary_is_evaluated_at_capture_only(self):
        primary = dict(node='virp-lab', published_at=108, read_at=110, alerts=18,
                       observed={'wazuh_active':None})
        result = self.comparison(primary, True)
        self.assertEqual(result['evaluated_at'], 110)
        self.assertEqual(result['primary_alerts'], 18)
        self.assertEqual(list(result['primary_issues'].values()), ['missing']*3)
        self.assertEqual(result['primary_sha256'], hashlib.sha256(json.dumps(primary).encode()).hexdigest())
        for read in (None, True, 1003, 2001):
            with self.assertRaises(ValueError):
                self.comparison(dict(primary, read_at=read), True)

    def test_stale_and_invalid_primary_suppress_alerts_and_values(self):
        for published, read, status in ((1, 1002, 'stale'), (True, 103, 'invalid_time'),
                                        (104, 103, 'invalid_time'), (101, 104, 'invalid_time')):
            result = self.comparison(dict(node='virp-lab', published_at=published,
                                     read_at=read, alerts=1, observed={'wazuh_total':6}),
                                     archive=read == 1002)
            self.assertEqual(result['primary_status'], status)
            self.assertIsNone(result['primary_alerts'])
            self.assertIsNone(result['primary_values']['wazuh_total'])

    def test_collection_reasons_are_allowlisted_and_do_not_override_staleness(self):
        primary = dict(node='virp-lab', published_at=101, alerts=2,
                       collection_issues={'wazuh_total':'reported_policy_refusal',
                                          'wazuh_active':'private-detail',
                                          'librenms_devices':'transport_error'},
                       observed={'librenms_devices':6})
        result = self.comparison(primary)
        self.assertNotIn('private-detail', json.dumps(result))
        self.assertIsNone(result['primary_values']['librenms_devices'])
        self.assertEqual(result['primary_issues'], {
            'wazuh_total':'reported_policy_refusal', 'wazuh_active':'invalid_collection_issue',
            'librenms_devices':'invalid_collection_issue'})
        old = self.comparison(dict(primary, read_at=1002), True)
        self.assertEqual(set(old['primary_issues'].values()), {'stale'})

    def test_invalid_counts_and_source(self):
        primary = dict(node='virp-lab', published_at=103, alerts=False)
        for total, issue in ((0, 'zero_total_unverified'), (3, 'inconsistent_counts')):
            result = self.comparison(dict(primary, observed=dict(wazuh_active=4,
                                     wazuh_total=total, librenms_devices=-1)))
            self.assertEqual(result['primary_issues'], dict(alerts='invalid_count',
                             librenms_devices='invalid_count', wazuh_active=issue, wazuh_total=issue))
        with self.assertRaisesRegex(ValueError, 'unexpected primary'):
            self.comparison(dict(primary, node='other'))

    def test_streaming_export_never_releases_a_partial_log(self):
        key, config, now, anchor = self.args
        for rows, checkpoint in ((self.rows[:-1], anchor),
                                 (self.rows, dict(anchor, hash='0'*64)),
                                 (self.rows + ['invalid'], anchor)):
            destination = io.BytesIO()
            with self.assertRaises(ValueError):
                evidence.write_export(destination, 'pack', iter(rows), key, config, checkpoint, now)
            self.assertEqual(destination.getvalue(), b'')

    def test_streaming_output_round_trip(self):
        key, config, now, anchor = self.args
        packed = io.BytesIO()
        evidence.write_export(packed, 'pack', iter(self.rows), key, config, anchor, now)
        self.assertEqual(packed.getvalue(), b''.join(canonical(i)+b'\n' for i in self.items))
        packed.seek(0)
        checked = io.BytesIO()
        evidence.write_export(checked, 'verify', packed, key, config, anchor, now)
        self.assertEqual(json.loads(checked.getvalue())['hash'], anchor['hash'])

    def test_duplicate_envelope_field_is_rejected(self):
        lines = [json.dumps(item) for item in self.items]
        lines[-1] = '{"artifact_type":"other",' + lines[-1][1:]
        key, config, now, anchor = self.args
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            evidence.convert('verify', lines, key, config, anchor, now)

    def test_text_archive_has_distinct_sources_and_history(self):
        key, config, now, anchor = self.args
        report = io.BytesIO()
        primary = dict(node='virp-lab', published_at=102, read_at=103, alerts=1,
                       observed={'librenms_devices':0},
                       collection_issues={'wazuh_active':'reported_policy_refusal'},
                       chain_head='private')
        evidence.write_export(report, 'verify', map(json.dumps, self.items), key, config,
                              dict(anchor, at=102), 2000, True, json.dumps(primary).encode(), text=True)
        output = report.getvalue().decode()
        for marker in ('ARCHIVE', 'timeout=2', 'Unsigned Autopilot', 'Longest interval 1s',
                       'reported policy refusal', 'LibreNMS devices   0', 'comparison unavailable'):
            self.assertIn(marker, output)
        self.assertNotIn('private', output)

    def test_text_failure_does_not_print_provisional_totals(self):
        key, config, now, anchor = self.args
        report = io.BytesIO()
        with self.assertRaisesRegex(ValueError, 'checkpoint mismatch'):
            evidence.write_export(report, 'verify', map(json.dumps, self.items), key, config,
                                  dict(anchor, hash='f'*64), now, text=True)
        self.assertEqual(report.getvalue(), b'')

    def test_gap_counts_observation_intervals_only(self):
        history = evidence.status_report.History()
        for at in (100, 1000, 1901, 2801):
            history.record(dict(at=at, results={'mock':{'state':'reachable'}}))
        self.assertEqual((history.longest, history.gaps), (901, 1))

    def test_expiry_during_processing_releases_no_output(self):
        key, config, now, anchor = self.args
        for mode, lines in (('pack', self.rows), ('verify', list(map(json.dumps, self.items)))):
            dest = io.BytesIO()
            with self.assertRaisesRegex(ValueError, 'stale'):
                evidence.write_export(dest, mode, lines, key, config, anchor, now,
                                      clock=lambda: 1003)
            self.assertEqual(dest.getvalue(), b'')
            evidence.write_export(dest, mode, lines, key, config, dict(anchor, at=102),
                                  now, archive=True, clock=lambda: 1003)
            self.assertTrue(dest.getvalue())

    def test_primary_freshness_uses_verification_finish_time(self):
        key, config, now, anchor = self.args
        dest = io.BytesIO()
        source = dict(node='virp-lab', published_at=101, alerts=1, observed={})
        evidence.write_export(dest, 'verify', map(json.dumps, self.items), key, config,
                              anchor, now, primary=json.dumps(source).encode(), clock=lambda: 1002)
        result = json.loads(dest.getvalue())['comparison']
        self.assertEqual(result['primary_status'], 'stale')
        self.assertEqual(result['evaluated_at'], 1002)
        self.assertIsNone(result['primary_alerts'])

    def test_valid_chain_includes_negative_observations(self):
        head = round_trip(self.items,*self.args)
        self.assertEqual(head['endpoints'],{'a':'timeout'})

    def test_new_valid_test_chain_does_not_legitimize_an_altered_sample(self):
        item = self.items[0]
        obj = json.loads(item['artifact_content'])
        obj['sample']['results']['a']['state'] = 'connection_error'
        item['artifact_content'] = canonical(obj).decode()
        item['artifact_hash'] = hashlib.sha256(item['artifact_content'].encode()).hexdigest()
        with self.assertRaises(InvalidSignature):
            round_trip(self.items,*self.args)

    def test_valid_truncated_chain_does_not_replace_external_anchor(self):
        with self.assertRaises(ValueError):
            round_trip(self.items[:1],*self.args)

    def test_wrong_artifact_identity(self):
        self.items[0]['artifact_id'] += ':substitute'
        with self.assertRaises(ValueError):
            round_trip(self.items,*self.args)


if __name__ == '__main__':
    unittest.main()
