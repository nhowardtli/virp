"""Authenticated receipt history against locally generated primary chains."""
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

here = Path(__file__).resolve().parent
sys.path[:0] = [str(here.parent/'observer'), str(here.parent/'report'), str(here)]
import test_evidence
import checkpoint
import check_continuity
import verify_checkpoint


class Continuity(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)/'primary #1.db'
        self.chain = test_evidence.ChainBuilder(str(self.path))
        self.addCleanup(self.chain.close)
        self.chain.conn.execute('CREATE TABLE chain_heads(session_id TEXT PRIMARY KEY, '
                                'last_sequence INTEGER, last_entry_hash TEXT)')
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.sk = Ed25519PrivateKey.generate()
        self.key = self.sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        self.records = []
        self.add_row('private')
        self.capture(100)
        self.add_row('private')
        self.add_row('other')
        self.capture(101)
        self.add_row('private')
        self.add_row('new')
        self.anchor = verify_checkpoint.verify(self.key, self.records)

    def add_row(self, name):
        self.chain.append(name, 'test', 'item', 'a'*64)
        self.chain.conn.execute('INSERT OR REPLACE INTO chain_heads VALUES(?,?,?)',
                                (name, *self.chain.heads[name]))
        self.chain.conn.commit()

    def capture(self, at):
        heads = {hashlib.sha256(k.encode()).hexdigest():list(v)
                 for k,v in self.chain.heads.items()}
        snapshot = dict(source='colo211', observed=at, heads=heads)
        self.records.append((snapshot, checkpoint.register(self.db, snapshot, self.sk, at)))

    def check(self, path=None):
        return check_continuity.check(path or self.path, self.key, iter(self.records), self.anchor)

    def test_advanced_unchanged_and_added(self):
        before = self.path.read_bytes()
        result = self.check()
        self.assertEqual(result, dict(observer_receipts=2, observed=101, entries=5,
            retained_sessions=2, historical_rows=3, advanced=1, unchanged=1, added=1,
            entry_hashes='consistent', primary_hmac='unchecked', artifact_bodies='unchecked'))
        self.assertNotIn('private', json.dumps(result))
        self.assertEqual(before, self.path.read_bytes())

    def test_writer_can_advance_between_head_and_entry_queries(self):
        mode, = self.chain.conn.execute('PRAGMA journal_mode=WAL').fetchone()
        self.assertEqual(mode, 'wal')
        original = sqlite3.connect
        executed = []

        def trace(sql):
            if 'FROM chain_entries' in sql:
                self.add_row('private')
                executed.append(sql)

        def connect(*args, **kwargs):
            reader = original(*args, **kwargs)
            reader.set_trace_callback(trace)
            return reader

        with patch.object(check_continuity.sqlite3, 'connect', side_effect=connect):
            self.assertEqual(self.check()['entries'], 5)
        self.assertEqual(len(executed), 1)
        self.assertEqual(self.check()['entries'], 6)

    def test_nonexistent_database_is_never_created(self):
        missing = self.path.with_name('not present.db')
        with self.assertRaises(sqlite3.OperationalError):
            self.check(missing)
        self.assertFalse(missing.exists())

    def test_missing_retained_session_even_if_other_heads_match(self):
        self.chain.conn.execute("DELETE FROM chain_heads WHERE session_id='other'")
        self.chain.conn.execute("DELETE FROM chain_entries WHERE session_id='other'")
        self.chain.conn.commit()
        with self.assertRaisesRegex(ValueError, 'missing entries or retained sessions'):
            self.check()

    def test_prior_receipt_mismatch_despite_matching_latest_head(self):
        # Sign a different first checkpoint. The second snapshot advances the
        # sequence and cannot alone establish what occupied sequence zero.
        self.db.execute('DELETE FROM checkpoints')
        self.db.commit()
        first, second = [snapshot for snapshot, _ in self.records]
        next(iter(first['heads'].values()))[1] = '0'*64
        self.records = [(s, checkpoint.register(self.db, s, self.sk, s['observed']))
                        for s in (first, second)]
        self.anchor = verify_checkpoint.verify(self.key, self.records)
        with self.assertRaisesRegex(ValueError, 'historical checkpoint mismatch'):
            self.check()

    def test_older_anchor_or_truncated_history_rejected(self):
        anchor = self.anchor
        self.anchor = verify_checkpoint.verify(self.key, self.records[:1])
        with self.assertRaisesRegex(ValueError, 'latest retained'):
            self.check()
        self.anchor = anchor
        self.records.pop()
        with self.assertRaisesRegex(ValueError, 'truncated'):
            self.check()

    def test_forged_receipt(self):
        self.records[0][1][1] = '0'*128
        with self.assertRaises(InvalidSignature):
            self.check()

    def test_missing_or_inconsistent_entries(self):
        for sql in ("DELETE FROM chain_heads WHERE session_id='new'",
                    "DELETE FROM chain_entries WHERE session_id='new'",
                    "DELETE FROM chain_entries WHERE session_id='private' AND sequence=1",
                    "UPDATE chain_entries SET artifact_type='changed' WHERE sequence=0",
                    "UPDATE chain_heads SET last_entry_hash='bad'",
                    "UPDATE chain_heads SET last_sequence=0 WHERE session_id='private'"):
            with self.subTest(sql=sql):
                copy = self.path.with_name('case.db')
                copy.write_bytes(self.path.read_bytes())
                db = sqlite3.connect(copy)
                try:
                    db.execute(sql)
                    db.commit()
                finally:
                    db.close()
                with self.assertRaises(ValueError):
                    self.check(copy)



if __name__ == '__main__':
    unittest.main()
