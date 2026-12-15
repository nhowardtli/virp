"""End-to-end synthetic collector, independent read-back and receipt checks."""
import base64
import contextlib
import hashlib
import hmac
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_evidence as fixture
import chain_read
import evidence_receipts as receipts
import verify

KEY = fixture.TEST_OKEY
CHAIN = fixture.TEST_CHAIN_KEY


def sign(kind, content):
    payload = struct.pack("!BBH", kind, 1, len(content)) + content
    header = struct.pack("!BBHIBBHIQ", 1, 1, 56 + len(payload), 1, 1, 1, 0, 7, 42)
    return header + hmac.digest(KEY, header + payload, "sha256") + payload


class TestEvidenceReceipts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        db = str(root / "disposable.db")
        builder = fixture.ChainBuilder(db)

        def send(req):
            if req["action"] == "execute":
                text = "%s$ %s\n%s" % (req["device"], req["command"], fixture.RUNNING_CONFIG)
                return sign(7, text.encode())
            if req["action"] != "chain_append":
                raise AssertionError("unexpected request")
            entry = builder.append(req["session_id"], req["artifact_type"],
                                   req["artifact_id"], req["artifact_hash"],
                                   req["artifact_content"])
            data = {k: entry[k] for k in ("session_id", "sequence", "signer_node_id",
                    "signer_org_id", "chain_entry_hash", "previous_entry_hash")}
            return sign(10, json.dumps(data).encode())

        try:
            with contextlib.redirect_stdout(io.StringIO()):
                status = fixture.ev.run(root=str(root), send=send, devices=["r1"],
                                        alerts_file=str(root / "alerts"), now=1785360000)
            if status:
                raise AssertionError("synthetic collection failed")
            (cls.session, (seq, digest)), = builder.heads.items()
            canonical = verify.head_canonical(cls.session, seq, digest)
            mac = hmac.new(CHAIN, canonical.encode(), hashlib.sha256).hexdigest()
            builder.conn.execute("CREATE TABLE chain_heads(session_id TEXT PRIMARY KEY, "
                                 "last_sequence INTEGER, last_entry_hash TEXT, head_hmac TEXT)")
            builder.conn.execute("INSERT INTO chain_heads VALUES(?,?,?,?)",
                                 (cls.session, seq, digest, mac))
            builder.conn.commit()
        finally:
            builder.close()

        with chain_read.open_chain(db) as reader:
            cls.entries, cls.artifacts, cls.head = receipts.load_session(reader, cls.session)
        cls.records = [json.loads(p.read_text()) for p in sorted(root.glob("*/r1/*.json"))]
        cls.target = cls.records[0]
        cls.expected = next(e for e in cls.entries if e["artifact_type"] == "evidence_item"
                            and e["artifact_id"] == cls.target["evidence_artifact_id"])

    def check(self, **changes):
        args = dict(record=self.target, entries=self.entries, artifacts=self.artifacts,
                    head=self.head, session=self.session, artifact_id=self.expected["artifact_id"],
                    okey=KEY, chain_key=CHAIN)
        args.update(changes)
        return receipts.verify_record(**args)

    def test_full_collection_readback(self):
        self.assertGreater(len(self.records), 1)
        self.assertEqual(len(self.records)*2, len(self.entries))
        for record in self.records:
            digest = self.check(record=record, artifact_id=record["evidence_artifact_id"])
            self.assertIn(digest, [e["chain_entry_hash"] for e in self.entries])

    def test_other_valid_receipts_from_same_session(self):
        for key in ("chain_receipt_b64", "evidence_receipt_b64"):
            other = self.records[1][key]
            self.assertTrue(fixture.ev.receipt_matches(base64.b64decode(other), self.session))
            with self.assertRaisesRegex(receipts.EvidenceMismatch, "receipt does not match"):
                self.check(record=dict(self.target, **{key: other}))

    def test_substituted_record(self):
        with self.assertRaises(receipts.EvidenceMismatch):
            self.check(record=self.records[1])

    def test_tampered_local_fields(self):
        for key in ("item", "output", "collection_method", "device", "evidence_receipt_b64",
                    "chain_receipt_b64", "signed_observation_b64", "observation"):
            with self.subTest(key=key), self.assertRaises(receipts.EvidenceMismatch):
                self.check(record=dict(self.target, **{key: "changed"}))

    def test_receipt_signature(self):
        raw = bytearray(base64.b64decode(self.target["evidence_receipt_b64"]))
        raw[24] ^= 1
        with self.assertRaisesRegex(receipts.EvidenceMismatch, "frame authentication"):
            self.check(record=dict(self.target, evidence_receipt_b64=base64.b64encode(raw).decode()))

    def test_missing_or_wrong_verification_material(self):
        for args in (dict(head=None), dict(head=dict(self.head, head_hmac="0"*64)),
                     dict(okey=None), dict(chain_key=None), dict(chain_key=b"x"*32),
                     dict(entries=self.entries[:-1]), dict(entries=self.entries[1:]),
                     dict(artifacts={})):
            with self.assertRaises(receipts.EvidenceMismatch):
                self.check(**args)


if __name__ == "__main__":
    unittest.main()
