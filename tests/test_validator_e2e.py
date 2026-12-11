#!/usr/bin/env python3
"""
End-to-end wire harness for the response validator.

Proves that api/validator and the C dispatcher (ONODE_ACTION_VALIDATE_TURN
in src/virp_onode.c) agree on byte layout over a real Unix socket. The
C unit tests and Python smoke tests pass independently; this harness
proves they pass together.

Run with: make test-validator-e2e

The daemon under test is build/policy_fixture_daemon: the production
daemon code with a MANDATORY owner policy, a durable policy journal and
the in-memory mock device. The installed production binary cannot be
launched here because it requires its policy and journal in root custody;
tests/policy_fixture_daemon.c states exactly what the fixture substitutes
(filesystem custody and device transport) and what it does not.

Scope is intentionally small: a real execute whose receipt is cited
(PASS), the same evidence cited for another device and a self-appended
note (BLOCK, with the reason codes), BLOCK on prose_hash, and WARN on
null evidence. Matrix-level coverage stays in tests/test_validator.c and
tests/test_validator_binding.c.
"""

import hashlib
import hmac
import json
import os
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)

from api.validator import (  # noqa: E402
    Decision, Violation, Verdict, Assertion, build_manifest, validate_turn,
    execute_with_receipt, attach_banner,
)


class _TrustingBridge:
    """Stands in for a verifying bridge so the signature-checked paths can
    be exercised. It verifies nothing and exists only in this test."""
    def verify_observation(self, raw):
        return True


class _FailingBridge:
    def verify_observation(self, raw):
        raise RuntimeError("verifier unavailable")


ONODE_BIN = os.environ.get(
    "VIRP_POLICY_FIXTURE",
    os.path.join(REPO_ROOT, "build", "policy_fixture_daemon"))
POLICY_SCHEMA = os.path.join(REPO_ROOT, "deploy", "policy-schema.sql")
VIRP_FRAME_VERSION = 0x02


def _send_framed(sock, obj):
    payload = json.dumps(obj).encode("utf-8")
    frame_len = 1 + len(payload)
    sock.sendall(struct.pack("!I", frame_len) + bytes([VIRP_FRAME_VERSION]) + payload)


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed prematurely")
        buf += chunk
    return buf


def _recv_framed(sock):
    length = struct.unpack("!I", _recv_exact(sock, 4))[0]
    return b"" if length == 0 else _recv_exact(sock, length)


class ValidatorE2E(unittest.TestCase):
    """Round-trip tests against the owner-policy fixture daemon."""

    proc: "subprocess.Popen | None" = None
    tmp: str = ""

    @classmethod
    def setUpClass(cls):
        if not os.path.exists(ONODE_BIN):
            # A missing harness is a failure, not a skip: this suite is
            # part of all-tests and must not go green by not running.
            raise RuntimeError(
                f"missing {ONODE_BIN}; run: make test-validator-e2e")

        cls.tmp = tempfile.mkdtemp(prefix="virp_test_e2e_")
        os.chmod(cls.tmp, 0o700)
        cls.sock_path = os.path.join(cls.tmp, "onode.sock")
        cls.chain_db  = os.path.join(cls.tmp, "chain.db")
        cls.journal   = os.path.join(cls.tmp, "policy.db")

        # stderr goes to a file: the daemon logs every request, and an
        # unread pipe would eventually block it.
        cls.log_path = os.path.join(cls.tmp, "daemon.log")
        cls.log = open(cls.log_path, "wb")
        cls.proc = subprocess.Popen(
            [ONODE_BIN, cls.tmp, POLICY_SCHEMA],
            stdout=subprocess.DEVNULL,
            stderr=cls.log,
        )

        # Poll until the socket is connectable. 5s is generous for a
        # local run — prod startup is normally <100ms.
        deadline = time.monotonic() + 5.0
        ready = False
        while time.monotonic() < deadline:
            if cls.proc.poll() is not None:
                with open(cls.log_path, "rb") as lf:
                    err = lf.read().decode("utf-8", errors="replace")
                raise RuntimeError(f"virp-onode died during startup:\n{err}")
            if os.path.exists(cls.sock_path):
                try:
                    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    probe.settimeout(0.5)
                    probe.connect(cls.sock_path)
                    probe.close()
                    ready = True
                    break
                except OSError:
                    pass
            time.sleep(0.05)
        if not ready:
            cls.proc.terminate()
            raise RuntimeError("virp-onode socket never became connectable")

        # Evidence is the gate_execution record of a real execute, and
        # the only way a socket client learns its hash is the receipt.
        cls.seed_session = "s-e2e"
        cls.receipt = execute_with_receipt("mock-1", "show version",
                                           socket_path=cls.sock_path)
        if not cls.receipt.recorded:
            raise RuntimeError(
                "execute on mock-1 wrote no gate_execution record "
                f"(first frame {len(cls.receipt.observation)}B)")
        cls.seed_hash = cls.receipt.artifact_hash

    @classmethod
    def tearDownClass(cls):
        if cls.proc is not None and cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cls.proc.kill()
                cls.proc.wait(timeout=2)
        if getattr(cls, "log", None) is not None:
            cls.log.close()
        if cls.tmp:
            shutil.rmtree(cls.tmp, ignore_errors=True)

    # -- Round trips --------------------------------------------------

    def test_pass_roundtrip(self):
        """A real execution, cited from its receipt → PASS."""
        self.assertEqual(self.receipt.session_id, "gate-enforce:mock-1")
        # The daemon bound the exact observation bytes this client holds.
        self.assertTrue(self.receipt.observation_bound)
        self.assertEqual(self.receipt.frame_sha256,
                         hashlib.sha256(self.receipt.observation).hexdigest())
        self.assertEqual(len(self.seed_hash), 64)
        prose = "mock-1 is running the expected software version."
        manifest = build_manifest(
            session_id=self.seed_session,
            prose=prose,
            tool_call_refs=[self.seed_hash],
            assertions=[
                Assertion(device="mock-1",
                          claim_type="state_read",
                          evidence_ref=self.seed_hash),
            ],
        )
        r = validate_turn(self.seed_session, prose, manifest,
                          socket_path=self.sock_path)
        self.assertEqual(r.decision, Decision.PASS,
                         f"expected PASS, got {r.decision.name} "
                         f"({r.turn_violation.name}, {r.per_assertion})")
        self.assertEqual(r.turn_violation, Violation.NONE)
        self.assertEqual(len(r.per_assertion), 1)
        self.assertEqual(r.per_assertion[0][0], Decision.PASS)
        self.assertGreaterEqual(r.chain_sequence, 1)
        self.assertEqual(len(r.chain_entry_hash), 64)
        self.assertEqual(r.verdict_version, 2)
        self.assertEqual(r.verdict, Verdict.EVIDENCE_BOUND)
        self.assertEqual((r.claims_checked, r.claims_bound), (1, 1))

        # No bridge: the daemon said evidence_bound, but nothing checked
        # that the daemon said it. It must not read as verified.
        self.assertFalse(r.verified)
        self.assertEqual(r.effective_verdict, Verdict.UNVERIFIED_RESPONSE)
        self.assertFalse(r.evidence_bound)
        self.assertIn("UNVERIFIED", attach_banner(prose, r))

        # A verifier that fails is the same as no verifier.
        r = validate_turn(self.seed_session, prose, manifest,
                          socket_path=self.sock_path, bridge=_FailingBridge())
        self.assertFalse(r.evidence_bound)
        self.assertIn("UNVERIFIED", attach_banner(prose, r))

        # Only a checked response of an evidence_bound verdict is clean.
        r = validate_turn(self.seed_session, prose, manifest,
                          socket_path=self.sock_path, bridge=_TrustingBridge())
        self.assertTrue(r.evidence_bound)
        self.assertEqual(attach_banner(prose, r), prose)

    def test_empty_assertions_are_unchecked_not_verified(self):
        """Review counterexample A: fabricated prose + correct hash +
        assertions=[] must not be presented as verified."""
        prose = "The core switch is healthy and BGP is established."
        manifest = build_manifest(session_id=self.seed_session, prose=prose,
                                  tool_call_refs=[], assertions=[])
        r = validate_turn(self.seed_session, prose, manifest,
                          socket_path=self.sock_path, bridge=_TrustingBridge())
        self.assertNotEqual(r.decision, Decision.PASS)
        self.assertEqual(r.decision, Decision.WARN)
        self.assertEqual(r.verdict, Verdict.NO_CLAIMS_CHECKED)
        self.assertEqual(r.turn_violation, Violation.NO_CLAIMS_CHECKED)
        self.assertEqual(r.claims_checked, 0)
        self.assertFalse(r.evidence_bound)
        out = attach_banner(prose, r)
        self.assertIn("UNCHECKED", out)
        self.assertIn(prose, out)      # labelled, not censored

    def test_read_cannot_back_a_change_claim(self):
        """A real, fresh read on the right device is the wrong KIND of
        evidence for a config_change."""
        prose = "mock-1's configuration was changed."
        manifest = build_manifest(
            session_id=self.seed_session, prose=prose,
            tool_call_refs=[self.seed_hash],
            assertions=[Assertion(device="mock-1",
                                  claim_type="config_change",
                                  evidence_ref=self.seed_hash)])
        r = validate_turn(self.seed_session, prose, manifest,
                          socket_path=self.sock_path, bridge=_TrustingBridge())
        self.assertEqual(r.decision, Decision.BLOCK)
        self.assertEqual(r.verdict, Verdict.UNSUPPORTED_CLAIMS)
        self.assertEqual(r.per_assertion[0][1],
                         Violation.EVIDENCE_KIND_MISMATCH)
        self.assertNotIn(prose, attach_banner(prose, r))

    def test_block_wrong_device(self):
        """mock-1's execution cited for a claim about r1 → BLOCK."""
        prose = "r1 is running the expected software version."
        manifest = build_manifest(
            session_id=self.seed_session,
            prose=prose,
            tool_call_refs=[self.seed_hash],
            assertions=[
                Assertion(device="r1",
                          claim_type="state_read",
                          evidence_ref=self.seed_hash),
            ],
        )
        r = validate_turn(self.seed_session, prose, manifest,
                          socket_path=self.sock_path)
        self.assertEqual(r.decision, Decision.BLOCK)
        self.assertEqual(r.per_assertion[0][1],
                         Violation.EVIDENCE_WRONG_DEVICE)
        self.assertIn("EVIDENCE_WRONG_DEVICE", r.banner())

    def test_agent_cannot_write_its_own_evidence(self):
        """Under owner policy an agent's chain_append is refused, and a
        hash it could not record is not evidence → BLOCK."""
        body = json.dumps({"note": "mock-1 running-config changed"})
        h = hashlib.sha256(body.encode("utf-8")).hexdigest()
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5.0)
        try:
            s.connect(self.sock_path)
            _send_framed(s, {
                "action":           "chain_append",
                "session_id":       self.seed_session,
                "artifact_type":    "evidence_item",
                "artifact_id":      "note-e2e",
                "artifact_hash":    h,
                "artifact_content": body,
            })
            resp = _recv_framed(s)
        finally:
            s.close()
        self.assertEqual(len(resp), 4,
                         "owner policy must refuse an agent chain_append")

        prose = "mock-1's configuration was changed."
        manifest = build_manifest(
            session_id=self.seed_session,
            prose=prose,
            tool_call_refs=[h],
            assertions=[
                Assertion(device="mock-1",
                          claim_type="config_change",
                          evidence_ref=h),
            ],
        )
        r = validate_turn(self.seed_session, prose, manifest,
                          socket_path=self.sock_path)
        self.assertEqual(r.decision, Decision.BLOCK)
        self.assertEqual(r.per_assertion[0][1],
                         Violation.EVIDENCE_NOT_IN_CHAIN)

    def test_unauthorized_command_is_refused_before_dispatch(self):
        """A command outside the owner policy's grant executes nothing and
        leaves nothing to cite."""
        rc = execute_with_receipt("mock-1", "show running-config",
                                  socket_path=self.sock_path)
        self.assertFalse(rc.recorded)
        self.assertIsNone(rc.artifact_hash)
        # The refusal is a signed ERROR observation, not a bare 4-byte
        # code (security review M9, issue #32): it says which policy
        # reason refused which command, and that nothing was dispatched.
        self.assertGreater(len(rc.observation), 60)
        self.assertEqual(rc.observation[0], 1)                 # v1 frame
        self.assertEqual(rc.observation[9], 0)                 # tier UNCLASSIFIED
        self.assertEqual(rc.observation[56], 15)               # VIRP_OBS_ERROR
        (length,) = struct.unpack_from("!H", rc.observation, 58)
        text = rc.observation[60:60 + length].decode()
        self.assertEqual(text, "ERROR: owner policy refused 'show running-config' on "
                               "'mock-1' (BLACK-13); nothing was dispatched")
        # Signed: the v1 HMAC under the daemon's O-Key covers bytes
        # [0:24] and [56:end].
        with open(os.path.join(self.tmp, "okey.bin"), "rb") as f:
            okey = f.read()
        self.assertEqual(len(okey), 32)
        mac = hmac.new(okey, rc.observation[:24] + rc.observation[56:], "sha256").digest()
        self.assertEqual(mac, rc.observation[24:56])
        # ...and it is on the chain, in the device's gate session, as a
        # rejection: durable evidence of the refusal, and not an execution.
        with sqlite3.connect("file:%s?mode=ro" % self.chain_db, uri=True) as db:
            rows = db.execute(
                "SELECT e.session_id, a.artifact_content FROM chain_entries e "
                "JOIN artifacts a ON a.artifact_hash = e.artifact_hash "
                "WHERE e.artifact_type = 'gate_rejection'").fetchall()
        mine = [json.loads(b) for s, b in rows
                if s == "gate-enforce:mock-1" and json.loads(b).get("refusal_stage") == "owner-policy"]
        self.assertEqual(len(mine), 1, rows)
        self.assertEqual(mine[0]["reason"], "BLACK-13")
        self.assertEqual(mine[0]["command"], "show running-config")
        self.assertIs(mine[0]["executed"], False)
        self.assertEqual(mine[0]["message"], text)

    def test_block_prose_hash_mismatch(self):
        """Declared prose_hash does not match SHA-256(prose) → BLOCK."""
        prose = "the real bytes"
        manifest = {
            "session_id":     self.seed_session,
            "prose_hash":     "0" * 64,  # deliberately wrong
            "tool_call_refs": [],
            "assertions":     [],
        }
        r = validate_turn(self.seed_session, prose, manifest,
                          socket_path=self.sock_path)
        self.assertEqual(r.decision, Decision.BLOCK)
        self.assertEqual(r.turn_violation, Violation.PROSE_HASH_MISMATCH)

    def test_warn_state_read_no_evidence(self):
        """state_read + explicit null evidence → WARN."""
        prose = "r1 looks healthy, broadly speaking."
        manifest = build_manifest(
            session_id=self.seed_session,
            prose=prose,
            tool_call_refs=[],
            assertions=[
                Assertion(device="r1",
                          claim_type="state_read",
                          evidence_ref=None),
            ],
        )
        r = validate_turn(self.seed_session, prose, manifest,
                          socket_path=self.sock_path)
        self.assertEqual(r.decision, Decision.WARN)
        self.assertEqual(r.turn_violation, Violation.NONE)
        self.assertEqual(r.per_assertion[0][0], Decision.WARN)
        self.assertEqual(r.per_assertion[0][1],
                         Violation.NO_EVIDENCE_STATE_READ)


if __name__ == "__main__":
    unittest.main(verbosity=2)
