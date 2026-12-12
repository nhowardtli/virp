#!/usr/bin/env python3
"""Acceptance workflow for the ONE supported infrastructure transaction.

  authenticated caller -> owner policy -> independent approval ->
  execution (once) -> authenticated observation -> durable evidence ->
  verification -> restoration -> independent export verification

Run via: make CISCO=1 test-acceptance-workflow

WHAT THIS IS. The daemon is tests/port_native_fixture.c: the production
daemon code (socket dispatcher, owner-policy admission and journal, gate,
approvals, chain, v3 signing, receipts) with a MANDATORY owner policy. The
consumer side is the real Cage code in tools/cage. Evidence is exported and
re-verified with the node's PUBLIC key only, by the in-tree offline
verifier (`virp chain verify --db ... --pubkey ...`).

WHAT IS SIMULATED, and therefore NOT claimed:
  - the device: an in-memory switch port. No network is contacted. Nothing
    here qualifies a real Cisco device, its CLI output formats or SSH.
  - filesystem custody of the owner policy and journal: the policy is
    attached through the embedder API (virp_policy_parse). Production
    loads it with virp_policy_load, which requires root custody.
  - a second peer identity: the agent is the daemon's own uid, and the
    trusted event collector's identity is simulated by the fixture. This
    host cannot provide distinct unprivileged uids. "Unauthorized caller"
    is therefore asserted in-process in tests/test_policy_daemon.c, not
    over this socket.
  - the approver: a disposable test key standing in for the owner's.
"""
import hashlib, json, os, pathlib, re, shutil, sqlite3, struct, subprocess, sys, unittest

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / 'tools/cage'))

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import test_port_native_pipeline as pipeline
from helper import execute_observed

VIRP_TOOL = pathlib.Path(os.environ.get('VIRP_TOOL', str(REPO / 'build/virp-tool')))
EXPORTER = REPO / 'tools/bundle/virp_export_bundle.py'
FORWARD = 'interface Ethernet0/1 switchport mode access'
UNDO = 'interface Ethernet0/1 no switchport mode'
CONFIG = 'show running-config interface Ethernet0/1'
STEPS = ['port_prepare_mode_access', 'port_authorize', 'port_preflight',
         'port_apply', 'port_verify', 'port_restore', 'port_verify_restored']


class Acceptance(pipeline.NativePipeline):
    # -- helpers ---------------------------------------------------------
    def device(self):
        return json.loads((self.root / 'device-state.json').read_text())

    def journal(self, where='1=1', args=()):
        with sqlite3.connect('file:%s?mode=ro' % (self.root / 'policy.db'), uri=True) as db:
            # Resources are compared case-insensitively by the policy and
            # are journalled as classified; normalise for comparison here.
            return [(o, r.lower(), s, u) for o, r, s, u in db.execute(
                'SELECT operation,resource,state,uid FROM policy_attempts WHERE '
                + where + ' ORDER BY id', args)]

    def port_modes(self):
        """(operation, outcome, port_mode) for the port's config reads and
        forward changes, as the owner's journal recorded them."""
        with sqlite3.connect('file:%s?mode=ro' % (self.root / 'policy.db'), uri=True) as db:
            return list(db.execute(
                "SELECT operation,outcome,port_mode FROM policy_attempts WHERE "
                "operation IN ('port.config.read','port.access') ORDER BY id"))

    def refused(self, request):
        """The daemon's code for a request refused outright (no frame)."""
        with self.assertRaises(ValueError) as caught:
            self.transport.raw(request)
        match = re.fullmatch(r'daemon_error:(-?\d+)', str(caught.exception))
        self.assertIsNotNone(match, caught.exception)
        return int(match[1])

    def observe(self, name, command, proposal_id=None, device='kestrel-ios', device_id=None):
        accept = self.root / 'accept'
        accept.mkdir(mode=0o700, exist_ok=True)
        request = {'action': 'execute', 'device': device, 'command': command}
        if proposal_id:
            request['proposal_id'] = proposal_id
        if device_id is None:
            device_id = int.from_bytes(hashlib.sha256(device.encode()).digest()[:8], 'big')
        return execute_observed(self.transport, request, public_key=self.producer,
                                node_id=260, device_id=device_id, path=accept / name,
                                chain_session='acceptance', artifact_id=name)

    def export(self, name):
        """A point-in-time copy of the chain, as an auditor would receive it."""
        out = self.root / name
        with sqlite3.connect(self.root / 'chain.db') as src, sqlite3.connect(out) as dst:
            src.backup(dst)
        return out

    def verify_export(self, db):
        """Public key only. No daemon, no socket, no secret."""
        self.assertTrue(VIRP_TOOL.is_file(), 'build/virp-tool must be built; this is not a skipped check')
        return subprocess.run([str(VIRP_TOOL), 'chain', 'verify', '--db', str(db),
                               '--pubkey', str(self.root / 'sign.pub')],
                              capture_output=True, text=True, timeout=120)

    # -- the workflow ----------------------------------------------------
    def test_supported_workflow_end_to_end(self):
        uid = os.getuid()
        self.assertEqual(self.device(), {'access': False, 'writes': 0})

        # 1-9. Permitted caller; approved read; prerequisite reads; scoped
        # change under independent approval, executed once; fresh evidence
        # of the result; restoration of the approved baseline; verification.
        with self.scope.locked():
            result, runner, transcript = self.model_fixture(STEPS)
        self.assertTrue(result['ok'], result)
        tid = result['result']['transaction_id']
        self.assertEqual(self.tx.status(tid)['state'], 'restored')
        self.assertEqual(self.device(), {'access': False, 'writes': 2})   # one change, one restore

        # The owner-policy journal agrees, independently of the consumer:
        # exactly one forward change and one restoration, both settled.
        self.assertEqual(self.journal("operation IN ('port.access','port.access.undo')"),
                         [('port.access', 'port:ethernet0/1', 'done', uid),
                          ('port.access.undo', 'port:ethernet0/1', 'done', uid)])
        self.assertEqual(self.journal("state NOT IN ('done')"), [])       # nothing left unresolved

        # 6. Every observation the consumer holds is a frame the DAEMON bound.
        frames = sorted((self.root / 'records').glob('*.v3.frame'))
        self.assertGreaterEqual(len(frames), 20)

        # 10. Export, and verify with the public key alone.
        export = self.export('export.db')
        verdict = self.verify_export(export)
        self.assertEqual(verdict.returncode, 0, verdict.stdout + verdict.stderr)
        sessions = [l for l in verdict.stdout.splitlines() if ' VALID ' in l]
        self.assertTrue(any(l.startswith('gate-enforce:kestrel-ios@') for l in sessions), verdict.stdout)
        self.assertTrue(any(l.startswith('approval:kestrel-ios@') for l in sessions), verdict.stdout)
        self.assertTrue(all('ed25519' in l for l in sessions), verdict.stdout)
        self.assertIn('broken=0 unclean=0', verdict.stdout)

        public = Ed25519PublicKey.from_public_bytes(self.producer)
        with sqlite3.connect('file:%s?mode=ro' % export, uri=True) as db:
            bound = 0
            for path in frames:
                raw = path.read_bytes()
                public.verify(raw[-64:], raw[:-64])                       # the frame itself
                digest = hashlib.sha256(raw).hexdigest()
                rows = db.execute(
                    "SELECT e.session_id, a.artifact_content, e.artifact_hash FROM chain_entries e "
                    "JOIN artifacts a ON a.artifact_id=e.artifact_id AND a.artifact_hash=e.artifact_hash "
                    "WHERE e.artifact_type='gate_frame' AND e.artifact_id=?",
                    ('gateframe-' + digest[:32],)).fetchall()
                self.assertEqual(len(rows), 1, path.name)                 # bound exactly once
                session, body, commitment = rows[0]
                self.assertTrue(session.startswith('gate-enforce:kestrel-ios'))
                self.assertEqual(hashlib.sha256(body.encode()).hexdigest(), commitment)
                doc = json.loads(body)
                self.assertEqual((doc['frame_sha256'], doc['frame_len'], doc['uid']),
                                 (digest, len(raw), uid))
                bound += 1
            self.assertEqual(bound, len(frames))
            # No agent-minted evidence anywhere: every record of an
            # execution or an observation is a daemon-reserved type.
            types = {r[0] for r in db.execute('SELECT DISTINCT artifact_type FROM chain_entries')}
            self.assertNotIn('observation', types)
            self.assertTrue({'gate_frame', 'gate_intent', 'approval', 'proposal', 'outcome'} <= types, types)

        # The Docket bundle export runs on the same copy (format only; its
        # verifier lives in a separate repository and is not run here).
        bundle = self.root / 'bundle'
        made = subprocess.run([sys.executable, str(EXPORTER), '--db', str(export), '--out', str(bundle)],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(made.returncode, 0, made.stdout + made.stderr)
        self.assertTrue(any(bundle.iterdir()))

        # Tampered evidence is detected by the same public-key check.
        for label, sql in (('artifact body', "UPDATE artifacts SET artifact_content=replace(artifact_content,'kestrel-ios','kestrel-xyz') "
                                             "WHERE artifact_id LIKE 'gateframe-%'"),
                           ('entry field', "UPDATE chain_entries SET timestamp_ns=timestamp_ns+1 WHERE artifact_type='gate_frame'"),
                           ('signature', "UPDATE chain_entries SET chain_sig=NULL WHERE artifact_type='outcome'"),
                           ('truncation', "DELETE FROM chain_entries WHERE sequence=(SELECT MAX(sequence) FROM chain_entries "
                                          "WHERE session_id LIKE 'gate-enforce:%') AND session_id LIKE 'gate-enforce:%'")):
            with self.subTest(tamper=label):
                bad = self.root / ('tampered-%s.db' % label.replace(' ', '-'))
                shutil.copy(export, bad)
                with sqlite3.connect(bad) as db:
                    changed = db.execute(sql).rowcount
                    db.commit()
                self.assertGreater(changed, 0)
                self.assertNotEqual(self.verify_export(bad).returncode, 0)
        tampered = bytearray(frames[0].read_bytes())
        tampered[100] ^= 1
        with self.assertRaises(InvalidSignature):
            public.verify(bytes(tampered[-64:]), bytes(tampered[:-64]))

        print('ACCEPTANCE (simulated device): approved change applied once, verified, restored and '
              'verified; %d frames daemon-bound; export verified with the public key only; '
              '4 tamper cases detected' % len(frames))

    def test_refusals_under_owner_policy(self):
        forbidden = -50  # VIRP_ERR_ACTION_FORBIDDEN
        before = self.device()

        # EXECUTE refusals by the owner policy (security review M9, issue
        # #32). Each is answered with a SIGNED ERROR observation — verified
        # here with the public key, bound to this session, device and
        # command — that names the policy reason, and each leaves a
        # gate_rejection on the chain. None reaches the device or reserves
        # anything in the journal.
        policy_refusals = {
            'protected resource':    ('kestrel-ios', 'interface Ethernet0/2 switchport mode access', 'BLACK-04'),
            'protected restoration': ('kestrel-ios', 'interface Ethernet0/2 no switchport mode', 'BLACK-04'),
            'ungranted resource':    ('kestrel-ios', 'show interfaces Ethernet0/3 switchport', 'BLACK-13'),
            'wrong device':          ('some-other-switch', 'show vlan brief', 'BLACK-13'),
            'unsupported: whole config': ('kestrel-ios', 'show running-config', 'BLACK-13'),
            'unsupported: trunk':    ('kestrel-ios', 'interface Ethernet0/1 switchport mode trunk', 'BLACK-13'),
            'unsupported: pipe':     ('kestrel-ios', 'show vlan brief | include 10', 'BLACK-13'),
            # The fixture policy protects the host, which covers every disruptive operation.
            'disruptive: reload':    ('kestrel-ios', 'reload', 'BLACK-04'),
            'ungranted operation':   ('kestrel-ios', 'show version', 'BLACK-13'),
        }
        for n, (label, (device, command, reason)) in enumerate(policy_refusals.items()):
            with self.subTest(case=label):
                known = device == 'kestrel-ios'
                expected = ("ERROR: owner policy refused '%s' on '%s' (%s%s); nothing was dispatched"
                            % (command, device, reason,
                               '' if known else ', device not served by this node'))
                if not known:
                    # A device this node does not serve has no gate session
                    # to bind a frame in, so the daemon issues NO receipt
                    # (-53, evidence unavailable) and the helper, by design,
                    # will not call the attempt complete. The signed refusal
                    # itself was authenticated and saved before that.
                    with self.assertRaisesRegex(ValueError, r'^daemon_error_receipt:-53$'):
                        self.observe('refused-%d' % n, command, device=device, device_id=0)
                    saved = (self.root / 'accept' / ('refused-%d' % n)).read_bytes()
                    self.assertIn(expected.encode(), saved)
                    continue
                _, result = self.observe('refused-%d' % n, command)
                self.assertEqual(result['subtype'], 15)
                self.assertTrue(result['public_signature_verified'])
                self.assertEqual(result['output'], expected)
                self.assertIsNone(result['execution_entry'])
                self.assertFalse(result['recovery_required'])   # a known pre-dispatch refusal
        # A request with no session cannot be answered with a v3 frame at
        # all, and is turned away before the policy is consulted.
        self.assertEqual(self.refused({'action': 'execute', 'device': 'kestrel-ios',
                                       'command': 'show running-config'}), -30)
        with sqlite3.connect('file:%s?mode=ro' % (self.root / 'chain.db'), uri=True) as db:
            recorded = [json.loads(body) for (body,) in db.execute(
                "SELECT a.artifact_content FROM chain_entries e JOIN artifacts a "
                "ON a.artifact_hash=e.artifact_hash WHERE e.artifact_type='gate_rejection' ORDER BY e.id")]
        recorded = [r for r in recorded if r.get('refusal_stage') == 'owner-policy']
        self.assertEqual([(r['device'], r['command'], r['reason'], r['executed']) for r in recorded],
                         [(d, c, w, False) for d, c, w in policy_refusals.values()])

        cases = {
            'agent mints observation': {'action': 'chain_append', 'session_id': 's', 'artifact_type': 'observation',
                                        'artifact_id': 'x', 'artifact_hash': 'a' * 64, 'artifact_content': 'x'},
            'agent appends evidence': {'action': 'chain_append', 'session_id': 's', 'artifact_type': 'evidence_item',
                                       'artifact_id': 'x', 'artifact_hash': hashlib.sha256(b'{}').hexdigest(), 'artifact_content': '{}'},
            'agent signs':           {'action': 'sign_outcome', 'command': 'a' * 64},
            'agent stops daemon':    {'action': 'shutdown'},
        }
        for label, request in cases.items():
            with self.subTest(case=label):
                self.assertEqual(self.refused(request), forbidden)
        self.assertEqual(self.device(), before)
        self.assertEqual(self.journal(), [])          # nothing was even reserved
        self.assertIsNone(self.proc.poll())           # and the daemon is still up

        # The trusted collector's role is narrow too: evidence items only.
        for bad_type in ('observation', 'gate_frame', 'gate_execution', 'outcome', 'approval'):
            with self.subTest(collector_type=bad_type), self.assertRaisesRegex(ValueError, 'daemon_error:-50'):
                self.collector.raw({'action': 'chain_append', 'session_id': 's', 'artifact_type': bad_type,
                                    'artifact_id': 'x', 'artifact_hash': hashlib.sha256(b'{}').hexdigest(),
                                    'artifact_content': '{}'})
        with self.assertRaisesRegex(ValueError, 'daemon_error:-50'):
            self.collector.raw({'action': 'execute', 'device': 'kestrel-ios', 'command': 'show vlan brief'})

        print('ACCEPTANCE (simulated device): 9 execute requests refused by owner policy with a signed ERROR '
              'observation and a chain record; 4 other agent requests and 6 collector requests refused; '
              'device and journal untouched')

    def approve(self, command):
        """Independent approval for `command`: propose, challenge, sign, submit."""
        _, blocked = self.observe('propose-' + hashlib.sha256(command.encode()).hexdigest()[:8]
                                  + '-%d' % len(list((self.root / 'accept').glob('*')) if (self.root / 'accept').exists() else []),
                                  command)
        self.assertEqual(blocked['subtype'], 15)
        self.assertTrue(blocked['output'].startswith('ERROR: tier gate blocked '), blocked['output'])
        ids = re.findall(r'\bproposal_id=([a-f0-9]{32})\b', blocked['output'])
        self.assertEqual(len(ids), 1)
        challenge = self.transport.management({'action': 'approval_challenge', 'proposal_id': ids[0]})
        signature = self.key.sign(bytes.fromhex(challenge['canonical']))
        reply = self.transport.management({'action': 'approval_submit', 'proposal_id': ids[0],
                                           'key_id': hashlib.sha256(self.pub).hexdigest()[:32],
                                           'signature': signature.hex()})
        self.assertEqual(reply.get('proposal_id'), ids[0])
        return ids[0]

    def test_restoration_is_not_standing_mutation_authority(self):
        """Even WITH a genuine approval, a restoration is refused unless the
        journal shows this principal's own outstanding change to restore."""
        pid = self.approve(UNDO)
        _, result = self.observe('undo-without-forward', UNDO, proposal_id=pid)
        self.assertEqual(result['subtype'], 15)                       # a signed refusal
        self.assertIsNone(result['execution_entry'])
        self.assertEqual(self.device(), {'access': False, 'writes': 0})
        self.assertEqual(self.journal(), [])                          # refused at reservation

        # Presenting the same approval again changes nothing: the refusal
        # came before the approval was consumed, and it is refused again.
        try:
            _, again = self.observe('undo-second-try', UNDO, proposal_id=pid)
            self.assertEqual(again['subtype'], 15)
        except ValueError:
            pass                                                      # refused outright: equally fine
        self.assertEqual(self.device()['writes'], 0)
        self.assertEqual(self.journal(), [])

        # After a real, approved change the same restoration is admitted once.
        # The principal's approved config read comes first: it is what puts
        # the port's prior mode on record for the change that follows.
        _, before = self.observe('config-before', CONFIG, proposal_id=self.approve(CONFIG))
        self.assertEqual(before['subtype'], 7, before['output'])
        self.assertEqual(self.port_modes(), [('port.config.read', 'accepted', 'default')])
        _, applied = self.observe('forward', FORWARD, proposal_id=self.approve(FORWARD))
        self.assertEqual(applied['subtype'], 7, applied['output'])
        self.assertEqual(self.device(), {'access': True, 'writes': 1})
        self.assertEqual(self.port_modes()[-1], ('port.access', 'accepted', 'default'))
        _, restored = self.observe('undo', UNDO, proposal_id=self.approve(UNDO))
        self.assertEqual(restored['subtype'], 7, restored['output'])
        self.assertEqual(self.device(), {'access': False, 'writes': 2})
        _, third = self.observe('undo-again', UNDO, proposal_id=self.approve(UNDO))
        self.assertEqual(third['subtype'], 15)
        self.assertEqual(self.device()['writes'], 2)

        # A consumed approval cannot be replayed to execute a second time.
        # (A fresh read first: the earlier one predates the last transaction
        # and no longer says where the port is.)
        self.observe('config-before-2', CONFIG, proposal_id=self.approve(CONFIG))
        used = self.approve(FORWARD)
        _, once = self.observe('forward-2', FORWARD, proposal_id=used)
        self.assertEqual(once['subtype'], 7)
        self.assertEqual(self.device()['writes'], 3)
        try:
            _, replay = self.observe('forward-2-replay', FORWARD, proposal_id=used)
            self.assertEqual(replay['subtype'], 15)
        except ValueError as e:
            self.assertRegex(str(e), 'daemon_error:-37')              # VIRP_ERR_APPROVAL_REUSED
        self.assertEqual(self.device()['writes'], 3)
        _, back = self.observe('undo-2', UNDO, proposal_id=self.approve(UNDO))
        self.assertEqual(back['subtype'], 7)
        self.assertEqual(self.device(), {'access': False, 'writes': 4})

        # An altered approval signature is not an approval.
        _, blocked = self.observe('propose-altered', FORWARD)
        pid = re.findall(r'\bproposal_id=([a-f0-9]{32})\b', blocked['output'])[0]
        challenge = self.transport.management({'action': 'approval_challenge', 'proposal_id': pid})
        signature = bytearray(self.key.sign(bytes.fromhex(challenge['canonical'])))
        signature[0] ^= 1
        with self.assertRaises(ValueError):
            self.transport.management({'action': 'approval_submit', 'proposal_id': pid,
                                       'key_id': hashlib.sha256(self.pub).hexdigest()[:32],
                                       'signature': bytes(signature).hex()})
        # ...and without one, the proposal cannot be applied.
        _, unapproved = self.observe('apply-unapproved', FORWARD, proposal_id=pid)
        self.assertEqual(unapproved['subtype'], 15)
        self.assertEqual(self.device()['writes'], 4)

        print('ACCEPTANCE (simulated device): restoration refused without an outstanding change, admitted '
              'exactly once after one; replayed, altered and missing approvals refused')

    def test_change_needs_the_recorded_prior_state(self):
        """A change whose prior port state was never read is refused — even
        with a genuine approval — because it could not be put back. The
        approval is not consumed and the port is untouched."""
        pid = self.approve(FORWARD)
        _, refused = self.observe('forward-unread', FORWARD, proposal_id=pid)
        self.assertEqual(refused['subtype'], 15)
        self.assertIsNone(refused['execution_entry'])
        self.assertEqual(self.device(), {'access': False, 'writes': 0})
        self.assertEqual(self.port_modes(), [])                       # refused at reservation

        # With the port read (approved), the SAME approval now applies the
        # change: the refusal above did not spend it.
        _, before = self.observe('config-before', CONFIG, proposal_id=self.approve(CONFIG))
        self.assertEqual(before['subtype'], 7, before['output'])
        _, applied = self.observe('forward-read', FORWARD, proposal_id=pid)
        self.assertEqual(applied['subtype'], 7, applied['output'])
        self.assertEqual(self.device(), {'access': True, 'writes': 1})
        self.assertEqual(self.port_modes()[-1], ('port.access', 'accepted', 'default'))

        # One outstanding change per port: a second is refused until the
        # first is restored.
        self.observe('config-after', CONFIG, proposal_id=self.approve(CONFIG))
        _, second = self.observe('forward-again', FORWARD, proposal_id=self.approve(FORWARD))
        self.assertEqual(second['subtype'], 15)
        self.assertEqual(self.device(), {'access': True, 'writes': 1})
        _, restored = self.observe('undo', UNDO, proposal_id=self.approve(UNDO))
        self.assertEqual(restored['subtype'], 7, restored['output'])
        self.assertEqual(self.device(), {'access': False, 'writes': 2})

if __name__ == '__main__':
    unittest.main(defaultTest='Acceptance')
