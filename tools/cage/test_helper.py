import base64, hashlib, json, pathlib, struct, tempfile, time, unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from helper import decode, decode_receipt, bind_receipt, bind

class Contract(unittest.TestCase):
 def setUp(self):
  self.key=Ed25519PrivateKey.generate(); self.pub=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
  self.sid=bytes.fromhex('12'*16); self.command='show version'; self.now=time.time_ns()
 def frame(self, **kw):
  d=dict(version=3,channel=1,tier=1,reserved=0,node=256,timestamp=self.now,seq=1,sid=self.sid,device=55,command=hashlib.sha256(self.command.encode()).digest(),typ=7,scope=1,body=b'FRRouting')
  d.update(kw); p=b'VIRP-XO1'+struct.pack('!BBH',d['typ'],d['scope'],len(d['body']))+d['body']
  b=struct.pack('!BBBBQQQ16sQ32sI',*[d[x] for x in ['version','channel','tier','reserved','node','timestamp','seq','sid','device','command']],len(p))+p+b'\0'*32
  return b+self.key.sign(b)
 def check(self, b, **kw):
  args=dict(public_key=self.pub,session_id=self.sid,node_id=256,device_id=55,command=self.command,after_sequence=0,now_ns=self.now);args.update(kw);return decode(b,**args)
 def test_output(self):self.assertEqual(self.check(self.frame())['output'],'FRRouting')
 def test_refusal(self):self.assertEqual(self.check(self.frame(typ=15,tier=3,body=b'refused'))['subtype'],15)
 def test_unclassified_predispatch_refusal(self):
  r=self.check(self.frame(typ=15,tier=0,body=b"ERROR: multi-command / illegal separator rejected for 'SW-3850': pipe"))
  self.assertEqual(r['subtype'],15)
 def test_unclassified_owner_policy_refusal(self):
  # Security review M9 / issue #32: an owner-policy refusal is a signed
  # ERROR observation stamped UNCLASSIFIED (no classifier ever ran).
  r=self.check(self.frame(typ=15,tier=0,body=b"ERROR: owner policy refused 'show running-config' on 'SW-3850' (BLACK-13); nothing was dispatched"))
  self.assertEqual(r['subtype'],15)
  # The words must OPEN the payload: a device echoing them does not qualify.
  with self.assertRaises(ValueError):self.check(self.frame(typ=15,tier=0,body=b"x ERROR: owner policy refused 'a' on 'b' (BLACK-13)"))
  with self.assertRaises(ValueError):self.check(self.frame(typ=7,tier=0,body=b"ERROR: owner policy refused 'a' on 'b' (BLACK-13)"))
 def test_unclassified_success_or_unknown_error_refused(self):
  for typ,body in [(7,b'output'),(15,b'ERROR: unexpected'),(15,b'ERROR: outcome UNKNOWN failed')]:
   with self.subTest(typ=typ,body=body),self.assertRaises(ValueError):self.check(self.frame(typ=typ,tier=0,body=body))
 def test_bound_fields(self):
  for changes in [dict(version=1),dict(channel=2),dict(reserved=1),dict(node=1),dict(device=1),dict(sid=b'2'*16),dict(command=b'3'*32),dict(seq=0),dict(timestamp=self.now-121_000_000_000),dict(timestamp=self.now+121_000_000_000),dict(typ=6),dict(scope=2),dict(body=b'\xff')]:
   with self.subTest(changes=changes),self.assertRaises(ValueError):self.check(self.frame(**changes))
 def test_tampering(self):
  b=self.frame()
  for i in (0,28,88,len(b)-1):
   q=bytearray(b);q[i]^=1
   with self.assertRaises(ValueError):self.check(bytes(q))
 def test_wrong_key(self):
  with self.assertRaises(ValueError):self.check(self.frame(),public_key=b'0'*32)
 def test_lengths(self):
  b=self.frame()
  for x in (b'',b[:80],b[:-1],b+b'x'):
   with self.assertRaises(ValueError):self.check(x)
 def receipt(self, raw, seq=2, **obs):
  o=dict(bound=True,artifact_type='gate_frame',frame_sha256=hashlib.sha256(raw).hexdigest(),frame_len=len(raw),
         session_id='gate-enforce:dev',sequence=4,artifact_hash='b'*64,chain_entry_hash='c'*64);o.update(obs)
  doc=dict(recorded=True,artifact_type='gate_execution',session_id='gate-enforce:dev',sequence=3,
           artifact_hash='d'*64,chain_entry_hash='e'*64,observation=o)
  body=json.dumps(doc).encode()
  d=dict(version=3,channel=1,tier=1,reserved=0,node=256,timestamp=self.now,seq=seq,sid=self.sid,device=55,command=hashlib.sha256(self.command.encode()).digest())
  p=b'VIRP-XR1'+body
  b=struct.pack('!BBBBQQQ16sQ32sI',*[d[x] for x in ['version','channel','tier','reserved','node','timestamp','seq','sid','device','command']],len(p))+p+b'\0'*32
  return b+self.key.sign(b)
 def rcheck(self, b, **kw):
  args=dict(public_key=self.pub,session_id=self.sid,node_id=256,device_id=55,command=self.command,after_sequence=1,now_ns=self.now);args.update(kw);return decode_receipt(b,**args)
 def test_receipt_binds_exact_frame(self):
  raw=self.frame();doc=self.rcheck(self.receipt(raw))
  entry,execution=bind_receipt(raw,doc)
  self.assertEqual(entry['artifact_type'],'gate_frame');self.assertEqual(entry['frame_sha256'],hashlib.sha256(raw).hexdigest())
  self.assertEqual(execution['artifact_type'],'gate_execution');self.assertEqual(execution['chain_entry_hash'],'e'*64)
 def test_receipt_for_a_different_frame_is_refused(self):
  raw=self.frame();other=self.frame(body=b'something else')
  with self.assertRaisesRegex(ValueError,'receipt_binds_different_frame'):bind_receipt(other,self.rcheck(self.receipt(raw)))
  with self.assertRaisesRegex(ValueError,'receipt_binds_different_frame'):bind_receipt(raw,self.rcheck(self.receipt(raw,frame_len=len(raw)+1)))
 def test_unbound_or_malformed_receipt_is_refused(self):
  raw=self.frame()
  with self.assertRaisesRegex(ValueError,'observation_not_bound_by_daemon'):bind_receipt(raw,self.rcheck(self.receipt(raw,bound=False)))
  for bad in (dict(artifact_type='observation'),dict(session_id='turn-1'),dict(sequence=-1),dict(sequence='4'),dict(chain_entry_hash='zz'),dict(artifact_hash='b'*63)):
   with self.subTest(bad=bad),self.assertRaisesRegex(ValueError,'invalid_receipt_entry'):bind_receipt(raw,self.rcheck(self.receipt(raw,**bad)))
 def test_receipt_must_authenticate_and_be_bound_like_the_observation(self):
  raw=self.frame();r=self.receipt(raw)
  q=bytearray(r);q[100]^=1
  with self.assertRaises(ValueError):self.rcheck(bytes(q))
  with self.assertRaises(ValueError):self.rcheck(r,public_key=b'0'*32)
  for kw in (dict(session_id=b'2'*16),dict(node_id=1),dict(device_id=1),dict(command='show clock')):
   with self.subTest(kw=kw),self.assertRaises(ValueError):self.rcheck(r,**kw)
  # A receipt must FOLLOW its observation in the session.
  with self.assertRaisesRegex(ValueError,'sequence_reused'):self.rcheck(self.receipt(raw,seq=1))
  # An observation frame is not a receipt, and a receipt is not an observation.
  with self.assertRaisesRegex(ValueError,'not_an_execution_receipt'):self.rcheck(self.frame(seq=2))
  with self.assertRaises(ValueError):self.check(r)
 def test_maximum_signed_frame_decode(self):
  frame=self.frame(body=b'x'*(65536-196))
  self.assertEqual(len(frame),65536)
  self.assertEqual(len(self.check(frame)['output']),65536-196)
  with self.assertRaisesRegex(ValueError,'oversized_v3_frame'):
   self.check(self.frame(body=b'x'*(65537-196)))
class Binding(unittest.TestCase):
 def test_bind_failure_stops_before_execute(self):
  class T:
   def __init__(self):self.calls=[]
   def management(self,r):
    self.calls.append(r)
    if r['action']=='session_hello':return dict(client_nonce=r['client_nonce'],session_id='11'*16,server_nonce='22'*8)
    return {'active':False,'status':'refused'}
  t=T()
  with self.assertRaises(ValueError):bind(t,'test')
  self.assertEqual([r['action'] for r in t.calls],['session_hello','session_bind'])
 def test_wrong_nonce_no_bind(self):
  class T:
   def management(self,r):
    assert r['action']=='session_hello'
    return {'client_nonce':'wrong'}
  with self.assertRaises(ValueError):bind(T(),'test')

if __name__=='__main__':unittest.main()

class ExecuteContract(unittest.TestCase):
 def test_bind_failure_never_dispatches(self):
  from helper import execute_observed
  class T:
   def management(self,r):raise ValueError('bind refused')
   def raw(self,r):raise AssertionError('execute dispatched')
  with tempfile.TemporaryDirectory() as td, self.assertRaises(ValueError):
   execute_observed(T(), {'command':'show version'}, public_key=b'0'*32,
                    node_id=1, device_id=1, path=pathlib.Path(td)/'f', chain_session='s',artifact_id='i')
