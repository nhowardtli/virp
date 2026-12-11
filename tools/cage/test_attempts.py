"""Failure/restart contract: never redispatch an ambiguous observation attempt."""
import hashlib,json,pathlib,struct,tempfile,unittest
from contextlib import ExitStack
from unittest.mock import patch
from helper import execute_observed

class Transport:
 def __init__(self,fail=None):self.calls=[];self.fail=fail
 def management(self,q):
  a=q['action'];self.calls.append(a)
  if a=='session_hello':return {'client_nonce':q['client_nonce'],'session_id':'11'*16,'server_nonce':'22'*8}
  if a=='session_bind':return {'active':True,'status':'bound'}
  if a=='session_close' and self.fail=='close':raise OSError('close failed')
  if a=='chain_append':raise AssertionError('the helper must never chain_append')
  return {}
 def frames(self,q,count):
  self.calls.append('execute');self.requests=getattr(self,'requests',[])+[q]
  if self.fail=='execute':raise TimeoutError('reply lost')
  if self.fail=='no_receipt':return [b'raw-frame']
  if self.fail=='receipt_error':return [b'raw-frame',struct.pack('!i',-53)]
  return [b'raw-frame',b'receipt-frame']

ENTRY={'session_id':'gate-enforce:test','sequence':1,'artifact_type':'gate_frame','artifact_hash':'a'*64,'chain_entry_hash':'b'*64,'frame_sha256':hashlib.sha256(b'raw-frame').hexdigest()}

class Attempts(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name)
 def call(self,t,name='one',**kw):
  return execute_observed(t,{'action':'execute','device':'test','command':'show version'},public_key=b'0'*32,node_id=1,device_id=1,path=self.root/name,chain_session='test',artifact_id=name,**kw)
 def decoded(self,receipt=None,bind=None):
  # Frame, receipt and binding verification are exercised for real in
  # test_helper.py; here they are stubbed so the attempt/restart contract
  # can be driven through every outcome.
  stack=ExitStack()
  stack.enter_context(patch('helper.decode',return_value={'version':3,'subtype':7,'output':'observed','sequence':1}))
  stack.enter_context(patch('helper.decode_receipt',**(receipt or {'return_value':{'recorded':False,'observation':{}}})))
  stack.enter_context(patch('helper.bind_receipt',**(bind or {'return_value':(dict(ENTRY),None)})))
  return stack
 def test_existing_frame_prevents_dispatch(self):
  (self.root/'one').write_bytes(b'prior');t=Transport()
  with self.decoded(),self.assertRaises((ValueError,FileExistsError)):self.call(t)
  self.assertEqual(t.calls,[])
 def test_ambiguous_timeout_prevents_same_attempt_after_restart(self):
  with self.assertRaises(TimeoutError):self.call(Transport('execute'))
  t=Transport()
  with self.decoded(),self.assertRaises((ValueError,FileExistsError)):self.call(t)
  self.assertEqual(t.calls,[])
 def test_completed_attempt_cannot_dispatch_twice(self):
  with self.decoded():self.call(Transport())
  t=Transport()
  with self.decoded(),self.assertRaises((ValueError,FileExistsError)):self.call(t)
  self.assertEqual(t.calls,[])
 def test_pending_scope_blocks_new_request(self):
  with self.assertRaises(TimeoutError):self.call(Transport('execute'),recovery_dir=self.root/'recovery')
  t=Transport()
  with self.assertRaises(ValueError):self.call(t,'two',recovery_dir=self.root/'recovery')
  self.assertEqual(t.calls,[])
 def test_success_releases_scope(self):
  with self.decoded():
   self.call(Transport(),recovery_dir=self.root/'recovery');self.call(Transport(),'two',recovery_dir=self.root/'recovery')
  self.assertFalse((self.root/'recovery/pending.json').exists())
 def test_invalid_frame_preserved_without_chain_claim(self):
  t=Transport()
  with self.assertRaises(ValueError):self.call(t)
  self.assertEqual((self.root/'one.unverified.frame').read_bytes(),b'raw-frame')
  self.assertNotIn('chain_append',t.calls)
 def test_close_failure_keeps_verified_frame_and_pending(self):
  with self.decoded(),self.assertRaises(OSError):self.call(Transport('close'),recovery_dir=self.root/'recovery')
  self.assertEqual((self.root/'one').read_bytes(),b'raw-frame')
  self.assertTrue((self.root/'recovery/pending.json').exists())
 def test_request_asks_the_daemon_for_a_receipt(self):
  t=Transport()
  with self.decoded():_,result=self.call(t)
  self.assertIs(t.requests[0]['evidence_receipt'],True);self.assertEqual(t.requests[0]['obs_version'],3)
  self.assertEqual(result['chain_entry'],ENTRY);self.assertNotIn('chain_append',t.calls)
 def test_missing_receipt_is_not_completion_and_never_retried(self):
  # An older daemon, or a lost second frame: the operation may have run.
  for fail,pattern in (('no_receipt','execution_receipt_missing'),('receipt_error','daemon_error_receipt')):
   with self.subTest(fail=fail):
    t=Transport(fail);name='m-'+fail
    with self.decoded(),self.assertRaisesRegex(ValueError,pattern):self.call(t,name,recovery_dir=self.root/('rec-'+fail))
    self.assertEqual(t.calls.count('execute'),1)
    self.assertEqual((self.root/name).read_bytes(),b'raw-frame')          # evidence preserved
    self.assertTrue((self.root/('rec-'+fail)/'pending.json').exists())    # unresolved
    again=Transport()
    with self.decoded(),self.assertRaises(ValueError):self.call(again,'n-'+fail,recovery_dir=self.root/('rec-'+fail))
    self.assertEqual(again.calls,[])                                       # no re-execution
 def test_unauthentic_or_mismatched_receipt_is_not_completion(self):
  cases=((dict(receipt={'side_effect':ValueError('invalid_public_signature')}),'invalid_public_signature'),
         (dict(bind={'side_effect':ValueError('receipt_binds_different_frame')}),'receipt_binds_different_frame'),
         (dict(bind={'side_effect':ValueError('observation_not_bound_by_daemon')}),'observation_not_bound_by_daemon'))
  for i,(kw,pattern) in enumerate(cases):
   with self.subTest(pattern=pattern):
    t=Transport();rec=self.root/('r%d'%i)
    with self.decoded(**kw),self.assertRaisesRegex(ValueError,pattern):self.call(t,'c%d'%i,recovery_dir=rec)
    self.assertEqual(t.calls.count('execute'),1)
    self.assertEqual((self.root/('c%d'%i)).read_bytes(),b'raw-frame')
    self.assertTrue((rec/'pending.json').exists())
 def test_close_failure_does_not_replace_original_error(self):
  t=Transport('close')
  with patch('helper.decode',side_effect=ValueError('bad signature')),self.assertRaisesRegex(ValueError,'bad signature'):self.call(t)

class SignedFailures(unittest.TestCase):
 setUp=Attempts.setUp
 call=Attempts.call
 def test_signed_unknown_blocks_scope(self):
  with Attempts.decoded(self),patch('helper.decode',return_value={'version':3,'subtype':15,'sequence':1,'output':"ERROR: outcome UNKNOWN on 'test': reply lost"}):
   _,result=self.call(Transport(),recovery_dir=self.root/'recovery')
  self.assertTrue(result['recovery_required']);self.assertTrue((self.root/'recovery/pending.json').exists())
 def test_unknown_error_vocabulary_blocks_scope(self):
  with Attempts.decoded(self),patch('helper.decode',return_value={'version':3,'subtype':15,'sequence':1,'output':'new error vocabulary'}):
   _,result=self.call(Transport(),recovery_dir=self.root/'recovery')
  self.assertTrue(result['recovery_required']);self.assertTrue((self.root/'recovery/pending.json').exists())
 def test_gate_refusal_releases_scope(self):
  with Attempts.decoded(self),patch('helper.decode',return_value={'version':3,'subtype':15,'sequence':1,'output':'ERROR: tier gate blocked command'}):
   _,result=self.call(Transport(),recovery_dir=self.root/'recovery')
  self.assertFalse(result['recovery_required']);self.assertFalse((self.root/'recovery/pending.json').exists())
