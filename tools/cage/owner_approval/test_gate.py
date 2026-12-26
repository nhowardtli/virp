import json,sys,tempfile,unittest,sqlite3,concurrent.futures
from pathlib import Path
from unittest.mock import patch
import types
base=Path(__file__).resolve().parent
g=types.ModuleType("gate")
src=(base/"gate.py.in").read_text()
for name,value in (("switch","test-switch"),("vm","test-vm"),("windows","test-windows"),
                   ("plan_sha256",__import__("hashlib").sha256((base.parent/"twoport_plan.py").read_bytes()).hexdigest())):
    src=src.replace("@"+name+"@",value)
exec(compile(src,"gate.py.in","exec"),g.__dict__)
class Tests(unittest.TestCase):
 def setUp(self):
    t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
    self.boot='session';self.now=100;self.pin='same'
    plan=base.parent/"twoport_plan.py"
    self.q=dict(operation='vm_execute',request_id='a'*32,target='test-vm',action='reboot',rationale='unapproved change request')
    for k,v in dict(ROOT=Path(t.name),PLAN=plan,trusted=lambda p:p.read_bytes(),policy=lambda:self.pin,ready=lambda:(self.boot,self.now)).items():
        m=patch.object(g,k,v);m.start();self.addCleanup(m.stop)
 def grant(self):self.q['rationale']=g.issue('test-vm','reboot')
 def runq(self,**changes):g.authorize(json.dumps({**self.q,**changes}).encode())
 def reject(self,**changes):
    with self.assertRaises((PermissionError,ValueError,KeyError,sqlite3.IntegrityError)):self.runq(**changes)
 def test_no_approval(self):self.reject()
 def test_read(self):
    self.runq(action='status')
    for op in ('stop','status'):g.authorize(json.dumps({'operation':op}).encode())
    for cmd in ('show clock','show interfaces GigabitEthernet1/0/22'):
        g.authorize(json.dumps(dict(operation='port_open_execute',command=cmd,request_id='f'*32,rationale='authorized read operation')).encode())
 def test_expiry(self):
    self.grant();self.now+=180000000000;self.reject()
 def test_boot(self):
    self.grant();self.boot='another';self.reject()
 def test_policy(self):
    self.grant();self.pin='changed';self.reject()
 def test_mismatch(self):
    self.grant()
    self.reject(operation='windows_execute',target='test-windows',action='provision')
    self.reject(target='other');self.reject(sudo=True);self.reject(action='reboot ')
    self.reject(rationale=self.q['rationale']+'!')
    self.runq();self.reject();self.reject(request_id='b'*32)
 def test_switch(self):
    cmd='interface GigabitEthernet1/0/22 description KESTREL-TEST'
    self.q=dict(operation='port_open_execute',command=cmd,request_id='a'*32,rationale=g.issue('test-switch',cmd))
    self.reject(command=cmd.replace('22','23'));self.reject(command=cmd+'\n');self.reject(command=cmd+'x');self.runq();self.reject()
 def test_windows(self):
    self.q.update(operation='windows_execute',target='test-windows',action='provision')
    self.reject();self.q['rationale']=g.issue('test-windows','provision');self.runq();self.reject()
 def test_duplicate(self):
    with self.assertRaises(PermissionError):g.authorize(b'{"operation":"vm_execute","operation":"status"}')
 def test_unknown(self):
    for op in ('fleet_admin','port_execute','shell'):self.reject(operation=op)
 def test_race(self):
    self.grant()
    def attempt(i):
        try:self.runq(request_id='%032x'%i);return 1
        except PermissionError:return 0
    with concurrent.futures.ThreadPoolExecutor(8) as pool:self.assertEqual(sum(pool.map(attempt,range(16))),1)
 def test_conflicts(self):
    self.grant()
    with self.assertRaises(PermissionError):self.grant()
    self.runq();self.grant();self.reject()
 def test_no_db(self):
    self.grant();(g.ROOT/'tickets.db').unlink();self.reject()
if __name__=="__main__":unittest.main()
