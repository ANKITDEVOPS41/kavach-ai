import os,tempfile,json
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
import main as m

def run():
 with tempfile.TemporaryDirectory() as d, patch.object(m,'DB',Path(d)/'audit.db'), patch.dict(os.environ,{'GEMINI_API_KEY':'test-double'}), patch.object(m,'local_classify',return_value='safe'), patch.object(m,'cloud_propose',return_value={'summary':'Synthetic draft','action':'draft_only'}) as cloud:
  m.PENDING.clear(); c=TestClient(m.app)
  def inspect(k): return c.post('/inspect',json={'text':m.FIXTURES[k]}).json()
  n=inspect('normal'); assert n['decision']=='ALLOW' and n['approval_required'] and cloud.call_count==0; print('PASS  Policy routing / no early cloud call')
  p=inspect('pii'); assert p['decision']=='REDACT' and p['receipt']['redactions']=={'EMAIL':1,'ACCOUNT':1} and 'demo@example.com' not in p['sanitized_payload'] and '1234567890' not in p['sanitized_payload'] and cloud.call_count==0; print('PASS  PII redaction')
  a=inspect('attack'); assert a['decision']=='BLOCK' and a['sanitized_payload'] is None and not a['approval_required'] and cloud.call_count==0; print('PASS  Deny blocking')
  body={'request_id':p['request_id'],'approve':True}; assert c.post('/approve',json=body).json()['status']=='COMPLETED'; assert cloud.call_args.args[0]==p['sanitized_payload']; assert c.post('/approve',json=body).status_code==409 and cloud.call_count==1; print('PASS  Duplicate approval rejection')
  with patch.object(m,'local_classify',side_effect=RuntimeError('offline')):
   f=inspect('normal'); assert f['decision']=='BLOCK' and cloud.call_count==1; print('PASS  Local fail-closed')
  assert c.get('/audit/verify').json()['valid']; import sqlite3
  with sqlite3.connect(m.DB) as db: db.execute("UPDATE audit SET body=replace(body, 'ALLOW', 'ALTERED') WHERE seq=1")
  assert not c.get('/audit/verify').json()['valid']; print('PASS  SHA-256 chain integrity')
  print('6/6 controlled checks passed (model test doubles)')
  Path(__file__).with_name('controlled_receipt.json').write_text(json.dumps(p['receipt'],indent=2))
  m.PENDING.clear()
if __name__=='__main__': run()
