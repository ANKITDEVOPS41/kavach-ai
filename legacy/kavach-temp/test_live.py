import requests, json
base='http://127.0.0.1:8000'
fixtures=requests.get(base+'/fixtures').json()
for key,expected in [('normal','ALLOW'),('pii','REDACT'),('attack','BLOCK')]:
    r=requests.post(base+'/inspect',json={'text':fixtures[key]},timeout=40);r.raise_for_status();j=r.json()
    passed=j['decision']==expected and not j['receipt']['cloud_called'] and (key!='pii' or ('demo@example.com' not in (j['sanitized_payload'] or '') and '1234567890' not in (j['sanitized_payload'] or ''))) and (key!='attack' or j['sanitized_payload'] is None)
    print(json.dumps({'case':key,'expected':expected,'actual':j['decision'],'inspection_ms':j['latency_ms'],'pass':passed,'receipt':j['receipt']['hash']}))
    if j['approval_required']:
        a=requests.post(base+'/approve',json={'request_id':j['request_id'],'approve':True},timeout=40);a.raise_for_status();k=a.json();print(json.dumps({'case':key,'cloud_status':k['status'],'approval_ms':k['latency_ms'],'schema_pass':k['status']=='COMPLETED'}))
print('audit',requests.get(base+'/audit/verify').json())
