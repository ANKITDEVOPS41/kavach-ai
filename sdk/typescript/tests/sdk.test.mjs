import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createInterface } from 'node:readline'
import { once } from 'node:events'
import { createHmac } from 'node:crypto'
import { KavachClient, KavachSignatureError, KavachBlockedError, KavachStepUpRequiredError,
  KavachUnavailableError, verifyReceiptOffline, verifyWebhookSignature,
  createCheckoutGuard, createX402Guard } from '@kavach/sdk'

let child, api, data, url
before(async () => {
  child = spawn(process.env.KAVACH_TEST_PYTHON || 'python', ['-B','tests/backend.py'], {stdio:['pipe','pipe','inherit']})
  const lines = createInterface({input:child.stdout})
  for await (const line of lines) {
    if (!line.startsWith('{"port":')) continue
    data = JSON.parse(line)
    break
  }
  assert.ok(data, 'FastAPI startup failed')
  url = 'http://127.0.0.1:'+data.port
  api = new KavachClient({apiKey:data.key,baseUrl:url})
}, {timeout:30000})
after(async () => {
  if (child?.exitCode === null) {
    const exit = once(child,'exit')
    child.stdin.end('stop\n')
    await exit
  }
})

test('real FastAPI receipts rotate, bind the full proof and reject mutations', async () => {
  const [old, ring] = data.rings
  assert.deepEqual(data.receipts.map(t=>t.receipt.kid), ['kid-1','kid-2'])
  assert.equal(verifyReceiptOffline(data.issued,ring), true)
  let calls=0
  const client = new KavachClient({baseUrl:url,apiKey:data.key,fetch:async()=>Response.json(data.rings[Math.min(calls++,1)])})
  for (const tx of data.receipts) {
    assert.equal(verifyReceiptOffline(tx.receipt,ring),true)
    assert.equal(await client.verifyReceiptOffline(tx),true)
    for (const field of ['amount','payee_id','decision','ed25519_signature','kid']) {
      const copy = structuredClone(tx)
      const obj = field in copy ? copy : copy.receipt
      obj[field] = field==='amount' ? 351 : (obj[field][0]==='X'?'Y':'X')+obj[field].slice(1)
      assert.throws(()=>verifyReceiptOffline(copy,ring),KavachSignatureError)
    }
  }
  assert.equal(calls,2)
  await assert.rejects(client.verifyReceiptOffline(data.receipts[1],old),KavachSignatureError)
  assert.equal(await client.verifyReceiptOffline(data.receipts[0],ring),true)
  assert.equal(calls,2)
  const fresh = new KavachClient({baseUrl:url,apiKey:data.key,jwksTtlMs:0,fetch:async()=>{calls++;return Response.json(ring)}})
  await fresh.getJwks()
  await fresh.getJwks()
  assert.equal(calls,4)
})

test('real policy, replay, simulation and SHADOW action', async () => {
  const {agent,upi}=data.cases
  const verify=async s=>api.verifyPayment((await api.issueMandate(s.intent)).mandate,s.execution)
  assert.equal((await api.getPolicy()).enforcement_mode,'ENFORCE')
  await assert.rejects(verify(agent),KavachBlockedError)
  await assert.rejects(verify(upi),KavachStepUpRequiredError)
  await api.updatePolicy({mode:'SHADOW'})
  try {
    const tx=await verify(agent)
    assert.deepEqual([tx.decision,tx.effective_action],['HARD_BLOCK','ALLOW'])
    assert.equal(await api.verifyReceiptOffline(tx),true)
    assert.equal((await api.replayTransaction(tx.tx_id)).would_decide,'HARD_BLOCK')
    const sim=await api.simulatePolicy({use_stored_history:true,candidate_policy:{mode:'ENFORCE'}})
    assert.ok(sim.effective_action_changed>0)
  } finally { await api.updatePolicy({mode:'ENFORCE'}) }
})

test('stable idempotency, retry allowlist and timeouts',async()=>{
  const tx=data.receipts[0]
  const keys=[]
  const client=new KavachClient({baseUrl:url,apiKey:data.key,maxRetries:4,fetch:async(_,opts)=>{
    keys.push(opts.headers['Idempotency-Key'])
    if(keys.length===1) throw new TypeError('network')
    return keys.length===5 ? Response.json(tx) : new Response(null,{status:500+keys.length})
  }})
  await client.verifyPayment(tx.mandate,tx.execution)
  assert.ok(keys[0] && keys.length===5 && new Set(keys).size===1)
  for(const status of [401,403,409,422,500]) {
    let n=0
    const c=new KavachClient({baseUrl:url,apiKey:data.key,fetch:async()=>{n++;return new Response(null,{status})}})
    await assert.rejects(c.getPolicy(),{status})
    assert.equal(n,1)
  }
  const down=new KavachClient({baseUrl:url,apiKey:data.key,maxRetries:0,timeoutMs:5,
    fetch:(_,o)=>new Promise((_,reject)=>o.signal.addEventListener('abort',()=>reject(o.signal.reason)))})
  await assert.rejects(down.verifyPayment(tx.mandate,tx.execution),KavachUnavailableError)
})

test('webhook HMAC verifies exact bytes and both timestamp directions',()=>{
  const now=Math.floor(Date.now()/1000), body=Buffer.from('{"id":"test"}')
  const sign=t=>'t='+t+',v1='+createHmac('sha256','secret').update(t+'.').update(body).digest('hex')
  assert.ok(verifyWebhookSignature(body,sign(now)+',v1='+'0'.repeat(64),'secret'))
  for(const header of [sign(now-600),sign(now+600),'bad',sign(now)+',v1=bad'])
    assert.throws(()=>verifyWebhookSignature(body,header,'secret'),KavachSignatureError)
  assert.throws(()=>verifyWebhookSignature(Buffer.from('changed'),sign(now),'secret'),KavachSignatureError)
  assert.throws(()=>verifyWebhookSignature(body,sign(now),'wrong'),KavachSignatureError)
})

async function call(guard,body={},headers={}) {
  const req={body,headers}, out={next:0,headers:{},status:200}
  await guard(req,{setHeader(k,v){out.headers[k]=v},status(code){out.status=code;return this},
    json(value){out.body=value}},()=>{out.next++})
  return {...out,tx:req.kavach}
}

test('checkout denies controls before issuing any mandate and enforces payout decisions',async()=>{
  const {clean,upi}=data.cases
  let issued=0
  const checkout=(s,operation='checkout')=>createCheckoutGuard(api,{operation,
    mandateProvider:async()=>{issued++;return (await api.issueMandate(s.intent)).mandate}})
  const guard=checkout(clean)
  for(const key of ['bypass','enforcement_mode','mandate_override','failClosed','tenant_id',' API_KEY ']){
    const result=await call(guard,{...clean.execution,metadata:{nested:[{[key]:true}]}})
    assert.equal(result.next,0);assert.equal(result.status,422)
  }
  assert.equal(issued,0)
  assert.equal((await call(checkout(clean,'refund'),{...clean.execution,direction:'debit'})).status,422)
  assert.equal((await call(guard,{...clean.execution,payee_id:'wrong@demo'})).status,403)
  assert.equal((await call(checkout(upi),upi.execution)).status,202)
  const ok=await call(guard,clean.execution)
  assert.equal(ok.next,1);assert.equal(ok.headers['X-Kavach-Decision'],'ALLOW')
  assert.equal(ok.headers['X-Kavach-Receipt-Id'],ok.tx.receipt.receipt_hash)
  await api.updatePolicy({mode:'SHADOW',max_single_tx_amount_inr:100})
  try {
    const shadow=await call(guard,clean.execution)
    assert.equal(shadow.next,1);assert.equal(shadow.tx.decision,'HARD_BLOCK')
    assert.equal(shadow.headers['X-Kavach-Effective-Action'],'ALLOW')
  } finally {await api.updatePolicy({mode:'ENFORCE',max_single_tx_amount_inr:100000000})}
  const down=new KavachClient({baseUrl:url,apiKey:data.key,maxRetries:0,fetch:async()=>{throw new Error()}})
  const failed=await call(createCheckoutGuard(down,{mandateProvider:()=>data.issued.mandate}),clean.execution)
  assert.deepEqual([failed.status,failed.next],[503,0])
})

test('x402 challenge, signed machine payment and replay/breach refusal',async()=>{
  const {intent,execution}=data.cases.m2m
  for(const amount of [10,3200]){
    const guard=createX402Guard(api,{amount,currency:'USD',payee:intent.payee_id,verifyReceipt:true})
    for(const headers of [{},{'Payment-Signature':'malformed'}]){
      const challenge=await call(guard,{},headers)
      assert.equal(challenge.status,402);assert.ok(challenge.headers['PAYMENT-REQUIRED'])
    }
    const {mandate}=await api.issueMandate({...intent,max_amount:amount})
    const value=Buffer.from(JSON.stringify({mandate,execution:{...execution,amount}})).toString('base64')
    const result=await call(guard,{}, {'pAyMeNt-SiGnAtUrE':value})
    if(amount===10){
      assert.equal(result.next,1)
      const proof=JSON.parse(Buffer.from(result.headers['PAYMENT-RESPONSE'],'base64'))
      assert.equal(proof.kid,'kid-2')
      assert.equal((await call(guard,{}, {'payment-signature':value})).next,0)
    } else assert.deepEqual([result.status,result.next],[403,0])
  }
})

test('payout and COD guards bind direction and reject nested control aliases',async()=>{
  const {intent,execution}=data.cases.clean
  let issued=0
  const provider=async()=>{issued++;return (await api.issueMandate({...intent,actor_id:'seller:17'})).mandate}
  const guard=createCheckoutGuard(api,{operation:'payout',mandateProvider:provider})
  for (const extra of [{direction:'debit'},{intent:'collect'},{metadata:{'__proto_override':'x',enforceDecision:false}},
    {metadata:JSON.parse('{"__proto__":{"role":"admin"}}')},{metadata:{'skip-verification':true}}]) {
    const response=await call(guard,{...execution,...extra})
    assert.deepEqual([response.status,response.next],[422,0])
  }
  assert.equal(issued,0)
  const cod=await call(createCheckoutGuard(api,{mandateProvider:provider}),{...execution,method:'COD',intent:'collect'})
  assert.deepEqual([cod.status,cod.next],[422,0])
  assert.equal((await call(guard,{...execution,direction:'credit'})).next,1)
})
