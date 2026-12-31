import { useEffect, useState } from 'react'
import { KeyRound, ShieldCheck } from 'lucide-react'
import { API_BASE } from '../api/client'
import { thresholds, verifyLocalHook, type Policy } from '../api/command'

function WebhookTester() {
  const [result,setResult]=useState('')
  const [pending,setPending]=useState(false)
  async function check(form:HTMLFormElement) {
    const data=new FormData(form)
    const value=(key:string)=>String(data.get(key) ?? '')
    setPending(true)
    try {
      const valid=await verifyLocalHook(value('body'),value('signature'),value('secret'))
      setResult(valid?'Valid signature':'Invalid signature')
    } catch(error) { setResult((error as Error).message) }
    finally { setPending(false) }
  }
  return <form className="panel stack" autoComplete="off" onChange={()=>setResult('')}
    onSubmit={e=>{e.preventDefault();void check(e.currentTarget)}}>
    <div><h2>Webhook signature tester</h2><small>Local Web Crypto · HMAC-SHA256 · ±300 seconds</small></div>
    <label>Raw UTF-8 body<textarea required name="body" disabled={pending} className="mono" spellCheck={false} rows={5}/></label>
    <label>X-Kavach-Signature<input required name="signature" disabled={pending} placeholder="t=…,v1=…" spellCheck={false}/></label>
    <label>Test signing secret<input required name="secret" type="password" autoComplete="off" disabled={pending}/></label>
    <small>Use test data only. These inputs stay in this tab. Receivers must also deduplicate event IDs.</small>
    <div className="row"><button className="button button-primary" disabled={pending}><ShieldCheck size={15}/> Verify locally</button>
      <button className="button" type="reset" disabled={pending} onClick={()=>setResult('')}>Clear</button></div>
    {result && <strong role="status" className={result==='Valid signature'?'pay-success':'pay-warn'}>{result}</strong>}
  </form>
}

export function TenantInspector({tenant,policy}:{tenant:string;policy?:Policy}) {
  const [kids,setKids]=useState<string[]>([])
  const [error,setError]=useState(false)
  useEffect(()=>{
    const abort=new AbortController()
    const url=new URL('/.well-known/jwks.json',new URL(API_BASE,window.location.href))
    fetch(url,{signal:abort.signal,credentials:'omit',redirect:'error',cache:'no-store'})
      .then(async res=>{
        if (!res.ok) throw Error()
        const data:{keys:{kid:string}[]}=await res.json()
        if (!data.keys.length || data.keys.some(k=>!k.kid)) throw Error()
        setKids(data.keys.map(k=>k.kid))
      }).catch(()=>{if(!abort.signal.aborted) setError(true)})
    return ()=>abort.abort()
  },[])
  return <div className="grid-2">
    <div className="stack">
      <section className="panel">
        <div className="section-heading"><h2>Tenant · {tenant}</h2><span className="pill">{policy?.enforcement_mode ?? 'Unavailable'}</span></div>
        <dl className="kc-summary">{policy && thresholds.map(([key,label])=>
          <div key={key}><dt>{label}</dt><dd>{policy[key].toLocaleString('en-IN')}</dd></div>)}</dl>
        <h3 className="row"><KeyRound size={16}/> Published Ed25519 keys</h3>
        {kids.map(k=><div className="token mono" key={k}>{k}</div>)}
        {!kids.length && <small>{error?'Unable to retrieve JWKS.':'Loading JWKS…'}</small>}
      </section>
      <section className="panel"><h2>Operator provisioning</h2>
        <p className="small">Run inside backend/ on a trusted host with demo mode disabled. This creates a test tenant. Keep the printed key private.</p>
        <pre className="receipt-json">{'python -m app.enterprise create merchant-lab --environment test\npython -m app.enterprise key merchant-lab --scopes audit:read policies:write'}</pre>
      </section>
    </div>
    <WebhookTester/>
  </div>
}
