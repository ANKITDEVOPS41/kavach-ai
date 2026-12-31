import { useEffect, useState, type ReactNode } from 'react'
import { Activity, ArrowRight, FlaskConical, KeyRound, LockKeyhole, RotateCcw, ShieldCheck } from 'lucide-react'
import { api, API_BASE } from '../api/client'
import { modes, thresholds, stressBatch, samePolicy, type Mode, type Policy, type Simulation } from '../api/command'
import { money } from '../api/payments'
import { TenantInspector } from './TenantInspector'
import '../command.css'

function SingleReplay({token,id}:{token:string;id:string}) {
  const [result,setResult]=useState('')
  const [busy,setBusy]=useState(false)
  async function replay() {
    setBusy(true)
    try {
      const check=await api<{would_decide:string;reason_codes:string[];original_receipt_hash:string}>(
        token,'/payments/transactions/'+encodeURIComponent(id)+'/replay',{body:{}})
      setResult([check.would_decide,...check.reason_codes,check.original_receipt_hash.slice(0,12)].join(' · '))
    } catch(e) {setResult((e as Error).message)}
    finally {setBusy(false)}
  }
  return <div><button className="kc-replay" aria-label={'Replay '+id} disabled={busy}
    onClick={()=>void replay()}>{busy?'Checking…':'Replay saved policy'}</button>
    {result && <div role="status">{result}</div>}</div>
}

function Results({data,replayToken}:{data:Simulation;replayToken?:string}) {
  const [search,setSearch]=useState('')
  const [filter,setFilter]=useState('all')
  const d=data.decision_deltas
  const volume=data.impact_metrics.estimated_volume_newly_protected
  const rows=data.results.filter(r=>(filter==='all'||(filter==='action'?r.effective_action_changed:
    filter==='decision'?r.changed:r.candidate_decision===filter)) &&
    [r.tx_id,r.rail,...r.added_reason_codes,...r.removed_reason_codes].join(' ').toLowerCase().includes(search.toLowerCase()))
  return <section className="panel kc-results stack">
    <div className="section-heading"><h2>Policy impact</h2><span className="pill">{data.total_evaluated} evaluated</span></div>
    <div className="kc-kpis">{[
      ['Unchanged',d.unchanged],['Newly Blocked',d.newly_blocked],['Newly Held',d.newly_held],
      ['Newly Allowed',d.newly_allowed],['Effective Action Changes',data.effective_action_changed],
      ['Volume Newly Protected',money(volume.INR,'INR')+' · '+money(volume.USD,'USD')],
    ].map(([label,value])=><div key={label}><span>{label}</span><strong>{value}</strong></div>)}</div>
    <small>Protected volume is a decision estimate. Effective actions show what would reach checkout.</small>
    {([['Decisions',d],['Effective actions',data.effective_action_deltas]] as const).map(([title,delta])=>
      <div className="row" key={title}><strong>{title}</strong>
        {Object.entries(delta.transition_matrix).map(([path,n])=>
          <span key={path} className="pill">{path.replace('->',' → ')} · {n}</span>)}
        <small>{delta.unchanged} unchanged</small></div>)}
    <div className="kc-filter">
      <input type="search" aria-label="Search transaction diffs" placeholder="Find a transaction, rail or reason" value={search} onChange={e=>setSearch(e.target.value)}/>
      <select aria-label="Filter changes" value={filter} onChange={e=>setFilter(e.target.value)}>
        <option value="all">All transactions</option><option value="decision">Decision changed</option>
        <option value="action">Action changed</option>
        {['ALLOW','STEP_UP_HOLD','HARD_BLOCK'].map(x=><option key={x}>{x}</option>)}</select>
    </div>
    <div className="table-wrap"><table><thead><tr><th>Transaction</th><th>Baseline → Candidate</th>
      <th>Effective action</th><th>Risk Δ</th><th>Reasons</th></tr></thead>
      <tbody>{rows.map(r=>{
        const risk=r.candidate_risk_score-r.baseline_risk_score
        return <tr key={r.tx_id}><td><b>{r.rail} · {money(r.amount,r.currency)}</b><br/><code>{r.tx_id}</code>
          {replayToken && <SingleReplay token={replayToken} id={r.tx_id}/>}</td>
          <td>{r.baseline_decision} → <strong className={'pay-decision '+r.candidate_decision}>{r.candidate_decision}</strong></td>
          <td className={r.effective_action_changed?'token':''}>{r.baseline_effective_action} → {r.candidate_effective_action}</td>
          <td>{risk>0?'+':''}{risk}</td><td>{r.added_reason_codes.map(x=><div key={x} className="pay-warn">+ {x}</div>)}
            {r.removed_reason_codes.map(x=><div key={x} className="muted">− {x}</div>)}
            {!r.added_reason_codes.length&&!r.removed_reason_codes.length?'—':''}</td></tr>
      })}</tbody></table></div>
    {!rows.length && <p className="empty-state">{data.total_evaluated?'No matching changes.':'No recorded payments. Try the built-in stress batch.'}</p>}
  </section>
}

type Props={token:string;tenant:string;writable:boolean;children?:ReactNode}
export function CommandCenter({token,tenant,writable,children}:Props) {
  const [view,setView]=useState(children?'lab':'replay')
  const [live,setLive]=useState<Policy>()
  const [draft,setDraft]=useState<Policy>()
  const [confirm,setConfirm]=useState<Partial<Policy>>()
  const [stress,setStress]=useState(false)
  const [data,setData]=useState<Simulation>()
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [notice,setNotice]=useState('')
  const path='/payments/policy'
  useEffect(()=>{
    const controller=new AbortController()
    api<Policy>(token,path,{signal:controller.signal}).then(p=>{
      if (!modes.includes(p.enforcement_mode)) throw Error()
      if (!controller.signal.aborted) { setLive(p); setDraft(p) }
    }).catch(()=>{if(!controller.signal.aborted) setError('Policy unavailable. Use a scoped tenant session or the demo sandbox.')})
    return ()=>controller.abort()
  },[token])

  function resetPreview() {
    setData(undefined);setConfirm(undefined);setError('');setNotice('')
  }
  async function preview() {
    if (!draft || !live || busy) return
    resetPreview()
    setBusy(true)
    try {
      const result=await api<Simulation>(token,'/policies/simulate',{timeoutMs:30000,body:{
        candidate_policy:draft,...(stress?{transactions:stressBatch}:{use_stored_history:true,history_limit:500})}})
      if (result.tenant_id!==tenant || !samePolicy(result.candidate_policy_snapshot,draft))
        throw Error('Tenant or candidate mismatch. Reload before continuing.')
      setLive(result.baseline_policy_snapshot)
      setData(result)
    } catch(e) {setError((e as Error).message)}
    finally {setBusy(false)}
  }
  async function apply() {
    if (!confirm || !writable || busy || !live) return
    setBusy(true);setError('');setNotice('')
    try {
      const current=await api<Policy>(token,path)
      if (!samePolicy(current,live)) {
        setLive(current);setData(undefined)
        throw Error('The active policy changed. Review the new settings before applying.')
      }
      const saved=await api<{policy:Policy;receipt:{receipt_hash:string}}>(token,path,{body:confirm})
      setLive(saved.policy);setDraft(saved.policy);setData(undefined)
      setNotice('Policy saved · receipt '+saved.receipt.receipt_hash.slice(0,12))
    } catch(e) {setError((e as Error).message)}
    finally {setConfirm(undefined);setBusy(false)}
  }
  const options=modes.map(mode=><option key={mode}>{mode}</option>)
  const invalid=draft && draft.step_up_risk_threshold>draft.hard_block_risk_threshold
  return <>
    <div className="kc-bar">
      <nav aria-label="Payment controls">
        {children && <button disabled={busy} aria-pressed={view==='lab'} onClick={()=>setView('lab')}><Activity size={16}/>Attack lab</button>}
        <button disabled={busy} aria-pressed={view==='replay'} onClick={()=>setView('replay')}><FlaskConical size={16}/>Policy replay</button>
        <button disabled={busy} aria-pressed={view==='trust'} onClick={()=>setView('trust')}><KeyRound size={16}/>Tenant &amp; trust</button>
      </nav>
      {live && <div className="row"><span className={'pill '+(live.enforcement_mode==='ENFORCE'?'success':'warning')}>
        {writable?'LIVE':'READ ONLY'} · {tenant}</span>
        <select aria-label="Live enforcement mode" value={live.enforcement_mode} disabled={busy||!writable||!!confirm}
          onChange={e=>{setConfirm({enforcement_mode:e.target.value as Mode});setNotice('')}}>{options}</select></div>}
    </div>
    {live?.enforcement_mode==='SHADOW' && <div className="notice kc-shadow" role="alert">SHADOW active · Blocks and holds are logged. Checkout proceeds on ALLOW.</div>}
    {live?.enforcement_mode==='FAIL_OPEN_ON_TIMEOUT' && <div className="notice">Risk timeouts may allow a payment. Mandatory checks still apply.</div>}
    {notice && <div role="status" className="token">{notice}</div>}
    {error && <div className="error" role="alert">{error}</div>}
    {confirm && live && <section className="notice stack" role="alertdialog" aria-label="Confirm policy change">
      <strong>Change live policy for {tenant}?</strong>
      <div>Mode · {live.enforcement_mode} → {confirm.enforcement_mode}</div>
      {thresholds.map(([key,label])=>confirm[key]!==undefined && confirm[key]!==live[key] &&
        <div key={key}>{label} · {live[key]} → {confirm[key]}</div>)}
      {confirm.enforcement_mode==='SHADOW' && <b>Blocks and holds will become telemetry only.</b>}
      {confirm.enforcement_mode==='FAIL_OPEN_ON_TIMEOUT' && <b>Risk timeouts may permit checkout.</b>}
      <div className="row"><button className="button button-primary" disabled={busy} onClick={()=>void apply()}>Confirm live change</button>
        <button autoFocus className="button" disabled={busy} onClick={()=>setConfirm(undefined)}>Cancel</button></div>
    </section>}
    {view==='lab' && children}
    {view==='trust' && <TenantInspector tenant={tenant} policy={live}/>}
    {view==='replay' && live && draft && <>
      <form className="panel kc-policy" onSubmit={e=>{e.preventDefault();void preview()}}>
        <div className="section-heading"><div><h2>Candidate policy</h2><p>Compare proposed settings with the saved policy for {tenant}.</p></div>
          <span className="pill success">DRY RUN — NO LIVE STATE MODIFIED</span></div>
        <fieldset disabled={busy||!!confirm}>
          <div className="kc-fields">
            <label>Candidate mode<select value={draft.enforcement_mode} onChange={e=>{resetPreview();setDraft({...draft,enforcement_mode:e.target.value as Mode})}}>{options}</select></label>
            {thresholds.map(([key,label,min,max,step])=><label key={key}>{label}
              <input type="number" required min={min} max={max} step={step} value={Number.isNaN(draft[key])?'':draft[key]}
                onChange={e=>{resetPreview();setDraft({...draft,[key]:e.target.valueAsNumber})}}/></label>)}
            <button type="button" className="button" onClick={()=>{resetPreview();setDraft(live)}}><RotateCcw size={14}/> Reset to saved</button>
          </div>
          {invalid && <p className="pay-warn">Step-up score must be at or below the block score.</p>}
          <div className="kc-source"><div className="row pay-tabs">
            {['Stored Tenant History','Built-In Stress Batch'].map((label,i)=>
              <button className="button" type="button" key={label} aria-pressed={stress===!!i}
                onClick={()=>{resetPreview();setStress(!!i)}}>{label}</button>)}
            <small>{stress?'7 synthetic checks':'Latest 500 checks'}</small></div>
            <button className="button button-primary" disabled={invalid||busy}>{busy?'Working…':'Run simulation'} <ArrowRight size={16}/></button>
          </div>
        </fieldset>
      </form>
      {data && <><Results data={data} replayToken={!stress && tenant!=='sandbox'?token:undefined}/>
        <div className="kc-source"><small>{writable?'Review the impact before changing live verification.':'Read-only session. Live changes require policies:write outside demo mode.'}</small>
          <button className="button button-primary" disabled={!writable||busy||!!confirm||!data.total_evaluated}
            onClick={()=>setConfirm(data.candidate_policy_snapshot)}>
            <ShieldCheck size={16}/>Apply Candidate Policy Live</button></div></>}
    </>}
  </>
}

export function TenantAccess({close}:{close:()=>void}) {
  const [session,setSession]=useState<{token:string;tenant:string;writable:boolean}>()
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  async function connect(form:HTMLFormElement) {
    const key=String(new FormData(form).get('key')).trim()
    const origin=new URL(API_BASE,window.location.href)
    if (origin.protocol!=='https:' && !['localhost','127.0.0.1','[::1]'].includes(origin.hostname))
      return setError('Use HTTPS for tenant access.')
    const writable=new FormData(form).has('write')
    form.reset();setBusy(true);setError('')
    try {
      const result=await api<Simulation>(key,'/policies/simulate',{body:{candidate_policy:{},use_stored_history:true,history_limit:1}})
      if (!result.tenant_id) throw Error('Unable to identify tenant.')
      setSession({token:key,tenant:result.tenant_id,writable})
    } catch(e) {setError((e as Error).message)}
    finally {setBusy(false)}
  }
  if (session) return <main className="content page pay-page">
    <header className="page-header"><div><h1>Payment policy command center</h1><p>Tenant · {session.tenant}</p></div>
      <button className="button" onClick={close}>Disconnect</button></header>
    <CommandCenter {...session}/>
  </main>
  return <main className="login-page"><form className="login-panel stack" onSubmit={e=>{e.preventDefault();void connect(e.currentTarget)}}>
    <span className="eyebrow">KAVACH / TENANT ACCESS</span><h1>Payment policy console</h1>
    <p className="small">Use a scoped key on a trusted device. Disconnect to clear it from memory.</p>
    <label>Tenant key<input required type="password" name="key" pattern="kv_(live|test)_.+" autoComplete="off"/></label>
    <label><input type="checkbox" name="write"/>Enable live controls with a policies:write key</label>
    {error && <p role="alert" className="error">{error}</p>}
    <button className="button button-primary" disabled={busy}><LockKeyhole size={14}/>Connect tenant</button>
    <button type="button" className="button" disabled={busy} onClick={close}>Back to sign in</button>
  </form></main>
}
