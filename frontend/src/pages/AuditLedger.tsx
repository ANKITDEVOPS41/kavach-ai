import { useCallback, useEffect, useState } from 'react';
import { api } from '../api/client';
import { useAuth } from '../store/AuthContext';

type Receipt = {seq:number; event_type:string; actor_role:string; actor_id:string|null; state:string|null; timestamp_ns:string; receipt_hash:string; ed25519_signature:string; [key:string]:unknown};
type Verify = {valid:boolean; verified_entries:number; total_entries:number; head_hash:string; first_broken_seq:number|null; failure_type:string|null; findings:string[]};
type AuditPage = {items:Receipt[]; total:number; next_cursor:number|null};
type Health = {demo_mode:boolean; tamper_demo_enabled:boolean};
type Tamper = {session_id:string; scope:string; state:string; verification:Verify; primary_verification:Verify; expires_at_ms:number|null};

function errorMessage(error: unknown) { return error instanceof Error ? error.message : 'The request failed.'; }
function Integrity({value}:{value:Verify}) {
  return <div role="status"><strong>{value.valid ? 'Verified' : 'Verification failed'}</strong> · {value.verified_entries}/{value.total_entries} entries verified
    {value.first_broken_seq !== null && <> · first broken sequence {value.first_broken_seq}</>}
    {value.findings.length > 0 && <p>{value.findings.join(', ')}</p>}
    <p className="muted mono">Verified head: {value.head_hash}</p>
  </div>;
}

export default function AuditLedger() {
  const { token, user, demoToken, setDemoToken } = useAuth();
  const [page, setPage] = useState<AuditPage|null>(null);
  const [cursor, setCursor] = useState(0);
  const [history, setHistory] = useState<number[]>([]);
  const [verified, setVerified] = useState<Verify|null>(null);
  const [selected, setSelected] = useState<Receipt|null>(null);
  const [health, setHealth] = useState<Health|null>(null);
  const [tamper, setTamper] = useState<Tamper|null>(null);
  const [sequence, setSequence] = useState('1');
  const [mode, setMode] = useState<'body'|'link'|'signature'>('body');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    if (!token) return;
    try {
      const result = await api<AuditPage>(token, `/audit?cursor=${cursor}&limit=25`);
      setPage(result); setVerified(null); setError('');
    } catch (e) { setError(errorMessage(e)); }
  }, [token, cursor]);
  useEffect(() => { void load(); }, [load]);
  useEffect(() => { if (token) void api<Health>(token, '/health').then(setHealth).catch(() => setHealth(null)); }, [token]);

  async function verify() {
    if (!token) return; setBusy(true); setError('');
    try { setVerified(await api<Verify>(token, '/audit/verify')); }
    catch (e) { setError(errorMessage(e)); } finally { setBusy(false); }
  }
  async function download() {
    if (!token) return; setBusy(true); setError('');
    try {
      const bundle = await api<unknown>(token, '/audit/export');
      const url = URL.createObjectURL(new Blob([JSON.stringify(bundle, null, 2)], {type:'application/json'}));
      const link = document.createElement('a'); link.href = url; link.download = 'kavach-audit.json'; link.click(); URL.revokeObjectURL(url);
    } catch (e) { setError(errorMessage(e)); } finally { setBusy(false); }
  }
  async function simulate() {
    if (!token || !demoToken || !/^\d+$/.test(sequence) || Number(sequence) < 1) { setError('Enter a demo token and a valid sequence.'); return; }
    setBusy(true); setError('');
    try { setTamper(await api<Tamper>(token, '/demo/simulate-tamper', {method:'POST', headers:{'X-Demo-Token':demoToken}, body:{seq:Number(sequence), mode}})); }
    catch (e) { setError(errorMessage(e)); } finally { setBusy(false); }
  }
  async function restore() {
    if (!token || !demoToken || !tamper) return; setBusy(true); setError('');
    try { setTamper(await api<Tamper>(token, '/demo/restore-tamper', {method:'POST', headers:{'X-Demo-Token':demoToken}, body:{session_id:tamper.session_id}})); }
    catch (e) { setError(errorMessage(e)); } finally { setBusy(false); }
  }
  if (user?.role !== 'AUDITOR') return <p role="alert">Access denied. Auditor role required.</p>;
  return <main className="page">
    <header className="page-header"><div><span className="muted">INTEGRITY / AUDIT TRAIL</span><h1>Audit ledger</h1><p>Inspect signed events and verify the chain against its signing key.</p></div>
      <div className="row"><button className="button" onClick={() => void load()}>Refresh</button><button className="button" disabled={busy} onClick={() => void verify()}>Verify entire chain</button><button className="button button-primary" disabled={busy} onClick={() => void download()}>Download signed export</button></div></header>
    {error && <p role="alert" className="status">{error}</p>}
    <section className="panel" aria-label="Audit verification"><h2 className="panel-heading">Verification</h2>{verified ? <Integrity value={verified}/> : <p className="muted">Verification has not been run for this view. Retain a signed checkpoint separately to detect truncation.</p>}</section>
    <section className="panel"><div className="row"><h2 className="panel-heading">Signed events</h2><span className="muted">{page ? `${page.total} remaining` : 'Loading…'}</span></div>
      <div style={{overflowX:'auto'}}><table className="table"><thead><tr><th scope="col">Sequence</th><th scope="col">Event</th><th scope="col">Actor</th><th scope="col">State</th><th scope="col">Timestamp ns</th><th scope="col">Hash</th><th scope="col">Signature</th></tr></thead><tbody>
        {page?.items.map(item => <tr key={item.seq}><td><button className="button" onClick={() => setSelected(item)}>#{item.seq}</button></td><td>{item.event_type}</td><td>{item.actor_role}<br/><span className="muted mono">{item.actor_id ?? 'system'}</span></td><td>{item.state ?? '—'}</td><td className="mono">{item.timestamp_ns}</td><td className="mono">{item.receipt_hash.slice(0,16)}…</td><td className="mono">{item.ed25519_signature.slice(0,12)}… {verified && item.seq <= verified.verified_entries ? 'verified' : 'not checked'}</td></tr>)}
      </tbody></table></div>{page && !page.items.length && <p className="muted">No events on this page.</p>}
      <div className="row"><button className="button" disabled={!history.length} onClick={() => {setCursor(history[history.length-1]); setHistory(history.slice(0,-1));}}>Previous</button><button className="button" disabled={page?.next_cursor == null} onClick={() => {if (page?.next_cursor != null) {setHistory([...history,cursor]); setCursor(page.next_cursor);}}}>Next</button></div>
    </section>
    {selected && <section className="panel"><div className="row"><h2 className="panel-heading">Receipt #{selected.seq}</h2><button className="button" onClick={() => setSelected(null)}>Close</button></div><pre className="mono" style={{overflowX:'auto',whiteSpace:'pre-wrap',overflowWrap:'anywhere'}}>{JSON.stringify(selected,null,2)}</pre></section>}
    {health?.demo_mode && health.tamper_demo_enabled && <section className="panel"><h2 className="panel-heading">Isolated tamper lab</h2><p className="muted">Experiments use a temporary SQLite copy. The primary ledger is verified separately.</p>
      <label>Demo token <input className="input" type="password" value={demoToken ?? ''} onChange={e => setDemoToken(e.target.value)} autoComplete="off"/></label>
      <div className="row"><label>Sequence <input className="input" type="number" min="1" value={sequence} onChange={e => setSequence(e.target.value)}/></label><label>Mutation <select className="input" value={mode} onChange={e => setMode(e.target.value as typeof mode)}><option value="body">Body</option><option value="link">Previous link</option><option value="signature">Signature</option></select></label>
        <button className="button button-danger" disabled={busy || tamper?.state === 'CORRUPTED'} onClick={() => void simulate()}>Simulate on copy</button><button className="button" disabled={busy || tamper?.state !== 'CORRUPTED'} onClick={() => void restore()}>Restore copy</button></div>
      {tamper && <div><p><strong>{tamper.scope}</strong> · {tamper.state}</p><h3>Copy verification</h3><Integrity value={tamper.verification}/><h3>Primary ledger verification</h3><Integrity value={tamper.primary_verification}/></div>}
    </section>}
  </main>;
}
