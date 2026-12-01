import { Fragment, useCallback, useEffect, useState } from 'react';
import { CheckCircle2, ChevronDown, Download, Fingerprint, RotateCcw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../store/AuthContext';
import '../governance.css';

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
  return <main className="page governance-page">
    <header className="page-header"><div><div className="gov-kicker"><Fingerprint size={14}/> AUDIT &amp; INTEGRITY</div><h1>Cryptographic Ledger</h1><p>Every decision, linked and signed. Verify the chain or inspect individual receipts.</p></div>
      <div className="row"><button className="button" disabled={busy} onClick={() => void verify()}><ShieldCheck size={15}/> Verify chain &amp; signatures</button><button className="button button-primary" disabled={busy} onClick={() => void download()}><Download size={15}/> Export signed bundle</button></div></header>
    {error && <div role="alert" className="error">{error}</div>}
    <section className="panel integrity-summary" aria-label="Audit verification"><div className="integrity-icon"><ShieldCheck size={20}/></div><div><h2>Ledger integrity</h2>{verified ? <Integrity value={verified}/> : <p>Verification has not been run for this view. Retain signed checkpoints independently to detect truncation.</p>}</div><span className={`pill ${verified ? verified.valid?'success':'danger' : ''}`}>{verified ? verified.valid?'VERIFIED':'TAMPERED':'NOT CHECKED'}</span></section>
    <section className="panel gov-table-panel"><div className="section-heading"><div><h2>Signed event log</h2><p>{page ? `${page.total} entries remaining from this cursor` : 'Loading entries…'}</p></div><button className="button" onClick={() => void load()}>Refresh</button></div>
      <div className="table-wrap"><table className="table"><thead><tr><th scope="col">Sequence</th><th scope="col">Event</th><th scope="col">Actor</th><th scope="col">Decision / state</th><th scope="col">SHA-256</th><th scope="col">Ed25519</th></tr></thead><tbody>
        {page?.items.map(item => <Fragment key={item.seq}><tr><td><button className="ledger-expand" onClick={() => setSelected(selected?.seq===item.seq?null:item)} aria-expanded={selected?.seq===item.seq}><ChevronDown size={14}/> #{item.seq}</button></td><td><strong>{item.event_type.replaceAll('_',' ')}</strong></td><td>{item.actor_role}<br/><span className="muted mono">{item.actor_id?.slice(0,12) ?? 'system'}</span></td><td>{typeof item.decision==='string'&&<span className={`pill status-${item.decision.toLowerCase()}`}>{item.decision}</span>}<br/><span className="muted small">{item.state ?? '—'}</span></td><td className="mono">{item.receipt_hash.slice(0,18)}…</td><td>{verified && item.seq <= verified.verified_entries ? <span className="verified-label"><CheckCircle2 size={14}/> verified</span> : <span className="muted small">not checked</span>}</td></tr>{selected?.seq===item.seq&&<tr><td colSpan={6}><div className="receipt-detail"><div className="row"><strong>Signed receipt #{item.seq}</strong><span className="muted small">Timestamp ns {item.timestamp_ns}</span></div><pre className="mono">{JSON.stringify(item,null,2)}</pre></div></td></tr>}</Fragment>)}
      </tbody></table></div>{page && !page.items.length && <p className="empty-state">No events on this page.</p>}
      <div className="row gov-pagination"><button className="button" disabled={!history.length} onClick={() => {setCursor(history[history.length-1]); setHistory(history.slice(0,-1));}}>Previous</button><button className="button" disabled={page?.next_cursor == null} onClick={() => {if (page?.next_cursor != null) {setHistory([...history,cursor]); setCursor(page.next_cursor);}}}>Next</button></div>
    </section>
    {health?.demo_mode && health.tamper_demo_enabled && <section className="panel tamper-panel"><div className="section-heading"><div><div className="gov-kicker"><ShieldAlert size={14}/> ISOLATED DEMO COPY</div><h2>Live tamper detection lab</h2><p>Mutate a temporary SQLite backup and verify it independently. The primary ledger is never modified.</p></div></div>
      <label>Demo token <input className="input" type="password" value={demoToken ?? ''} onChange={e => setDemoToken(e.target.value)} autoComplete="off"/></label>
      <div className="row"><label>Sequence <input className="input" type="number" min="1" value={sequence} onChange={e => setSequence(e.target.value)}/></label><label>Mutation <select className="input" value={mode} onChange={e => setMode(e.target.value as typeof mode)}><option value="body">Body</option><option value="link">Previous link</option><option value="signature">Signature</option></select></label>
        <button className="button button-danger" disabled={busy || tamper?.state === 'CORRUPTED'} onClick={() => void simulate()}><ShieldAlert size={15}/> Simulate tamper on copy</button><button className="button" disabled={busy || tamper?.state !== 'CORRUPTED'} onClick={() => void restore()}><RotateCcw size={15}/> Restore copy</button></div>
      {tamper && <div><p><strong>{tamper.scope}</strong> · {tamper.state}</p><h3>Copy verification</h3><Integrity value={tamper.verification}/><h3>Primary ledger verification</h3><Integrity value={tamper.primary_verification}/></div>}
    </section>}
  </main>;
}
