import { useEffect, useState } from 'react';
import { Copy, Download, Send } from 'lucide-react';
import { useAuth } from '../store/AuthContext';
import { saveProof, usePayments, useVerification, type Scenario } from '../api/payments';
import { API_BASE } from '../api/client';

import { examples } from './sdkExamples';

export default function Playground() {
  const { user } = useAuth();
  const [tab, setTab] = useState<keyof typeof examples>('Python · Tools + MCP');
  const [copy, setCopy] = useState('');
  const [id, setId] = useState('clean');
  const [raw, setRaw] = useState('');
  const [error, setError] = useState('');
  const scenarios = usePayments<{items: Scenario[]}>('scenarios');
  const scenario = scenarios.data?.items.find(s => s.id === id);
  const check = useVerification();
  const tx = check.data;
  useEffect(() => {
    if (scenario) setRaw(JSON.stringify(scenario.execution, null, 2));
  }, [scenario]);
  function send() {
    if (!scenario) return;
    setError('');
    try {
      const execution = JSON.parse(raw);
      if (!execution || typeof execution !== 'object' || Array.isArray(execution)) throw new Error();
      check.mutate({...scenario, execution});
    } catch {
      setError('Enter a valid JSON execution object.');
    }
  }
  async function copyExample() {
    try { await navigator.clipboard.writeText(examples[tab]); setCopy('Copied'); }
    catch { setCopy('Select code to copy'); }
  }
  return <main className="page pay-page">
    <header className="page-header"><div><h1>Enterprise SDK &amp; API Playground</h1>
      <p>Authorize before dispatch. Check the effective action and verify signed evidence.</p></div></header>
    <section className="panel">
      <div className="row pay-tabs">{(Object.keys(examples) as (keyof typeof examples)[]).map(label =>
        <button className="button" key={label} aria-pressed={tab === label} onClick={() => {setTab(label); setCopy('');}}>{label}</button>)}</div>
      <pre className="receipt-json">{examples[tab]}</pre>
      <div className="section-heading">
        <p>{tab==='Offline · Ed25519' ? <>Use a trusted key set from <code>/.well-known/jwks.json</code>. Verification runs offline.</> :
          <>Set KAVACH_API to <code>{new URL(API_BASE, window.location.href).href}</code> and KAVACH_API_KEY to a server-side key with mandates:issue and payments:verify. Use a non-demo backend.</>}</p>
        <button className="button" onClick={() => void copyExample()}><Copy size={15}/>{copy || 'Copy'}</button>
      </div>
    </section>
    <div className="grid-2">
      <section className="panel stack"><h2>POST /payments/verify</h2>
        <label>Mandate preset<select disabled={check.isPending} value={id} onChange={e => {setId(e.target.value); check.reset(); setError('');}}>
          {scenarios.data?.items.map(s => <option key={s.id} value={s.id}>{s.title}</option>)}</select></label>
        <details><summary>Original intent · signed before each request</summary><pre>{JSON.stringify(scenario?.intent, null, 2)}</pre></details>
        <label>Requested execution<textarea rows={10} disabled={check.isPending} spellCheck={false} className="mono" value={raw} onChange={e => { setRaw(e.target.value); check.reset(); setError(''); }}/></label>
        <button className="button button-primary" onClick={send} disabled={!scenario || user?.role !== 'EMPLOYEE' || check.isPending}>
          <Send size={15}/>{check.isPending ? 'Verifying…' : 'Send Request to Live Backend'}</button>
        {user?.role !== 'EMPLOYEE' && <p>Use Security Operator to submit an execution.</p>}
        {(error || scenarios.error || check.error) && <p className="error" role="alert">{error || scenarios.error?.message || check.error?.message}</p>}
      </section>
      <section className="panel stack"><h2>Live response</h2>
        {tx ? <>
          <div className="row"><span className={'pay-decision ' + tx.decision}>{tx.decision}</span>{tx.latency_ms} ms</div>
          <div className="pay-node"><span className="eyebrow">Ed25519 signature</span><pre>{tx.receipt.ed25519_signature}</pre></div>
          <button className="button" onClick={() => saveProof(tx)}><Download size={16}/> Download Regulatory/Dispute Proof JSON</button>
          <pre className="receipt-json">{JSON.stringify(tx, null, 2)}</pre>
        </> : <p>Submit an execution to see its decision, timing and signed receipt.</p>}
      </section>
    </div>
  </main>;
}
