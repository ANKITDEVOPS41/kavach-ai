import { useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { ArrowUpRight, Bot, Braces, CheckCircle2, Cpu, Download, Landmark, PencilLine, Play, X } from 'lucide-react';
import { useAuth } from '../store/AuthContext';
import { money, rails, saveProof, usePayments, useVerification } from '../api/payments';
import type { Metrics, RiskGraph, Scenario, Transaction, Transactions } from '../api/payments';
import type { Health } from '../api/types';
import MuleGraph from '../components/MuleGraph';
import { PaymentReview } from '../components/PaymentReview';
import { CommandCenter } from '../components/CommandCenter';

const lab = {
  upi: { icon: Landmark, name: 'UPI mule scam', detail: 'Collect request · mule ring' },
  agent: { icon: Bot, name: 'AI prompt injection', detail: 'Agent redirects the payee' },
  m2m: { icon: Cpu, name: 'M2M velocity breach', detail: 'Compute burst · 60s cap' },
  clean: { icon: CheckCircle2, name: 'Verified payment', detail: 'Trusted beneficiary' },
};
const stages = { A: 'Crypto & policy', B: 'Mule graph & risk', C: 'Decision & receipt' };
const factors = {
  intent_drift_score: 'Intent drift', mule_graph_score: 'Mule graph',
  payee_trust_score: 'Payee risk', velocity_anomaly_score: 'Velocity',
};

function MetricsStrip({ data }: { data?: Metrics }) {
  const valid = data?.audit_valid;
  if (!valid) data = undefined;
  return <section className="pay-metrics" aria-label="Payment metrics">
    <div><span>Protected volume</span><strong>{data ? money(data.protected_volume.INR, 'INR') : '—'}</strong>
      <small>{data && money(data.protected_volume.USD, 'USD')}</small></div>
    <div><span>Attacks blocked</span><strong className="pay-danger">{data?.blocked ?? '—'}</strong><small>{data && data.total + ' checks'}</small></div>
    <div><span>Held for step-up</span><strong className="pay-warn">{data?.held ?? '—'}</strong><small>Awaiting review</small></div>
    <div><span>p95 latency</span><strong>{data?.p95_ms == null ? '—' : data.p95_ms + ' ms'}</strong><small>Deterministic pipeline</small></div>
    <div><span>Audit chain</span><strong className={valid ? 'pay-success' : valid === false ? 'pay-danger' : ''}>
      {valid == null ? '—' : valid ? 'VERIFIED' : 'INVALID'}</strong><small>Ed25519</small></div>
  </section>;
}

function EditDrawer({ scenario, close, submit }: {scenario: Scenario; close: () => void; submit: (s: Scenario) => void}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [execution, setExecution] = useState(scenario.execution);
  useEffect(() => {
    const dialog = ref.current!;
    dialog.showModal();
    return () => dialog.close();
  }, []);
  return <dialog ref={ref} onCancel={close} className="pay-editor" aria-labelledby="pay-edit-title">
    <div className="section-heading"><h2 id="pay-edit-title">Edit execution</h2>
      <button className="icon-button" onClick={close} aria-label="Close editor"><X size={18}/></button></div>
    <p>{lab[scenario.id].name} · {rails[scenario.intent.protocol]}</p>
    <div className="pay-node"><span className="eyebrow">Original mandate</span>
      <p>{scenario.intent.payee_id}</p>Up to {money(scenario.intent.max_amount, scenario.intent.currency)} · {scenario.intent.intent}</div>
    <form className="stack" onSubmit={e => { e.preventDefault(); submit({...scenario, execution}); close(); }}>
      <label>Execution payee<input required value={execution.payee_id} onChange={e => setExecution({...execution, payee_id: e.target.value})}/></label>
      <label>Amount ({execution.currency})<input required type="number" min="0.01" step="0.01" value={execution.amount || ''} onChange={e => setExecution({...execution, amount: Number(e.target.value)})}/></label>
      <label>Payment direction<select value={execution.intent} onChange={e => setExecution({...execution, intent: e.target.value as 'push' | 'collect'})}>
        <option value="push">Push payment</option><option value="collect">Collect request</option>
      </select></label>
      <button className="button button-primary">Sign original and verify execution <ArrowUpRight size={15}/></button>
    </form>
  </dialog>;
}

function Pipeline({ tx, busy }: {tx?: Transaction; busy: boolean}) {
  return <section className="panel pay-pipeline" aria-busy={busy}>
    <div className="section-heading"><div><h2>Verification pipeline</h2>
      <p>{busy ? 'Verifying execution…' : tx ? rails[tx.protocol] + ' · ' + tx.latency_ms + ' ms pipeline · ' + tx.integrity_ms + ' ms integrity check' : 'Run a scenario to inspect a signed decision.'}</p></div>
      {tx && <strong role="status" className={'pay-decision ' + tx.decision}>{tx.decision}</strong>}</div>
    {tx?.reviewed_at_ms && <p className="small">Original check below placed a hold. {tx.reviewer_id ? 'Reviewer decision' : 'Automatic expiry'} at {new Date(tx.reviewed_at_ms).toLocaleTimeString()} · {tx.decision}</p>}
    <ol key={tx?.tx_id}>{(Object.keys(stages) as (keyof typeof stages)[]).map(stage => {
      const result = tx?.stages.find(s => s.stage === stage);
      return <li key={stage} className={result?.status}><span>{stage}</span><strong>{stages[stage]}</strong>
        <small>{result ? result.status + ' · ' + result.latency_ms + ' ms' : '—'}</small></li>;
    })}</ol>
    {tx && <div className="pay-target"><strong>{money(tx.amount, tx.currency)}</strong> → {tx.payee_id}
      <p>Mandate · {tx.mandate.payee_id} · max {money(tx.mandate.max_amount, tx.mandate.currency)}</p>
      <div className="row">{tx.reason_codes.map(code => <span className="pay-reason" key={code}>{code.replaceAll('_',' ')}</span>)}</div>
    </div>}
    <div className="section-heading"><h2>Risk factors</h2><strong>{tx ? tx.risk_score + ' / 100' : '—'}</strong></div>
    <div className="pay-factors">{(Object.keys(factors) as (keyof typeof factors)[]).map(k => {
      const value = tx?.factors[k];
      return <div key={k}><span>{factors[k]}</span><b>{value ?? '—'}</b><i><span style={{width:(value ?? 0) + '%'}}/></i></div>;
    })}</div>
    {tx && <div className="pay-proof">
      <details><summary>Ed25519 receipt #{tx.receipt.seq}</summary><pre>{JSON.stringify(tx.receipt, null, 2)}</pre></details>
      <button className="icon-button" title="Download proof JSON" aria-label="Download proof JSON" onClick={() => saveProof(tx)}><Download size={16}/></button>
    </div>}
  </section>;
}

export default function PaymentFirewall({ health }: {health?: Health}) {
  const { user, token } = useAuth();
  const [params, setParams] = useSearchParams();
  const id = params.get('tx');
  const [editing, setEditing] = useState<Scenario>();
  const [reviewed, setReviewed] = useState<Transaction>();
  const metrics = usePayments<Metrics>('metrics', 5000);
  const scenarios = usePayments<{items: Scenario[]}>('scenarios');
  const network = usePayments<RiskGraph>('mule-graph');
  const recent = usePayments<Transactions>('transactions?limit=10', 4000);
  const selection = usePayments<Transactions>('transactions?tx_id=' + encodeURIComponent(id ?? ''), 4000, !!id);
  const check = useVerification();
  const operator = user?.role === 'EMPLOYEE';
  const selected = id ? [reviewed, ...(selection.data?.items ?? []), ...(recent.data?.items ?? []), check.data].find(x => x?.tx_id === id) : recent.data?.items[0];
  const tx = check.isPending ? undefined : selected;
  const error = check.error || metrics.error || scenarios.error || network.error || recent.error || selection.error;
  function run(scenario: Scenario) {
    check.mutate(scenario, {onSuccess: result => setParams({tx:result.tx_id}, {replace:true})});
  }
  return <main className="page pay-page">
    <header className="page-header"><div><h1>Payment &amp; Agent Firewall</h1>
      <p>Verify an execution against a signed mandate. Synthetic payments only. No funds move.</p></div>
      <Link className="button" to="/playground"><Braces size={16}/> API playground</Link></header>
    <CommandCenter key={user?.id} token={token!} tenant={user?.is_demo?'sandbox':'local'} writable={false}>
    <MetricsStrip data={metrics.isError ? undefined : metrics.data}/>
    {health?.fastapi === 'DEGRADED' && <p className="error" role="alert">Service degraded. Check system diagnostics before submitting a payment.</p>}
    {error && <div className="error" role="alert">{error.message}</div>}
    <section className="pay-lab">
      <div className="section-heading"><h2>Live attack lab</h2>
        <p>{operator ? 'Run a scenario or edit the execution.' : 'Use Security Operator to run a check.'}</p></div>
      <div className="pay-cases">{scenarios.data?.items.map(s => {
        const { icon: Icon, name, detail } = lab[s.id];
        return <article key={s.id} className={'pay-case ' + s.id}>
          <button disabled={check.isPending || !operator} onClick={() => run(s)} aria-label={'Run ' + name}>
            <span className="pay-case-head"><Icon size={21}/>{rails[s.intent.protocol]}</span>
            <strong>{name}</strong><small>{detail}</small>
            <span className="pay-run"><Play size={12}/>{check.isPending && check.variables.id === s.id ? 'Checking…' : 'Run ' + money(s.execution.amount,s.execution.currency)}</span>
          </button>
          <button aria-label={'Edit ' + name} className="icon-button" title="Edit execution" disabled={check.isPending || !operator} onClick={() => setEditing(s)}><PencilLine size={15}/></button>
        </article>;
      })}</div>
    </section>
    {editing && <EditDrawer scenario={editing} close={() => setEditing(undefined)} submit={run}/>}
    {tx?.decision === 'STEP_UP_HOLD' && <section className="panel pay-hold">
      <h2>{money(tx.amount, tx.currency)} → {tx.payee_id}</h2>
      <p>{tx.actor_id} · {tx.reason_codes.join(' / ')}</p>
      <PaymentReview key={tx.tx_id} tx={tx} onReview={setReviewed}/>
    </section>}
    {id && !tx && !check.isPending && selection.isSuccess && <p role="status">This transaction is unavailable for your account.</p>}
    <div className="pay-split">
      <Pipeline tx={tx} busy={check.isPending}/>
      <MuleGraph key={tx?.tx_id} graph={tx?.graph_path ?? network.data} example={!tx}/>
    </div>
    <section className="panel"><div className="section-heading"><h2>Recent checks</h2><small>Latest 10</small></div>
      <div className="table-wrap"><table className="pay-table"><thead><tr><th>Time</th><th>Rail</th><th>Payee</th><th>Amount</th><th>Decision</th><th>Latency</th></tr></thead>
        <tbody>{recent.data?.items.map(item => <tr key={item.tx_id}>
          <td>{new Date(item.created_at_ms).toLocaleTimeString()}</td><td>{rails[item.protocol]}</td>
          <td><Link className="token" to={'/firewall?tx=' + item.tx_id} onClick={() => window.scrollTo({top:0})}>{item.payee_id} ↗</Link></td>
          <td>{money(item.amount, item.currency)}</td><td><span className={'pay-decision ' + item.decision}>{item.decision}</span></td><td>{item.latency_ms} ms</td>
        </tr>)}</tbody>
      </table></div>
      {recent.data?.total === 0 && <p className="empty-state">Run a scenario to record your first check.</p>}
    </section>
    </CommandCenter>
  </main>;
}
