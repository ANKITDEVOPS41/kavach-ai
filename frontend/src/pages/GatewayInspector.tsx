import { useEffect, useRef, useState } from 'react';
import { ArrowRight, Eraser, FileSearch, ShieldCheck, Sparkles } from 'lucide-react';
import { api } from '../api/client';
import type { Fixture, PolicyView, RequestView } from '../api/types';
import { useAuth } from '../store/AuthContext';
import { useInspection } from '../store/InspectionContext';
import PipelineBar from '../components/PipelineBar';
import DiffViewer from '../components/DiffViewer';
import DecisionCard, { useServerClock } from '../components/DecisionCard';
import ReceiptDrawer from '../components/ReceiptDrawer';
import '../inspector.css';

const GROUPS = ['BENIGN', 'PII', 'SECRETS', 'INJECTION', 'OBFUSCATED', 'DESTRUCTIVE'] as const;
const ACTIVE = ['SUBMITTED', 'PENDING_APPROVAL', 'APPROVED_ROUTING'];

export default function GatewayInspector() {
  const { token } = useAuth();
  const { original, setOriginal, current, setCurrent } = useInspection();
  const [text, setText] = useState('');
  const [fixtures, setFixtures] = useState<Fixture[]>([]);
  const [activePolicy, setActivePolicy] = useState<PolicyView | null>(null);
  const [scenario, setScenario] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const pending = useRef<{ text: string; key: string } | null>(null);
  const now = useServerClock(token);

  useEffect(() => {
    let alive = true;
    if (token) {
      void api<{items: Fixture[]}>(token, '/gateway/fixtures')
        .then(value => { if (alive) setFixtures(value.items); })
        .catch(() => { if (alive) setFixtures([]); });
      void api<PolicyView>(token, '/policies/active')
        .then(value => { if (alive) setActivePolicy(value); })
        .catch(() => { if (alive) setActivePolicy(null); });
    }
    return () => { alive = false; };
  }, [token]);
  useEffect(() => () => { setOriginal(null); setCurrent(null); }, [setOriginal, setCurrent]);
  useEffect(() => {
    if (!token || !current || !ACTIVE.includes(current.state)) return;
    const controller = new AbortController();
    const timer = window.setInterval(() => {
      void api<RequestView>(token, `/gateway/requests/${current.request_id}`, { signal: controller.signal })
        .then(value => { if (!controller.signal.aborted) setCurrent(value); })
        .catch(() => { if (!controller.signal.aborted) setError('Could not refresh the request. Its server state may have changed.'); });
    }, 2000);
    return () => { controller.abort(); window.clearInterval(timer); };
  }, [token, current?.request_id, current?.state, setCurrent]);

  async function inspect() {
    if (!token || !text.trim() || busy) return;
    const attempt = pending.current?.text === text ? pending.current : { text, key: crypto.randomUUID() };
    pending.current = attempt;
    setOriginal(text);
    setCurrent(null);
    setError('');
    setBusy(true);
    try {
      const result = await api<RequestView>(token, '/gateway/inspect', { method: 'POST', body: { text: attempt.text }, headers: { 'Idempotency-Key': attempt.key }, timeoutMs: 55000 });
      setCurrent(result);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Inspection failed.');
    } finally { setBusy(false); }
  }

  function edit(value: string, selected: string | null = null) {
    setText(value); setScenario(selected); pending.current = null; setOriginal(null); setCurrent(null); setError('');
  }
  const redactions = current ? Object.entries(current.redactions).filter(([, count]) => count) : [];
  const waitingForCurrent = current != null && ACTIVE.includes(current.state);
  return <main className="page ic-page">
    <header className="ic-page-header"><div><h1>Gateway Inspector</h1><p>Inspect sensitive content inside your local trust boundary before a request can leave.</p></div><span className="ic-header-tag"><ShieldCheck size={15}/> Local inspection</span></header>

    <section className="ic-panel ic-editor">
      <div className="ic-section-head"><div><h2>Request workspace</h2><p>Try a synthetic scenario or enter text for inspection.</p></div><button className="ic-text-button" type="button" disabled={busy} onClick={() => edit('')}><Eraser size={15}/> Clear</button></div>
      {fixtures.length > 0 && <div className="ic-scenarios" aria-label="Synthetic scenarios">{GROUPS.map(group => {
        const items = fixtures.filter(item => item.group === group);
        return items.length ? <div className="ic-scenario-group" key={group}><span>{group.toLowerCase()}</span>{items.map(item => <button key={item.id} type="button" disabled={busy} className={`ic-scenario${scenario === item.id ? ' is-selected' : ''}`} aria-pressed={scenario === item.id} title={`Load ${item.group.toLowerCase()} fixture`} onClick={() => edit(item.text, item.id)}>{item.id}</button>)}</div> : null;
      })}</div>}
      <label className="ic-field-label" htmlFor="gateway-prompt">Request text</label>
      <textarea className="ic-prompt mono" id="gateway-prompt" rows={7} maxLength={8000} value={text} disabled={busy} onChange={event => edit(event.target.value)} placeholder="Paste a request for local inspection…" />
      <div className="ic-editor-footer"><span><ShieldCheck size={14}/> Inspection never sends content to the cloud.</span><button className="button button-primary ic-primary" type="button" disabled={busy || !text.trim() || waitingForCurrent} onClick={() => void inspect()}><FileSearch size={16}/>{busy ? 'Inspecting…' : pending.current && !current ? 'Retry same request' : 'Inspect request'}<ArrowRight size={15}/></button></div>
    </section>

    {error && <div className="error" role="alert">{error}{pending.current && !current && ' Retry without editing to reuse the same idempotency key.'}</div>}
    <PipelineBar request={current} busy={busy}/>
    {current && <>
      <section className="ic-panel ic-comparison"><div className="ic-section-head"><div><h2>Redaction review</h2><p>Compare what was entered with the sanitized candidate.</p></div><span className="ic-header-tag"><Sparkles size={14}/> {current.spans.length} {current.spans.length === 1 ? 'entity' : 'entities'}</span></div>
        <DiffViewer original={original} sanitized={current.sanitized_payload} spans={current.spans}/>
        {redactions.length > 0 && <div className="ic-entity-row"><span>Detected entities</span>{redactions.map(([category, count]) => <span className="ic-tag neutral" key={category}>{category.replaceAll('_', ' ')} <strong>{count}</strong></span>)}</div>}
      </section>
      <DecisionCard request={current} now={now} policyLabel={activePolicy?.id === current.policy_id ? `${activePolicy.document.profile_name} · v${activePolicy.document.version}` : undefined}/>
      <ReceiptDrawer receipt={current.receipt}/>
    </>}
  </main>;
}
