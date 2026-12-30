import { useCallback, useEffect, useState } from 'react';
import { Check, ChevronLeft, ChevronRight, ClipboardCheck, EyeOff, LockKeyhole, Search, X } from 'lucide-react';
import { api, ApiError } from '../api/client';
import type { Page, PolicyView, RequestView } from '../api/types';
import { useAuth } from '../store/AuthContext';
import DecisionCard, { useServerClock } from '../components/DecisionCard';
import { PaymentQueue } from '../components/PaymentReview';
import ReceiptDrawer from '../components/ReceiptDrawer';
import '../inspector.css';

function countdown(expiry: number | null, now: number | null): string {
  if (expiry === null || now === null) return 'Server time unavailable';
  const seconds = Math.max(0, Math.ceil((expiry - now) / 1000));
  return seconds === 0 ? 'Expired' : `${Math.floor(seconds / 60)}m ${String(seconds % 60).padStart(2, '0')}s remaining`;
}

export default function ApprovalQueue() {
  const { token, user } = useAuth();
  const [page, setPage] = useState<Page<RequestView> | null>(null);
  const [activePolicy, setActivePolicy] = useState<PolicyView | null>(null);
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<RequestView | null>(null);
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<'ALL' | 'ALLOW' | 'REDACT'>('ALL');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [uncertainId, setUncertainId] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [listError, setListError] = useState('');
  const now = useServerClock(token);

  useEffect(() => {
    let alive = true;
    if (token) void api<PolicyView>(token, '/policies/active')
      .then(value => { if (alive) setActivePolicy(value); })
      .catch(() => { if (alive) setActivePolicy(null); });
    return () => { alive = false; };
  }, [token]);

  const load = useCallback(async () => {
    if (!token) return;
    try { const result = await api<Page<RequestView>>(token, `/approvals?limit=100&offset=${offset}`); setPage(result); setListError(''); }
    catch (failure) { setListError(failure instanceof Error ? failure.message : 'Could not load approvals.'); }
  }, [token, offset]);
  useEffect(() => { void load(); const timer = window.setInterval(() => void load(), 2000); return () => window.clearInterval(timer); }, [load]);
  useEffect(() => {
    if (!token || !selected || !['SUBMITTED', 'PENDING_APPROVAL', 'APPROVED_ROUTING'].includes(selected.state)) return;
    const controller = new AbortController();
    const timer = window.setInterval(() => {
      void api<RequestView>(token, `/gateway/requests/${selected.request_id}`, { signal: controller.signal })
        .then(value => { if (!controller.signal.aborted) { setSelected(value); if (value.state !== 'PENDING_APPROVAL') setUncertainId(id => id === value.request_id ? null : id); } })
        .catch(() => { if (!controller.signal.aborted) setListError('Could not refresh the selected request.'); });
    }, 2000);
    return () => { controller.abort(); window.clearInterval(timer); };
  }, [token, selected?.request_id, selected?.state]);

  async function decide(approve: boolean) {
    if (!token || !selected || busy || uncertainId === selected.request_id) return;
    if (approve && !window.confirm('Approve this sanitized payload for cloud transmission?')) return;
    const id = selected.request_id;
    setBusy(true); setError('');
    try {
      const result = await api<RequestView>(token, `/approvals/${id}/decision`, { method: 'POST', body: { approve, note }, timeoutMs: 70000 });
      setSelected(result); setNote(''); await load();
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Review failed.');
      if (failure instanceof ApiError && failure.status === 0) setUncertainId(id);
      await load();
      try { const latest = await api<RequestView>(token, `/gateway/requests/${id}`); setSelected(latest); if (latest.state !== 'PENDING_APPROVAL') setUncertainId(current => current === id ? null : current); }
      catch { /* Keep the last known state and do not retry the decision. */ }
    } finally { setBusy(false); }
  }

  if (user?.role !== 'APPROVER') return <p className="error" role="alert">Access denied. Reviewer role required.</p>;
  const items = page?.items ?? [];
  const term = query.trim().toLowerCase();
  const visible = items.filter(item => (filter === 'ALL' || item.decision === filter) && (!term || [item.request_id, item.submitter_id, item.policy_hash, ...Object.keys(item.redactions)].some(value => value.toLowerCase().includes(term))));
  const expired = selected?.expires_at_ms != null && now !== null && selected.expires_at_ms <= now;
  const selfReview = selected?.submitter_id === user.id;
  const uncertain = selected != null && uncertainId === selected.request_id;
  const canReview = selected?.state === 'PENDING_APPROVAL' && !busy && !uncertain && !expired && !selfReview && note.trim().length >= 10 && note.trim().length <= 300;
  return <main className="page ic-page">
    <header className="ic-page-header"><div><h1>Approval Control Center</h1><p>Review the exact sanitized payload before authorizing a cloud request.</p></div><span className="ic-header-tag"><ClipboardCheck size={15}/> {page ? `${page.total} pending` : 'Loading inbox'}</span></header>
    <PaymentQueue/>
    <div className="ic-separation"><LockKeyhole size={17}/><div><strong>Separation of duties</strong><span>Requests require a different authenticated reviewer. Original employee text is not available here.</span></div></div>
    {error && <div className="error" role="alert">{error}</div>}
    {listError && <div className="error" role="status">{listError}</div>}
    {uncertain && <div className="notice" role="status">The review outcome is unknown. The server may still be processing it; this view will refresh without retrying the decision.</div>}
    <div className="ic-review-layout">
      <section className="ic-panel ic-inbox"><div className="ic-section-head"><div><h2>Reviewer inbox</h2><p>Pending requests, ordered by submission</p></div><span className="ic-count">{page?.total ?? '—'}</span></div>
        <label className="sr-only" htmlFor="approval-search">Search visible requests</label><div className="ic-search"><Search size={15}/><input id="approval-search" value={query} onChange={event => setQuery(event.target.value)} placeholder="Search visible requests"/></div>
        <label className="sr-only" htmlFor="approval-filter">Filter by decision</label><select id="approval-filter" className="ic-filter" value={filter} onChange={event => setFilter(event.target.value as typeof filter)}><option value="ALL">All decisions</option><option value="ALLOW">Allow</option><option value="REDACT">Redact</option></select>
        <div className="ic-inbox-list">{visible.map(item => <button type="button" key={item.request_id} className={`ic-queue-item${selected?.request_id === item.request_id ? ' is-selected' : ''}`} onClick={() => { setSelected(item); setNote(''); setError(''); }}>
          <span className="ic-queue-top"><strong className="mono">{item.request_id.slice(0, 8)}</strong><span className={`ic-tag ${item.decision === 'REDACT' ? 'warning' : 'success'}`}>{item.decision}</span></span>
          <span>Requester {item.submitter_id.slice(0, 8)} · policy {item.policy_hash.slice(0, 10)}</span><small>{countdown(item.expires_at_ms, now)}</small>
        </button>)}{page && visible.length === 0 && <div className="ic-empty"><ClipboardCheck size={19}/><p>{items.length ? 'No visible requests match this filter.' : 'No requests are waiting for review.'}</p></div>}</div>
        {page && page.total > page.limit && <div className="ic-pagination"><span>Page {Math.floor(offset / page.limit) + 1} · search applies to this page</span><div><button className="ic-icon-button" type="button" aria-label="Previous page" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - page.limit))}><ChevronLeft size={17}/></button><button className="ic-icon-button" type="button" aria-label="Next page" disabled={offset + page.limit >= page.total} onClick={() => setOffset(offset + page.limit)}><ChevronRight size={17}/></button></div></div>}
      </section>
      <div className="ic-review-detail">{selected ? <>
        <section className="ic-panel"><div className="ic-section-head"><div><h2>Request review</h2><p className="mono">{selected.request_id}</p></div><span className={`ic-tag ${selected.decision === 'REDACT' ? 'warning' : 'success'}`}>{selected.decision ?? 'PENDING'}</span></div>
          <div className="ic-meta-grid"><div><span>Requester</span><strong className="mono">{selected.submitter_id}</strong></div><div><span>Reviewer</span><strong className="mono">{selected.reviewer_id ?? 'Not assigned'}</strong></div><div><span>Policy hash</span><strong className="mono">{selected.policy_hash}</strong></div><div><span>Review window</span><strong>{countdown(selected.expires_at_ms, now)}</strong></div></div>
          <div className="ic-review-comparison"><section className="ic-diff-column"><div className="ic-diff-heading"><span><EyeOff size={15}/> Original request</span></div><p className="ic-diff-text">Original employee text is not available to reviewers.</p></section><section className="ic-diff-column"><div className="ic-diff-heading"><span>Sanitized outbound payload</span></div><pre className="ic-diff-text mono">{selected.sanitized_payload ?? 'Unavailable'}</pre></section></div>
          <div className="ic-entity-row"><span>Detected entities</span>{Object.entries(selected.redactions).length ? Object.entries(selected.redactions).map(([category, count]) => <span className="ic-tag neutral" key={category}>{category.replaceAll('_', ' ')} <strong>{count}</strong></span>) : <span className="muted small">None</span>}</div>
          <p className="ic-footnote">Source metadata: {selected.spans.map(span => `${span.category} [${span.original_span.join(', ')}]`).join(' · ') || 'None'}</p>
          {selected.state === 'PENDING_APPROVAL' && <div className="ic-review-form"><label htmlFor="review-note">Reviewer comment <span className="muted">· required, 10–300 characters</span></label><textarea id="review-note" rows={4} minLength={10} maxLength={300} value={note} disabled={busy || uncertain} onChange={event => setNote(event.target.value)} placeholder="Explain the review decision…"/><div className="ic-review-actions"><button className="button button-danger" disabled={!canReview} onClick={() => void decide(false)}><X size={15}/> Reject request</button><button className="button button-primary ic-primary" disabled={!canReview} onClick={() => void decide(true)}><Check size={15}/> Approve cloud request</button></div>{selfReview && <p className="ic-inline-warning">You cannot review your own request.</p>}{expired && <p className="ic-inline-warning">This review window has expired.</p>}</div>}
        </section>
        <DecisionCard request={selected} now={now} policyLabel={activePolicy?.id === selected.policy_id ? `${activePolicy.document.profile_name} · v${activePolicy.document.version}` : undefined}/><ReceiptDrawer receipt={selected.receipt}/>
      </> : <section className="ic-panel ic-review-placeholder"><ClipboardCheck size={24}/><h2>Select a request</h2><p>Review its sanitized content, policy snapshot, and review deadline here.</p></section>}</div>
    </div>
  </main>;
}
