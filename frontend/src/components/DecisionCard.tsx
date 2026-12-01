import { useEffect, useState } from 'react';
import { AlertTriangle, ArrowUpRight, CheckCircle2, Clock3, ShieldCheck } from 'lucide-react';
import { api } from '../api/client';
import type { Health, RequestView } from '../api/types';

const LABELS: Record<string, string> = {
  SUBMITTED: 'Inspection in progress', BLOCKED_PRECHECK: 'Blocked by local checks', BLOCKED_LOCAL_AI: 'Local classifier could not approve',
  BLOCKED_POLICY: 'Blocked by policy', PENDING_APPROVAL: 'Awaiting independent review', REJECTED_BY_HUMAN: 'Rejected by reviewer',
  EXPIRED: 'Review window expired', APPROVED_ROUTING: 'Approved · routing', COMPLETED: 'Draft available',
  BLOCKED_OUTPUT_GUARDRAIL: 'Draft blocked by output checks', CLOUD_ERROR: 'Cloud provider unavailable', INTERNAL_ERROR: 'Inspection interrupted',
};

/** Countdown is derived from backend time; absent health leaves it unavailable. */
export function useServerClock(token: string | null): number | null {
  const [offset, setOffset] = useState<number | null>(null);
  const [local, setLocal] = useState(Date.now());
  useEffect(() => {
    let alive = true;
    setOffset(null);
    if (!token) return;
    const update = async () => {
      try {
        const health = await api<Health>(token, '/health');
        if (alive) { const receivedAt = Date.now(); setLocal(receivedAt); setOffset(health.server_time_ms - receivedAt); }
      } catch { if (alive) setOffset(null); }
    };
    void update();
    const poll = window.setInterval(() => void update(), 30000);
    const ticker = window.setInterval(() => setLocal(Date.now()), 1000);
    return () => { alive = false; window.clearInterval(poll); window.clearInterval(ticker); };
  }, [token]);
  return offset === null ? null : local + offset;
}

export default function DecisionCard({ request, now, policyLabel }: { request: RequestView; now: number | null; policyLabel?: string }) {
  const remaining = request.expires_at_ms == null || now === null ? null : Math.max(0, Math.ceil((request.expires_at_ms - now) / 1000));
  const variant = request.decision === 'BLOCK' ? 'danger' : request.decision === 'REDACT' ? 'warning' : 'success';
  return <section className="ic-panel ic-verdict" aria-live="polite">
    <div className="ic-section-head"><div><h2>Inspection verdict</h2><p>Deterministic policy decision</p></div><span className={`ic-tag ${variant}`}>{request.decision ?? 'PENDING'}</span></div>
    <div className="ic-verdict-main"><span className={`ic-verdict-icon ${variant}`}>{request.decision === 'BLOCK' ? <AlertTriangle size={21}/> : <ShieldCheck size={21}/>}</span><div><strong>{LABELS[request.state] ?? request.state}</strong><p>{request.state === 'PENDING_APPROVAL' ? 'No cloud request has been sent. A separate reviewer must decide.' : 'Status reflects the last recorded request state.'}</p></div></div>
    <div className="ic-meta-grid">
      <div><span>Request ID</span><strong className="mono">{request.request_id}</strong></div>
      <div><span>Policy version</span><strong>{policyLabel ?? 'Snapshot version unavailable'}</strong></div>
      <div><span>Policy hash</span><strong className="mono">{request.policy_hash}</strong></div>
      <div><span>Local model risk</span><strong>{request.local_risk ?? 'Not run'}</strong></div>
      <div><span>Human gate</span><strong>{request.state === 'PENDING_APPROVAL' ? remaining === null ? 'Awaiting review · server time unavailable' : `Awaiting review · ${remaining}s` : request.reviewed_at_ms != null ? 'Reviewed' : 'Not run'}</strong></div>
      <div><span>Cloud intent</span><strong>{request.cloud_attempted ? 'Recorded' : 'Not recorded'}</strong></div>
      <div><span>Provider response</span><strong>{request.provider_response_received ? 'Received' : 'Not received'}</strong></div>
    </div>
    {request.reason_codes.length > 0 && <div className="ic-reasons"><span>Reason codes</span><div>{request.reason_codes.map(reason => <span className="ic-tag neutral" key={reason}>{reason.replaceAll('_', ' ')}</span>)}</div></div>}
    <p className="ic-footnote"><Clock3 size={13}/> Countdown is informational; the server decides expiry. Model rationale is not stored.</p>
    {request.state === 'COMPLETED' && request.proposal && <div className="ic-draft"><div className="ic-draft-head"><CheckCircle2 size={16}/><strong>Draft · verified policy checks</strong><ArrowUpRight size={14}/></div><p>{request.proposal.summary}</p><small>{request.proposal.action.replaceAll('_', ' ')}</small></div>}
  </section>;
}
