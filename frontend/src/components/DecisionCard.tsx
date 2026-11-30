import type { RequestView } from '../api/types'

const LABELS: Record<string, string> = {
  SUBMITTED: 'Inspection in progress', BLOCKED_PRECHECK: 'Blocked by local checks',
  BLOCKED_LOCAL_AI: 'Local classifier could not approve', BLOCKED_POLICY: 'Blocked by policy',
  PENDING_APPROVAL: 'Awaiting human review', REJECTED_BY_HUMAN: 'Rejected by reviewer',
  EXPIRED: 'Review window expired', APPROVED_ROUTING: 'Approved · routing',
  COMPLETED: 'Draft available', BLOCKED_OUTPUT_GUARDRAIL: 'Draft blocked by output checks',
  CLOUD_ERROR: 'Cloud provider unavailable', INTERNAL_ERROR: 'Inspection interrupted',
}

export default function DecisionCard({ request, now }: { request: RequestView; now: number }) {
  const remaining = request.expires_at_ms == null ? null : Math.max(0, Math.ceil((request.expires_at_ms - now) / 1000))
  return (
    <section className="panel" aria-live="polite">
      <div className="row"><h2>Policy decision</h2><span className={`status status-${(request.decision ?? 'pending').toLowerCase()}`}>{request.decision ?? 'PENDING'}</span></div>
      <p><strong>{LABELS[request.state] ?? request.state}</strong></p>
      {request.state === 'PENDING_APPROVAL' && remaining !== null && <p className="muted">Review expires in {remaining}s. Server time is authoritative.</p>}
      {request.reason_codes.length > 0 && <p className="muted">{request.reason_codes.map((reason) => reason.replaceAll('_', ' ')).join(' · ')}</p>}
      <dl className="timing-list">
        <div><dt>Request</dt><dd className="mono">{request.request_id}</dd></div>
        <div><dt>Policy hash</dt><dd className="mono">{request.policy_hash}</dd></div>
        <div><dt>Cloud dispatch intent</dt><dd>{request.cloud_attempted ? 'Recorded' : 'Not recorded'}</dd></div>
        <div><dt>Provider response</dt><dd>{request.provider_response_received ? 'Received' : 'Not received'}</dd></div>
      </dl>
      {request.state === 'COMPLETED' && request.proposal && <div className="notice"><h3>Verified policy checks</h3><p>{request.proposal.summary}</p><p className="muted">{request.proposal.action.replaceAll('_', ' ')}</p></div>}
    </section>
  )
}
