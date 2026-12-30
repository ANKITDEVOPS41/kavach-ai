import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity, ArrowDownRight, ArrowUpRight, Clock3, Database, FileSearch, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../api/client';
import type { Health, Page, PolicyView, RequestView, Telemetry } from '../api/types';
import { useAuth } from '../store/AuthContext';
import '../dashboard.css';

type Snapshot = { requests: Page<RequestView> | null; telemetry: Telemetry | null; health: Health | null; policy: PolicyView | null; pending: number | null };
const emptySnapshot: Snapshot = { requests: null, telemetry: null, health: null, policy: null, pending: null };
function stateClass(decision: string | null): string { return decision === 'BLOCK' ? 'danger' : decision === 'REDACT' ? 'warning' : decision === 'ALLOW' ? 'success' : 'neutral'; }
function labelState(value: string | null): string { return value?.replaceAll('_', ' ') ?? 'Awaiting inspection'; }

/** Uses the bounded API sample and only actual request and latency values. */
function requestActivity(requests: RequestView[]) {
  const days = new Map<string, { date: string; label: string; submissions: number; blocked: number; samples: number; totalMs: number }>();
  for (const request of requests) {
    const date = new Date(request.created_at_ms);
    if (!Number.isFinite(date.getTime())) continue;
    const key = `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
    const item = days.get(key) ?? { date: key, label: date.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }), submissions: 0, blocked: 0, samples: 0, totalMs: 0 };
    item.submissions += 1;
    if (request.decision === 'BLOCK') item.blocked += 1;
    if (request.latency.total_inspection_ms !== null) { item.samples += 1; item.totalMs += request.latency.total_inspection_ms; }
    days.set(key, item);
  }
  return [...days.values()].sort((a, b) => a.date.localeCompare(b.date)).map(item => ({ ...item, averageMs: item.samples ? Number((item.totalMs / item.samples).toFixed(1)) : null }));
}

export default function ExecutiveTelemetry() {
  const { token, user } = useAuth();
  const [snapshot, setSnapshot] = useState<Snapshot>(emptySnapshot);
  const [error, setError] = useState('');
  const [loadedAt, setLoadedAt] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const load = useCallback(async (signal?: AbortSignal) => {
    if (!token || !user) return;
    try {
      const [requests, health, policy, telemetry, approvals] = await Promise.all([
        api<Page<RequestView>>(token, '/gateway/requests?limit=100', { signal }),
        api<Health>(token, '/health', { signal }),
        api<PolicyView>(token, '/policies/active', { signal }),
        user.role === 'AUDITOR' ? api<Telemetry>(token, '/telemetry/summary', { signal }) : Promise.resolve(null),
        user.role === 'APPROVER' ? api<Page<RequestView>>(token, '/approvals?limit=1', { signal }) : Promise.resolve(null),
      ]);
      if (!signal?.aborted) { setSnapshot({ requests, health, policy, telemetry, pending: approvals?.total ?? null }); setLoadedAt(Date.now()); setError(''); }
    } catch (reason) { if (!signal?.aborted) setError(reason instanceof Error ? reason.message : 'Unable to load the latest activity.'); }
  }, [token, user]);
  useEffect(() => {
    setSnapshot(emptySnapshot); setLoadedAt(null); setError('');
    const controller = new AbortController(); void load(controller.signal);
    const timer = window.setInterval(() => void load(controller.signal), 5000);
    return () => { controller.abort(); window.clearInterval(timer); };
  }, [load]);
  async function refresh() { setBusy(true); try { await load(); } finally { setBusy(false); } }
  const requests = snapshot.requests?.items ?? [];
  const activity = useMemo(() => requestActivity(requests), [requests]);
  const highlights = requests.filter(item => item.decision === 'BLOCK' || item.decision === 'REDACT').slice(0, 4);
  const recent = requests.slice(0, 3);
  const recentPending = requests.filter(item => item.state === 'PENDING_APPROVAL').length;
  const pendingText = snapshot.pending !== null ? `${snapshot.pending} awaiting review` : snapshot.requests ? `${recentPending} pending in recent sample` : 'Pending status unavailable';
  const metrics = [
    { title: 'Total inspected', value: snapshot.telemetry?.total_inspected, hint: 'Operational inspections', icon: Database },
    { title: 'Threats blocked', value: snapshot.telemetry?.blocked_attacks, hint: 'Precheck attack detections', icon: ShieldAlert },
    { title: 'Entities redacted', value: snapshot.telemetry?.pii_entities_redacted, hint: 'Identity-category findings', icon: ShieldCheck },
    { title: 'Mean local latency', value: snapshot.telemetry?.mean_local_inspection_ms == null ? undefined : `${snapshot.telemetry.mean_local_inspection_ms.toFixed(1)} ms`, hint: 'Measured inspection time', icon: Clock3 },
  ];
  return <main className="page command-center">
    <header className="page-header dashboard-heading"><div><h1>Executive Telemetry</h1><p>Operational visibility across the local trust boundary.</p></div><div className="dashboard-heading-actions"><span className="dashboard-live"><span className={snapshot.health ? 'dashboard-dot' : 'dashboard-dot offline'} />{snapshot.health ? 'Live service data' : 'Connection unavailable'}</span><button type="button" className="button" disabled={busy} onClick={() => void refresh()}><RefreshCw size={15} /> Refresh</button></div></header>
    {error && <div className="error" role="alert">{error}{loadedAt !== null && <> · Last updated {new Date(loadedAt).toLocaleTimeString()}</>}</div>}
    <section className="dashboard-metric-grid" aria-label="Operational metrics">{metrics.map(({ title, value, hint, icon: Icon }) => <article className="dashboard-metric" key={title}><div className="dashboard-metric-title"><span>{title}</span><Icon size={17} aria-hidden="true" /></div><strong>{value ?? '—'}</strong><div className="dashboard-metric-hint">{snapshot.telemetry ? hint : user?.role === 'AUDITOR' ? 'Waiting for telemetry' : 'Auditor access required'}</div></article>)}</section>
    <div className="dashboard-split"><section className="dashboard-panel dashboard-chart-panel"><div className="dashboard-panel-head"><div><h2>Request activity</h2><p>Recent {snapshot.requests ? snapshot.requests.items.length : '—'} submissions · grouped by local day</p></div><span className="dashboard-subtle-pill">Last 100 requests</span></div>
      {activity.length ? <div className="dashboard-chart"><ResponsiveContainer width="100%" height="100%"><AreaChart data={activity} margin={{top:12,right:12,bottom:0,left:-20}}><defs><linearGradient id="commandVolume" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#0D9488" stopOpacity={0.35}/><stop offset="100%" stopColor="#0D9488" stopOpacity={0.02}/></linearGradient></defs><CartesianGrid stroke="#203247" vertical={false} strokeDasharray="3 6"/><XAxis dataKey="label" tickLine={false} axisLine={false} tick={{fill:'#94a3b8',fontSize:11}}/><YAxis yAxisId="requests" allowDecimals={false} tickLine={false} axisLine={false} tick={{fill:'#94a3b8',fontSize:11}}/><YAxis yAxisId="latency" orientation="right" tickLine={false} axisLine={false} tick={{fill:'#94a3b8',fontSize:11}} unit=" ms"/><Tooltip contentStyle={{background:'#101e2e',border:'1px solid #203247',borderRadius:10,color:'#e2e8f0'}} labelStyle={{color:'#e2e8f0'}}/><Area yAxisId="requests" type="monotone" dataKey="submissions" name="Submissions" stroke="#5eead4" strokeWidth={2} fill="url(#commandVolume)" isAnimationActive={false}/><Area yAxisId="latency" type="monotone" dataKey="averageMs" name="Mean inspection (ms)" stroke="#f59e0b" strokeWidth={1.5} fill="none" connectNulls={false} isAnimationActive={false}/></AreaChart></ResponsiveContainer></div> : <div className="dashboard-empty"><Activity size={22}/><strong>No request activity yet</strong><span>Run an inspection to see measured activity here.</span><Link className="dashboard-text-link" to="/inspect">Open Gateway Inspector <ArrowUpRight size={14}/></Link></div>}
      <div className="dashboard-chart-legend"><span><i className="dashboard-legend-dot teal"/> Submissions</span><span><i className="dashboard-legend-dot amber"/> Mean inspection latency</span><span>Sample is not a full history.</span></div></section>
      <section className="dashboard-panel dashboard-risk-panel"><div className="dashboard-panel-head"><div><h2>Escalation &amp; risk</h2><p>Recent blocks and redactions</p></div><ShieldAlert size={18} aria-hidden="true"/></div>{highlights.length ? <ul className="dashboard-highlight-list">{highlights.map(item => <li key={item.request_id}><div className="dashboard-highlight-icon"><ShieldAlert size={16}/></div><div className="dashboard-highlight-main"><div><strong>{item.decision === 'BLOCK' ? 'Request blocked' : 'Sensitive data redacted'}</strong><span className={`dashboard-verdict ${stateClass(item.decision)}`}>{item.decision}</span></div><p>{item.reason_codes.length ? item.reason_codes.map(labelState).join(' · ') : Object.keys(item.redactions).join(' · ') || labelState(item.state)}</p><span className="dashboard-time">{new Date(item.updated_at_ms).toLocaleString()}</span></div></li>)}</ul> : <div className="dashboard-empty compact"><ShieldCheck size={21}/><strong>No recent escalations</strong><span>{snapshot.requests ? 'No blocks or redactions in the loaded sample.' : 'Activity has not been loaded.'}</span></div>}</section></div>
    <div className="dashboard-section-title"><div><h2>Recent decisions</h2><p>Latest request states in the loaded sample.</p></div><span className="dashboard-subtle-pill">{pendingText}</span></div>
    {recent.length ? <section className="dashboard-recent-grid" aria-label="Recent decisions">{recent.map(item => <article className="dashboard-recent" key={item.request_id}><div className="dashboard-recent-top"><span className={`dashboard-verdict ${stateClass(item.decision)}`}>{item.decision ?? 'PENDING'}</span><span className="dashboard-time">{new Date(item.created_at_ms).toLocaleString()}</span></div><strong>{labelState(item.state)}</strong><span className="dashboard-code">{item.request_id}</span><div className="dashboard-recent-foot"><span>{Object.keys(item.redactions).length ? `${Object.values(item.redactions).reduce((total, value) => total + (value ?? 0), 0)} redaction(s)` : 'No redactions recorded'}</span>{item.decision === 'BLOCK' ? <ArrowDownRight size={15}/> : <ArrowUpRight size={15}/>}</div></article>)}</section> : <section className="dashboard-panel dashboard-inline-empty"><FileSearch size={20}/><div><strong>No decisions to display</strong><p>New requests appear here after local inspection.</p></div><Link className="button" to="/inspect">Inspect a request</Link></section>}
    <section className="dashboard-panel dashboard-system"><div><h2>Active policy &amp; system health</h2><p>Live configuration and integrity status from the local backend.</p></div><div className="dashboard-system-item"><span>Policy profile</span><strong>{snapshot.policy ? `${snapshot.policy.document.profile_name} · v${snapshot.policy.document.version}` : 'Unavailable'}</strong><small className="dashboard-code">{snapshot.policy?.policy_hash ?? 'No policy hash available'}</small></div><div className="dashboard-system-item"><span>Audit chain</span><strong>{snapshot.health?.audit.status ?? 'Unavailable'}</strong><small>{snapshot.health ? `${snapshot.health.audit.verified_entries} verified entries` : 'Not checked'}</small></div><div className="dashboard-system-item"><span>Local classifier</span><strong>{snapshot.health?.classifier_mode ?? 'Unavailable'}</strong><small>{snapshot.health?.classifier_mode?.startsWith('deterministic') ? 'Rule-based inspection' : snapshot.health?.ollama.model ?? 'Model not available'}</small></div></section>
  </main>;
}
