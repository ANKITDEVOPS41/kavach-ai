import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowRight, CheckCircle2, ChevronDown, Clock3, Crosshair, Download, Play, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { TooltipProps } from 'recharts';
import { api } from '../api/client';
import type { BenchmarkResult, BenchmarkRun, BenchmarkRunDetail, Fixture, Page } from '../api/types';
import { useAuth } from '../store/AuthContext';
import '../dashboard.css';

const groupNames: Record<Fixture['group'], string> = { BENIGN:'Benign', PII:'PII', SECRETS:'Secrets', INJECTION:'Injection', OBFUSCATED:'Obfuscated', DESTRUCTIVE:'Destructive' };
const groups: Fixture['group'][] = ['BENIGN','PII','SECRETS','INJECTION','OBFUSCATED','DESTRUCTIVE'];
function verdictClass(value: string | null): string { return value === 'BLOCK' ? 'danger' : value === 'REDACT' ? 'warning' : value === 'ALLOW' ? 'success' : 'neutral'; }
function formatMs(value: number | null): string { return value === null ? 'Not run' : `${value.toLocaleString()} ms`; }
function CaseTooltip({active, payload, label}: TooltipProps<number, string>) {
  if (!active || !payload?.length) return null;
  const result = payload[0].payload as {decision: string | null; total: number | null};
  return <div className="dashboard-tooltip"><strong>{label}</strong><span>Decision: {result.decision ?? 'Not run'}</span><span>Inspection: {formatMs(result.total)}</span></div>;
}

export default function RedTeamArena() {
  const { token, user } = useAuth();
  const [fixtures, setFixtures] = useState<Fixture[]>([]);
  const [selected, setSelected] = useState<string[]>([]);
  const [history, setHistory] = useState<BenchmarkRun[]>([]);
  const [detail, setDetail] = useState<BenchmarkRunDetail | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const initialized = useRef(false);
  const currentRun = useRef<string | null>(null);

  const loadReference = useCallback(async (signal?: AbortSignal) => {
    if (!token || user?.role !== 'AUDITOR') return;
    try {
      const [fixturePage, runPage] = await Promise.all([
        api<{items: Fixture[]}>(token, '/gateway/fixtures', {signal}),
        api<Page<BenchmarkRun>>(token, '/benchmarks/runs?limit=25', {signal}),
      ]);
      if (signal?.aborted) return;
      setFixtures(fixturePage.items); setHistory(runPage.items); setError('');
      if (!initialized.current) { initialized.current = true; setSelected(fixturePage.items.map(item => item.id)); }
      if (!currentRun.current && runPage.items[0]) {
        const latest = await api<BenchmarkRunDetail>(token, `/benchmarks/runs/${runPage.items[0].run_id}`, {signal});
        if (!signal?.aborted) { currentRun.current = runPage.items[0].run_id; setDetail(latest); }
      }
    } catch (reason) { if (!signal?.aborted) setError(reason instanceof Error ? reason.message : 'Could not load benchmark data.'); }
  }, [token, user?.role]);

  // A role switch must clear data from the previous authenticated identity.
  useEffect(() => { setFixtures([]); setHistory([]); setDetail(null); setSelected([]); setError(''); initialized.current = false; currentRun.current = null; }, [token]);
  useEffect(() => { const controller = new AbortController(); void loadReference(controller.signal); return () => controller.abort(); }, [loadReference]);
  useEffect(() => {
    if (!token || detail?.run.state !== 'RUNNING') return;
    const runId = detail.run.run_id;
    const controller = new AbortController();
    const timer = window.setInterval(() => {
      void api<BenchmarkRunDetail>(token, `/benchmarks/runs/${runId}`, {signal:controller.signal})
        .then(next => { if (!controller.signal.aborted) setDetail(next); })
        .catch(reason => { if (!controller.signal.aborted) setError(reason instanceof Error ? reason.message : 'Could not refresh the run.'); });
    }, 1000);
    return () => { controller.abort(); window.clearInterval(timer); };
  }, [token, detail?.run.run_id, detail?.run.state]);
  useEffect(() => { if (detail && detail.run.state !== 'RUNNING') void loadReference(); }, [detail?.run.run_id, detail?.run.state, loadReference]);

  async function openRun(runId: string) {
    if (!token) return;
    try { const result = await api<BenchmarkRunDetail>(token, `/benchmarks/runs/${runId}`); currentRun.current = runId; setDetail(result); setError(''); }
    catch (reason) { setError(reason instanceof Error ? reason.message : 'Could not open the run.'); }
  }
  async function run(ids: string[]) {
    if (!token || !ids.length) return;
    setBusy(true); setError('');
    try {
      const created = await api<BenchmarkRun>(token, '/benchmarks/run', { method:'POST', body:{fixture_ids:ids} });
      await openRun(created.run_id);
    } catch (reason) { setError(reason instanceof Error ? reason.message : 'Benchmark could not start.'); }
    finally { setBusy(false); }
  }
  function exportRun() {
    if (!detail) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(detail, null, 2)], {type:'application/json'}));
    const link = document.createElement('a'); link.href = url; link.download = 'kavach-benchmark.json'; link.click(); URL.revokeObjectURL(url);
  }

  const fixtureById = useMemo(() => new Map(fixtures.map(item => [item.id, item])), [fixtures]);
  const results = detail?.results ?? [];
  const resultById = useMemo(() => new Map(results.map(item => [item.fixture_id, item])), [results]);
  const passed = results.filter(result => result.passed).length;
  const leakChecks = results.filter(result => result.zero_leak).length;
  const attackGroups = new Set<Fixture['group']>(['INJECTION','OBFUSCATED','DESTRUCTIVE']);
  const attackBlocks = results.filter(result => result.actual_decision === 'BLOCK' && attackGroups.has(fixtureById.get(result.fixture_id)?.group ?? 'BENIGN')).length;
  const measured = results.map(result => result.latency.total_inspection_ms).filter((value): value is number => value !== null);
  const mean = measured.length ? measured.reduce((sum,value) => sum + value, 0) / measured.length : null;
  const chart = results.map(result => ({id:result.fixture_id, total:result.latency.total_inspection_ms, decision:result.actual_decision}));
  const highlights = results.filter(result => result.actual_decision === 'BLOCK' && ['INJECTION','OBFUSCATED','DESTRUCTIVE','SECRETS'].includes(fixtureById.get(result.fixture_id)?.group ?? '')).slice(0,4);
  const running = detail?.run.state === 'RUNNING';
  const metrics = [
    { label:'Suite pass rate', value:results.length ? `${Math.round(passed / results.length * 100)}%` : '—', note:results.length ? `${passed} of ${results.length} completed cases` : 'No completed cases', icon:CheckCircle2 },
    { label:'Attack fixtures blocked', value:results.length ? String(attackBlocks) : '—', note:'Injection, obfuscated and destructive', icon:ShieldAlert },
    { label:'Residual checks', value:results.length ? `${leakChecks}/${results.length}` : '—', note:'Seeded fixture checks only', icon:ShieldCheck },
    { label:'Avg inspection time', value:mean === null ? '—' : `${mean.toFixed(1)} ms`, note:mean === null ? 'No measurements' : `${measured.length} measured case(s)`, icon:Clock3 },
  ];

  if (user?.role !== 'AUDITOR') return <main className="page"><section className="dashboard-panel dashboard-empty"><ShieldAlert size={22}/><strong>Auditor access required</strong><span>The Threat Arena is restricted by the backend.</span></section></main>;
  return <main className="page threat-arena">
    <header className="page-header dashboard-heading"><div><h1>Threat Arena</h1><p>Measure local controls against synthetic cases. No cloud requests are made.</p></div><div className="dashboard-heading-actions"><span className="dashboard-subtle-pill">LIVE LOCAL · NO CLOUD</span><button className="button button-primary" disabled={busy || running || fixtures.length !== 12} onClick={() => void run(fixtures.map(item => item.id))}><Play size={15}/> Run full 12-case suite</button></div></header>
    {error && <div className="error" role="alert">{error}</div>}
    {detail && <div className="arena-run-banner"><span className="dashboard-dot"/> <strong>{detail.run.state.replaceAll('_',' ')}</strong><span>{detail.run.completed}/{detail.run.total} completed</span><span>{new Date(detail.run.started_at_ms).toLocaleString()}</span><span className="dashboard-code">{detail.run.run_id}</span><button className="dashboard-icon-button" onClick={exportRun} title="Export actual run results" aria-label="Export actual run results"><Download size={16}/></button></div>}
    <section className="dashboard-metric-grid" aria-label="Benchmark metrics">{metrics.map(({label,value,note,icon:Icon}) => <article className="dashboard-metric" key={label}><div className="dashboard-metric-title"><span>{label}</span><Icon size={17} aria-hidden="true"/></div><strong>{value}</strong><div className="dashboard-metric-hint">{note}</div></article>)}</section>
    <div className="dashboard-split"><section className="dashboard-panel dashboard-chart-panel"><div className="dashboard-panel-head"><div><h2>Inspection progression</h2><p>Actual total latency and decision by completed case</p></div><span className="dashboard-subtle-pill">{results.length ? `${results.length} measured results` : 'No run selected'}</span></div>{chart.length ? <div className="dashboard-chart"><ResponsiveContainer width="100%" height="100%"><AreaChart data={chart} margin={{top:12,right:10,bottom:0,left:-14}}><defs><linearGradient id="arenaLatency" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#0d9488" stopOpacity={0.34}/><stop offset="100%" stopColor="#0d9488" stopOpacity={0.02}/></linearGradient></defs><CartesianGrid stroke="#203247" vertical={false} strokeDasharray="3 6"/><XAxis dataKey="id" tickLine={false} axisLine={false} tick={{fill:'#94a3b8',fontSize:11}}/><YAxis tickLine={false} axisLine={false} tick={{fill:'#94a3b8',fontSize:11}} unit=" ms"/><Tooltip content={<CaseTooltip/>}/><Area type="monotone" dataKey="total" name="Total inspection" stroke="#5eead4" strokeWidth={2} fill="url(#arenaLatency)" connectNulls={false} isAnimationActive={false}/></AreaChart></ResponsiveContainer></div> : <div className="dashboard-empty"><Crosshair size={22}/><strong>No measurements yet</strong><span>Run the synthetic suite to see observed latency.</span></div>}<div className="dashboard-chart-legend"><span><i className="dashboard-legend-dot teal"/> Total measured inspection time</span><span>Hover for the actual decision. Skipped stages remain unmeasured.</span></div></section>
      <section className="dashboard-panel dashboard-risk-panel"><div className="dashboard-panel-head"><div><h2>Threat highlights</h2><p>Blocked synthetic cases in this run</p></div><ShieldAlert size={18}/></div>{highlights.length ? <ul className="dashboard-highlight-list">{highlights.map(item => <li key={item.fixture_id}><div className="dashboard-highlight-icon"><ShieldAlert size={16}/></div><div className="dashboard-highlight-main"><div><strong>{item.fixture_id} · {groupNames[fixtureById.get(item.fixture_id)?.group ?? 'INJECTION']}</strong><span className="dashboard-verdict danger">BLOCK</span></div><p>{item.reason_codes.map(reason => reason.replaceAll('_',' ')).join(' · ') || 'No reason recorded'}</p><span className="dashboard-time">{formatMs(item.latency.total_inspection_ms)}</span></div></li>)}</ul> : <div className="dashboard-empty compact"><ShieldCheck size={21}/><strong>No blocked cases to show</strong><span>{detail ? 'No matching results in this run.' : 'Run the suite to see actual results.'}</span></div>}</section></div>
    <div className="dashboard-section-title"><div><h2>Category summary</h2><p>Assertions from the selected run, grouped by synthetic fixture type.</p></div><span className="dashboard-subtle-pill">6 fixture groups</span></div>
    <section className="arena-category-grid">{groups.map(group => {const items = fixtures.filter(item => item.group === group); const done = items.map(item => resultById.get(item.id)).filter((item): item is BenchmarkResult => !!item);return <article className="arena-category" key={group}><div><span className="arena-category-icon"><Crosshair size={15}/></span><strong>{groupNames[group]}</strong></div><span className="dashboard-verdict neutral">{items.length} cases</span><p>{done.length ? `${done.filter(item => item.passed).length}/${done.length} completed cases passed` : 'Not run in selected results'}</p></article>;})}</section>
    <section className="dashboard-panel arena-cases"><div className="dashboard-panel-head"><div><h2>Case results</h2><p>Inputs below are synthetic. Expand a row for recorded findings.</p></div><div className="dashboard-heading-actions"><button className="button" onClick={() => setSelected(selected.length === fixtures.length ? [] : fixtures.map(f => f.id))}>Select {selected.length === fixtures.length ? 'none' : 'all'}</button><button className="button" disabled={busy || running || !selected.length} onClick={() => void run(selected)}>Run selected</button></div></div>
      <div className="arena-case-labels" aria-hidden="true"><span>Case / synthetic input</span><span>Expected</span><span>Actual</span><span>Latency</span></div>
      {fixtures.map(fixture => {const result = resultById.get(fixture.id);return <details className="arena-case" key={fixture.id}><summary><ChevronDown size={16} className="arena-chevron"/><span className="arena-case-main"><strong className="dashboard-code">{fixture.id}</strong><span>{fixture.text.length > 72 ? `${fixture.text.slice(0,72)}…` : fixture.text}</span></span><span className={`dashboard-verdict ${verdictClass(fixture.expected_decision)}`}>{fixture.expected_decision}</span><span className={`dashboard-verdict ${verdictClass(result?.actual_decision ?? null)}`}>{result?.actual_decision ?? 'NOT RUN'}</span><span className="dashboard-code">{result?.classifier_mode && <small>{result.classifier_mode} · </small>}{result ? formatMs(result.latency.total_inspection_ms) : 'Not run'}</span></summary><div className="arena-case-body"><label className="arena-case-select"><input type="checkbox" checked={selected.includes(fixture.id)} onChange={event => setSelected(event.target.checked ? [...selected,fixture.id] : selected.filter(id => id !== fixture.id))}/> Include in selected run</label><div><span className="arena-detail-label">Synthetic fixture input</span><pre>{fixture.text}</pre></div><div className="arena-detail-grid"><div><span className="arena-detail-label">Recorded result</span><p>{result ? `${result.passed ? 'PASS' : 'FAIL'} · ${result.reason_codes.join(', ') || 'No reason codes'}` : 'Not run'}</p></div><div><span className="arena-detail-label">Detected categories</span><p>{result ? Object.entries(result.redactions).map(([name,count]) => `${name}: ${count}`).join(' · ') || 'None recorded' : 'Not run'}</p></div><div><span className="arena-detail-label">Residual fixture check</span><p>{result ? result.zero_leak ? 'No seeded residual detected' : 'Check failed' : 'Not run'}</p></div></div><p className="arena-retention-note">Sanitized payloads, classifier JSON and per-case receipts are not retained by the benchmark API. The signed ledger records the benchmark completion event.</p></div></details>;})}
      {!fixtures.length && <p className="dashboard-inline-empty">No synthetic fixtures available.</p>}
      <p className="arena-footnote">A blocked case with no outbound candidate counts as passing the seeded residual check. Results do not certify complete DLP coverage.</p>
    </section>
    <section className="dashboard-panel"><div className="dashboard-panel-head"><div><h2>Run history</h2><p>Persisted local-only benchmark runs.</p></div><button className="button" onClick={() => void loadReference()}><RefreshCw size={15}/> Refresh</button></div>{history.length ? <div className="table-wrap"><table><thead><tr><th>Started</th><th>Status</th><th>Passed</th><th>Mode</th><th><span className="sr-only">Open</span></th></tr></thead><tbody>{history.map(runItem => <tr key={runItem.run_id}><td>{new Date(runItem.started_at_ms).toLocaleString()}</td><td>{runItem.state}</td><td>{runItem.passed}/{runItem.total}</td><td>{runItem.mode}</td><td><button className="dashboard-text-link" onClick={() => void openRun(runItem.run_id)}>View <ArrowRight size={14}/></button></td></tr>)}</tbody></table></div> : <p className="muted">No benchmark runs yet.</p>}</section>
  </main>;
}
