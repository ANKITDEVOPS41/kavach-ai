import { useCallback, useEffect, useState } from 'react';
import { Copy, FileCode2, LockKeyhole, Plus, ShieldCheck } from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../store/AuthContext';
import '../governance.css';

type Document = {profile_name:string;version:number;enabled_categories:string[];custom_deny_keywords:string[];max_payload_length:number;require_human_approval:'ALWAYS'|'REDACT_ONLY';allow_cloud_egress:boolean;max_entropy_threshold:number;separation_of_duties:boolean;strict_numeric:boolean};
type Policy = {id:string;document:Document;policy_hash:string;active:boolean;created_at_ms:number};
type PolicyPage = {items:Policy[];total:number;offset:number;limit:number};
const categories = ['AADHAAR','ACCOUNT','AWS_KEY','CARD','EMAIL','ENTROPY_SECRET','GITHUB_PAT','GOOGLE_KEY','IBAN','JWT','LABELED_SECRET','PAN','PHONE_IN','PRIVATE_KEY','SSN','UPI'];
const message = (error:unknown) => error instanceof Error ? error.message : 'The request failed.';

export default function PolicyStudio() {
  const {token,user} = useAuth();
  const [policies,setPolicies] = useState<Policy[]>([]);
  const [active,setActive] = useState<Policy|null>(null);
  const [draft,setDraft] = useState<Document|null>(null);
  const [keywords,setKeywords] = useState('');
  const [yaml,setYaml] = useState('');
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState('');
  const [notice,setNotice] = useState('');
  const load = useCallback(async () => {
    if (!token) return;
    try {
      const current = await api<Policy>(token, '/policies/active');
      const all:Policy[] = [];
      let offset = 0;
      while (true) {
        const page = await api<PolicyPage>(token, `/policies?offset=${offset}&limit=100`);
        all.push(...page.items); offset += page.items.length;
        if (offset >= page.total || !page.items.length) break;
      }
      setActive(current); setPolicies(all); setError('');
    } catch(e) {setError(message(e));}
  },[token]);
  useEffect(() => { void load(); },[load]);
  function clone(item:Policy) {
    const next = Math.max(0, ...policies.filter(p => p.document.profile_name === item.document.profile_name).map(p => p.document.version)) + 1;
    setDraft({...item.document,version:next,enabled_categories:[...item.document.enabled_categories],custom_deny_keywords:[...item.document.custom_deny_keywords],require_human_approval:'ALWAYS',separation_of_duties:true});
    setKeywords(item.document.custom_deny_keywords.join('\n')); setNotice(''); setError('');
  }
  async function save() {
    if (!token || !draft) return; setBusy(true); setError(''); setNotice('');
    try {
      const doc = {...draft,custom_deny_keywords:keywords.split('\n').map(k => k.trim()).filter(Boolean)};
      const created = await api<Policy>(token, '/policies', {method:'POST',body:doc});
      setNotice(`Saved version ${created.document.version}; it is not active. Hash: ${created.policy_hash}`); setDraft(null); await load();
    } catch(e) {setError(message(e));} finally {setBusy(false);}
  }
  async function importPolicy() {
    if (!token || !yaml.trim()) return; setBusy(true); setError(''); setNotice('');
    try {const created = await api<Policy>(token, '/policies/import', {method:'POST',body:{yaml_text:yaml}}); setNotice(`Imported ${created.document.profile_name} v${created.document.version}; activation is separate. Hash: ${created.policy_hash}`); setYaml(''); await load();}
    catch(e) {setError(message(e));} finally {setBusy(false);}
  }
  async function activate(item:Policy) {
    if (!token || !window.confirm(`Activate ${item.document.profile_name} v${item.document.version}? Existing pending requests using another policy must be inspected again before approval.`)) return;
    setBusy(true); setError(''); setNotice('');
    try {const changed = await api<Policy>(token, `/policies/${item.id}/activate`, {method:'POST',body:{}}); setNotice(`Activated ${changed.document.profile_name} v${changed.document.version}. Hash: ${changed.policy_hash}`); await load();}
    catch(e) {setError(message(e));} finally {setBusy(false);}
  }
  if(user?.role !== 'AUDITOR') return <p role="alert">Access denied. Auditor role required.</p>;
  return <main className="page governance-page"><header className="page-header"><div><div className="gov-kicker"><FileCode2 size={14}/> POLICY AS CODE</div><h1>Policy Studio</h1><p>Define the guardrails. Each saved version is immutable and independently activated.</p></div><button className="button" onClick={() => void load()}>Refresh policies</button></header>
    {error && <div role="alert" className="error">{error}</div>}{notice && <div role="status" className="gov-notice">{notice}</div>}
    <section className="panel active-policy"><div className="active-policy-icon"><ShieldCheck size={21}/></div><div className="active-policy-body"><div className="gov-kicker">CURRENTLY ENFORCED</div>{active ? <><h2>{active.document.profile_name} <span>v{active.document.version}</span></h2><p>{active.document.allow_cloud_egress ? 'Cloud egress enabled after reviewer approval' : 'Application cloud egress disabled'} · Separation of duties required</p><span className="mono muted">SHA-256 {active.policy_hash}</span></> : <p className="muted">No active policy available.</p>}</div>{active&&<span className="pill success">ACTIVE</span>}</section>
    <section className="panel gov-table-panel"><div className="section-heading"><div><h2>Policy profiles</h2><p>Clone a profile to create a new version. Saving does not activate it.</p></div><span className="pill">{policies.length} VERSIONS</span></div><div className="table-wrap"><table className="table"><thead><tr><th scope="col">Profile</th><th scope="col">Version</th><th scope="col">Cloud egress</th><th scope="col">Policy hash</th><th scope="col">Actions</th></tr></thead><tbody>{policies.map(item => <tr key={item.id}><td><strong>{item.document.profile_name}</strong> {item.active && <span className="pill success">ACTIVE</span>}</td><td>v{item.document.version}</td><td>{item.document.allow_cloud_egress ? 'With approval' : 'Disabled'}</td><td className="mono">{item.policy_hash.slice(0,18)}…</td><td><div className="row"><button className="button" onClick={() => clone(item)}><Copy size={14}/> Clone</button><button className="button" disabled={busy || item.active} onClick={() => void activate(item)}>Activate</button></div></td></tr>)}</tbody></table></div>{!policies.length && <p className="empty-state">No policy versions available.</p>}</section>
    {draft && <section className="panel"><h2 className="panel-heading">New immutable version</h2><p className="muted">Turning a category off blocks matching content; it never permits cleartext.</p>
      <div className="grid-2"><label>Profile name <input className="input" value={draft.profile_name} onChange={e => setDraft({...draft,profile_name:e.target.value})}/></label><label>Version <input className="input" type="number" min="1" value={draft.version} onChange={e => setDraft({...draft,version:Number(e.target.value)})}/></label>
      <label>Maximum characters <input className="input" type="number" min="1" max="8000" value={draft.max_payload_length} onChange={e => setDraft({...draft,max_payload_length:Number(e.target.value)})}/></label><label>Entropy threshold <input className="input" type="number" min="3" max="5" step="0.1" value={draft.max_entropy_threshold} onChange={e => setDraft({...draft,max_entropy_threshold:Number(e.target.value)})}/></label></div>
      <fieldset><legend>Redact / block if detected</legend><div className="grid-2">{categories.map(category => <label key={category}><input type="checkbox" checked={draft.enabled_categories.includes(category)} onChange={e => setDraft({...draft,enabled_categories:e.target.checked ? [...draft.enabled_categories,category] : draft.enabled_categories.filter(c => c !== category)})}/> {category} · {draft.enabled_categories.includes(category) ? 'Redact' : 'Block'}</label>)}</div></fieldset>
      <label>Custom deny phrases, one per line<textarea className="input" rows={4} value={keywords} onChange={e => setKeywords(e.target.value)}/></label>
      <div className="row"><label><input type="checkbox" checked={draft.allow_cloud_egress} onChange={e => setDraft({...draft,allow_cloud_egress:e.target.checked})}/> Enable cloud egress after approval</label><label><input type="checkbox" checked={draft.strict_numeric} onChange={e => setDraft({...draft,strict_numeric:e.target.checked})}/> Strict numeric identifiers</label></div>
      <p className="policy-lock"><LockKeyhole size={15}/> Human approval and separation of duties are mandatory in this release.</p>
      <div className="row"><button className="button button-primary" disabled={busy} onClick={() => void save()}><Plus size={15}/> Save new version</button><button className="button" onClick={() => setDraft(null)}>Cancel</button></div>
    </section>}
    <section className="panel"><h2 className="panel-heading">Import JSON or YAML</h2><p className="muted">Import creates a version. The server validates it before saving.</p><label>Policy document<textarea className="input mono" rows={7} maxLength={32768} value={yaml} onChange={e => setYaml(e.target.value)}/></label><button className="button" disabled={busy || !yaml.trim()} onClick={() => void importPolicy()}>Import version</button></section>
  </main>;
}
