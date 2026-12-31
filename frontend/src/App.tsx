import { lazy, Suspense, useEffect, useMemo, useState } from 'react';
import { Navigate, NavLink, Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Activity, ArrowRight, ChevronDown, ChevronLeft, ChevronRight, ClipboardCheck, Command, FileSearch, FlaskConical, Gauge, LockKeyhole, LogOut, Search, ShieldCheck, SlidersHorizontal, X } from 'lucide-react';
import { TenantAccess } from './components/CommandCenter';
import PaymentFirewall from './pages/PaymentFirewall';
import Playground from './pages/Playground';
import DemoRoles from './components/DemoRoles';
import { WalletCards, Braces } from 'lucide-react';
import { api, API_BASE } from './api/client';
import type { Health, PolicyView, Role } from './api/types';
import { useAuth } from './store/AuthContext';
import { InspectionProvider } from './store/InspectionContext';
import { ShieldMark, StatusPill } from './components/ui/Primitives';
import GatewayInspector from './pages/GatewayInspector';
import ApprovalQueue from './pages/ApprovalQueue';
import AuditLedger from './pages/AuditLedger';
import PolicyStudio from './pages/PolicyStudio';
const RedTeamArena = lazy(() => import('./pages/RedTeamArena'));
const ExecutiveTelemetry = lazy(() => import('./pages/ExecutiveTelemetry'));

type NavigationItem = {path:string;label:string;icon:typeof Gauge;roles:Role[];group:string};
const navigation:NavigationItem[] = [
  {path:'/firewall',label:'Payment & Agent Firewall',icon:WalletCards,roles:['EMPLOYEE','APPROVER','AUDITOR'],group:'OVERVIEW'},
  {path:'/playground',label:'SDK & API Playground',icon:Braces,roles:['EMPLOYEE','APPROVER','AUDITOR'],group:'OVERVIEW'},
  {path:'/overview',label:'Executive Telemetry',icon:Gauge,roles:['EMPLOYEE','APPROVER','AUDITOR'],group:'OVERVIEW'},
  {path:'/inspect',label:'Gateway Inspector',icon:FileSearch,roles:['EMPLOYEE','APPROVER','AUDITOR'],group:'GUARDRAILS'},
  {path:'/approvals',label:'Approval Queue',icon:ClipboardCheck,roles:['APPROVER'],group:'GUARDRAILS'},
  {path:'/policies',label:'Policy Studio',icon:SlidersHorizontal,roles:['AUDITOR'],group:'GUARDRAILS'},
  {path:'/benchmarks',label:'Threat Arena',icon:FlaskConical,roles:['AUDITOR'],group:'RED TEAMING'},
  {path:'/audit',label:'Cryptographic Ledger',icon:ShieldCheck,roles:['AUDITOR'],group:'RED TEAMING'},
];

function Login(){
  const {login}=useAuth();
  const [tenant,setTenant]=useState(false);
  const demo=useQuery({queryKey:['demo-status'],queryFn:()=>api<{enabled:boolean}>(null,'/auth/demo-status'), retry:1});
  const [email,setEmail]=useState('');const [password,setPassword]=useState('');const [error,setError]=useState('');const [busy,setBusy]=useState(false);
  if(tenant && demo.data?.enabled===false) return <TenantAccess close={()=>setTenant(false)}/>;
  async function submit(event:React.FormEvent){event.preventDefault();setBusy(true);setError('');try{await login(email,password);setPassword('');}catch(err){setError(err instanceof Error?err.message:'Sign-in failed.');}finally{setBusy(false);}}
  return <div className="login-page"><div className="login-shell"><section className="login-intro"><ShieldMark size={44}/><h1>Verify payment intent.<br/><span>Catch the switch before funds move.</span></h1><p>Inspect UPI requests, agent checkouts and machine payments. Trace each decision to its signed receipt.</p><div className="login-boundary"><LockKeyhole size={15}/> TRANSACTION FIREWALL <span>·</span> KAVACH v3.0</div></section><section className="login-panel"><div className="login-panel-head"><span className="eyebrow">SECURITY COMMAND CENTER</span><h2>Sign in to KAVACH</h2></div>{demo.data?.enabled&&<DemoRoles/>}{demo.isError&&<p role="alert">Could not reach the demo service. <button type="button" className="token" onClick={()=>void demo.refetch()}>Retry</button></p>}<form onSubmit={event=>void submit(event)}><label htmlFor="login-email">Email address</label><input id="login-email" type="email" autoComplete="username" placeholder="you@company.com" value={email} onChange={event=>setEmail(event.target.value)} required/><label htmlFor="login-password">Password</label><input id="login-password" type="password" autoComplete="current-password" placeholder="Enter your password" value={password} onChange={event=>setPassword(event.target.value)} required/>{error&&<div className="error" role="alert">{error}</div>}<button className="button button-primary" disabled={busy}>{busy?'Signing in…':<>Sign in securely <ArrowRight size={16}/></>}</button></form>{demo.data?.enabled===false&&<button className="button kc-login" onClick={()=>setTenant(true)}>Open tenant policy console <ArrowRight size={15}/></button>}<div className="login-footnote"><ShieldCheck size={15}/> Evaluation workspace · No funds move</div></section></div></div>;
}

function Shell(){
  const {token,user,logout,demoToken,setDemoToken,switchRole}=useAuth();
  const navigate=useNavigate();const location=useLocation();
  const [collapsed,setCollapsed]=useState(false);const [showProfile,setShowProfile]=useState(false);const [showPalette,setShowPalette]=useState(false);const [showDiagnostics,setShowDiagnostics]=useState(false);const [search,setSearch]=useState('');const [switchError,setSwitchError]=useState('');const [switching,setSwitching]=useState(false);
  const identity=user?.id??'';
  const healthQuery=useQuery({queryKey:['health',identity],queryFn:()=>api<Health>(token,'/health'),enabled:!!token,refetchInterval:5000,retry:false});
  const policyQuery=useQuery({queryKey:['active-policy',identity],queryFn:()=>api<PolicyView>(token,'/policies/active'),enabled:!!token,refetchInterval:10000,retry:false});
  const health=healthQuery.isError?undefined:healthQuery.data;
  const policy=policyQuery.isError?undefined:policyQuery.data;
  useEffect(()=>{function onKey(event:KeyboardEvent){if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==='k'){event.preventDefault();setShowPalette(true);}if(event.key==='Escape'){setShowPalette(false);setShowProfile(false);setShowDiagnostics(false);}}window.addEventListener('keydown',onKey);return()=>window.removeEventListener('keydown',onKey);},[]);
  const page=navigation.find(item=>item.path===location.pathname)?.label??'Command Center';
  const filtered=useMemo(()=>navigation.filter(item=>item.label.toLowerCase().includes(search.toLowerCase())),[search]);
  if(!user)return null;
  const currentUser=user;
  function allowed(item:NavigationItem){return item.roles.includes(currentUser.role);}
  async function changeRole(role:Role){setSwitchError('');setSwitching(true);try{await switchRole(role);setShowProfile(false);if(location.pathname!=='/firewall')navigate('/firewall');}catch(error){setSwitchError(error instanceof Error?error.message:'Role switch failed.');}finally{setSwitching(false);}}
  function go(item:NavigationItem){if(!allowed(item))return;navigate(item.path);setShowPalette(false);setSearch('');}
  const apiDocs=API_BASE.replace(/\/api\/v1\/?$/,'')+'/docs';
  return <div className={`app-shell${collapsed?' shell-collapsed':''}`}>
    <aside className="sidebar"><div className="sidebar-top"><div className="brand"><ShieldMark size={35}/><span className="brand-text">KAVACH<span className="brand-accent"> AI</span><small>SECURITY COMMAND CENTER</small></span></div><button className="collapse-button" title={collapsed?'Expand sidebar':'Collapse sidebar'} aria-label={collapsed?'Expand sidebar':'Collapse sidebar'} onClick={()=>setCollapsed(!collapsed)}>{collapsed?<ChevronRight size={15}/>:<ChevronLeft size={15}/>}</button></div>
      <div className="profile-wrap"><button className="profile-trigger" onClick={()=>setShowProfile(!showProfile)} aria-expanded={showProfile} title={`${user.email} · ${user.role}`}><span className="profile-avatar">{user.email.slice(0,1).toUpperCase()}</span><span className="profile-copy"><strong>{user.email}</strong><small>{user.role}{health?.demo_mode&&user.is_demo?' · DEMO':''}</small></span><ChevronDown size={15}/></button>
        {showProfile&&<div className="profile-popover"><div className="popover-heading"><span className="profile-avatar">{user.email.slice(0,1).toUpperCase()}</span><div><strong>{user.email}</strong><small>{user.role} · workspace</small></div></div>{health?.demo_mode&&user.is_demo?<><p className="popover-note">Demo identity switching simulates roles; it does not prove independent reviewers.</p><label htmlFor="demo-token">Demo switch token</label><input id="demo-token" type="password" value={demoToken} autoComplete="off" onChange={event=>setDemoToken(event.target.value)}/><div className="role-switches">{(['EMPLOYEE','APPROVER','AUDITOR'] as Role[]).map(role=><button key={role} className="role-option" disabled={switching||!demoToken||role===user.role} onClick={()=>void changeRole(role)}>{role}<span>{role===user.role?'Current':'Switch'}</span></button>)}</div>{switchError&&<p className="error" role="alert">{switchError}</p>}</>:<p className="popover-note">Your access is determined by your authenticated account.</p>}</div>}
      </div>
      <nav className="side-navigation" aria-label="Main navigation">{['OVERVIEW','GUARDRAILS','RED TEAMING'].map(group=><div className="nav-group" key={group}><div className="nav-heading">{group}</div>{navigation.filter(item=>item.group===group).map(item=>allowed(item)?<NavLink className="nav-link" aria-label={item.label} key={item.path} to={item.path} title={item.label}><item.icon size={17}/><span className="nav-text">{item.label}</span></NavLink>:<button className="nav-link locked" key={item.path} disabled title={`${item.roles.join(' or ')} role required`}><item.icon size={17}/><span className="nav-text">{item.label}</span><LockKeyhole className="nav-lock" size={13}/></button>)}</div>)}</nav>
      <div className="sidebar-footer"><button className="utility-link" onClick={()=>setShowDiagnostics(true)} title="System diagnostics"><Activity size={16}/><span>System Diagnostics</span></button><a className="utility-link" href={apiDocs} target="_blank" rel="noreferrer"><FileSearch size={16}/><span>API Documentation</span></a><button className="utility-link" onClick={logout}><LogOut size={16}/><span>Sign out</span></button><div className="sidebar-boundary"><span className="boundary-dot"/> <span>KAVACH v3.0<br/>Payment &amp; AI Security</span></div></div>
    </aside>
    <div className="shell-main"><header className="topbar"><div className="breadcrumb"><span>Workspace</span><ChevronRight size={14}/><strong>{page}</strong></div><div className="topbar-right"><span className="policy-chip" title={policy?.policy_hash??'Policy unavailable'}><ShieldCheck size={14}/>{policy?`${policy.document.profile_name} · ${policy.policy_hash.slice(0,8)}`:'Policy unavailable'}</span><button className="command-trigger" onClick={()=>setShowPalette(true)} aria-label="Open command palette"><Search size={15}/><span>Search</span><kbd>Ctrl K</kbd></button></div></header>
      {health?.demo_mode&&<DemoRoles/>}
      {!["/firewall", "/playground"].includes(location.pathname)&&<div className="health-strip" aria-label="Service health"><div className="health-label">SYSTEM STATUS</div><StatusPill label={`Backend ${health?.fastapi??'DISCONNECTED'}`} tone={health?.fastapi==='ONLINE'?'ok':'danger'}/><StatusPill label={health?.classifier_mode??'Classifier unknown'} tone={health?.classifier_mode?.startsWith('deterministic')||health?.ollama.status==='CONNECTED'?'ok':'warning'}/><StatusPill label={`Gemini ${health?.gemini.configuration??'UNKNOWN'}`} tone={health?.gemini.configuration==='CONFIGURED'?'ok':'warning'}/><StatusPill label={`Audit ${health?.audit.status??'UNKNOWN'}`} tone={health?.audit.status==='VERIFIED'?'ok':health?.audit.status==='TAMPERED'?'danger':'warning'}/><span className="health-caption">{health?'Gateway controls':'Status unavailable'}</span></div>}
      <div className="content"><InspectionProvider key={user.id}><Suspense fallback={<p role="status">Loading view…</p>}><Routes><Route path="/firewall" element={<PaymentFirewall health={health}/>}/><Route path="/playground" element={<Playground/>}/><Route path="/overview" element={<ExecutiveTelemetry/>}/><Route path="/inspect" element={<GatewayInspector/>}/><Route path="/approvals" element={user.role==='APPROVER'?<ApprovalQueue/>:<AccessDenied role="APPROVER"/>}/><Route path="/policies" element={user.role==='AUDITOR'?<PolicyStudio/>:<AccessDenied role="AUDITOR"/>}/><Route path="/benchmarks" element={user.role==='AUDITOR'?<RedTeamArena/>:<AccessDenied role="AUDITOR"/>}/><Route path="/audit" element={user.role==='AUDITOR'?<AuditLedger/>:<AccessDenied role="AUDITOR"/>}/><Route path="*" element={<Navigate to="/firewall" replace/>}/></Routes></Suspense></InspectionProvider></div>
    </div>
    {showPalette&&<div className="overlay" onMouseDown={()=>setShowPalette(false)}><section className="palette" role="dialog" aria-modal="true" aria-label="Command palette" onMouseDown={event=>event.stopPropagation()}><div className="palette-input"><Search size={18}/><input autoFocus placeholder="Search navigation…" value={search} onChange={event=>setSearch(event.target.value)}/><kbd>ESC</kbd><button className="icon-button" onClick={()=>setShowPalette(false)} aria-label="Close command palette"><X size={18}/></button></div><div className="palette-list">{filtered.map(item=><button key={item.path} className="palette-item" disabled={!allowed(item)} onClick={()=>go(item)}><item.icon size={17}/><span>{item.label}</span>{!allowed(item)&&<small>{item.roles.join(' / ')} required</small>}{allowed(item)&&<ArrowRight size={15}/>}</button>)}{!filtered.length&&<p className="empty-state">No matching navigation items.</p>}</div><div className="palette-footer"><Command size={13}/> Select a destination · Escape to close</div></section></div>}
    {showDiagnostics&&<div className="overlay" onMouseDown={()=>setShowDiagnostics(false)}><section className="diagnostics-drawer" role="dialog" aria-modal="true" aria-labelledby="diagnostics-heading" onMouseDown={event=>event.stopPropagation()}><div className="section-heading"><div><h2 id="diagnostics-heading">System diagnostics</h2><p>Current service state from the API.</p></div><button className="icon-button" aria-label="Close diagnostics" onClick={()=>setShowDiagnostics(false)}><X size={18}/></button></div>{health?<dl className="diagnostic-list"><div><dt>Backend</dt><dd>{health.fastapi}</dd></div><div><dt>Ollama</dt><dd>{health.ollama.status} · {health.ollama.model}</dd></div><div><dt>Gemini</dt><dd>{health.gemini.configuration} · last attempt {health.gemini.last_attempt}</dd></div><div><dt>Audit chain</dt><dd>{health.audit.status} · {health.audit.verified_entries} verified</dd></div><div><dt>Demo features</dt><dd>{health.demo_mode?'Enabled':'Disabled'}</dd></div><div><dt>Server time</dt><dd>{new Date(health.server_time_ms).toLocaleString()}</dd></div></dl>:<p className="empty-state">Health data is unavailable. Check the API connection.</p>}<p className="diagnostic-note">Configured means a provider key is present; it does not confirm connectivity. A retained external checkpoint is needed to detect ledger truncation.</p></section></div>}
  </div>;
}

function AccessDenied({role}:{role:Role}){return <div className="panel access-denied"><LockKeyhole size={22}/><h1>Access restricted</h1><p>This view requires the {role.toLowerCase()} role. Your current session cannot access it.</p></div>;}
export default function App(){const {user}=useAuth();return user?<Shell/>:<Login/>;}
