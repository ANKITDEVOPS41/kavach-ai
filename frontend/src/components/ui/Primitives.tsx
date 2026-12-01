import type { ReactNode } from 'react';

export function ShieldMark({size=32}:{size?:number}) {
  return <svg width={size} height={size} viewBox="0 0 36 36" fill="none" aria-hidden="true">
    <path d="M18 2.8 30 7v8.5c0 8-4.4 13.6-12 17.7C10.4 29.1 6 23.5 6 15.5V7l12-4.2Z" fill="#103A3E" stroke="#5EEAD4" strokeWidth="1.4"/>
    <path d="m11.7 18 4 4 8.9-9" stroke="#5EEAD4" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
  </svg>;
}

export function StatusPill({label,tone='neutral'}:{label:string;tone?:'ok'|'warning'|'danger'|'neutral'}) {
  return <span className={`status-pill tone-${tone}`}><span className="status-dot" aria-hidden="true"/>{label}</span>;
}

export function SectionHeader({title,description,action}:{title:string;description?:string;action?:ReactNode}) {
  return <div className="section-heading"><div><h2>{title}</h2>{description&&<p>{description}</p>}</div>{action}</div>;
}
