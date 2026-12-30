import { useState } from 'react';
import { Network, ScanFace, Skull, UsersRound, Wallet } from 'lucide-react';
import type { RiskGraph } from '../api/payments';

const nodeIcons = {payer: ScanFace, payee: Wallet, relay: UsersRound, mule: Skull};
const colors = {low: '#5eead4', medium: '#ffca71', high: '#ff8797'};

export default function MuleGraph({ graph, example }: {graph?: RiskGraph; example: boolean}) {
  const [selected, setSelected] = useState<string>();
  const nodes = graph?.nodes ?? [];
  const focus = nodes.find(n => n.id === selected) ?? nodes.find(n => n.kind === 'payee') ?? nodes[0];
  const positions = new Map(nodes.map((node, index) => [node.id, {
    x: nodes.length === 2 ? 112 + index * 216 : 53 + index * 111,
    y: index % 2 ? 70 : 144,
  }]));
  const adjacent = graph?.edges.filter(edge => edge.source === focus?.id || edge.target === focus?.id);
  return <section className="panel pay-network">
    <div className="section-heading"><div><h2>Beneficiary network</h2>
      <p>{example ? 'Synthetic mule network' : 'Transaction path'} · Select a node to inspect</p></div><Network size={18}/></div>
    {!focus ? <p className="empty-state">No graph available.</p> : <>
      <svg viewBox="0 0 440 210" aria-label="Beneficiary risk graph">
        {graph?.edges.map(edge => {
          const a = positions.get(edge.source), b = positions.get(edge.target);
          if (!a || !b) return null;
          const active = adjacent?.includes(edge);
          return <g key={edge.source + edge.target}>
            <title>{edge.label}</title>
            <path d={`M${a.x},${a.y} C${a.x + 50},${a.y} ${b.x - 50},${b.y} ${b.x},${b.y}`} stroke={active ? colors[focus.risk] : '#446179'} strokeWidth="1.6" fill="none" strokeDasharray={active ? '5 3' : undefined} className={active ? 'pay-flow' : ''}/>
          </g>;
        })}
        {nodes.map(node => {
          const p = positions.get(node.id)!;
          const active = node.id === focus.id;
          const kind = node.kind || node.id || 'node';
          const Icon = Object.hasOwn(nodeIcons, kind) ? nodeIcons[kind as keyof typeof nodeIcons] : Network;
          return <g role="button" tabIndex={0} aria-label={kind + ' ' + node.label} aria-pressed={active} key={node.id}
            transform={`translate(${p.x},${p.y})`} color={colors[node.risk]} onClick={() => setSelected(node.id)}
            onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') {e.preventDefault(); setSelected(node.id);} }}>
            <title>{node.label}</title>
            {active && <circle r="32" fill="none" stroke="currentColor" strokeDasharray="1 3" strokeWidth="2"/>}
            <circle r="24" fill="#0b1725" stroke="currentColor" strokeWidth="1.4"/>
            <circle r="24" fill="currentColor" opacity=".12"/>
            <Icon size={21} x={-10.5} y={-10.5}/>
            <text y={p.y > 110 ? 50 : -43} fill="currentColor" fontSize="12" textAnchor="middle">{kind.toUpperCase()}</text>
          </g>;
        })}
      </svg>
      <div className="pay-node"><strong style={{color:colors[focus.risk]}}>{focus.risk} risk</strong> · {focus.label}
        <p>{focus.id}</p><p>{adjacent?.map(e => e.label).join(' · ')}</p></div>
    </>}
  </section>;
}
