import { ArrowRight, BrainCircuit, CircleCheck, ClipboardCheck, FileSearch, ScanSearch, ShieldAlert } from 'lucide-react';
import { motion, useReducedMotion } from 'framer-motion';
import type { RequestView } from '../api/types';

function measured(value: number | null | undefined) { return value == null ? 'Not run' : `${value} ms`; }

export default function PipelineBar({ request, busy }: { request: RequestView | null; busy: boolean }) {
  const reduced = useReducedMotion();
  const prechecked = request?.latency.preprocess_ms != null;
  const stages = [
    { icon: FileSearch, title: 'Normalizer', detail: prechecked ? 'Included in precheck' : 'Not run', done: prechecked },
    { icon: ScanSearch, title: 'DLP redactor', detail: prechecked ? 'Included in precheck' : 'Not run', done: prechecked },
    { icon: ShieldAlert, title: 'Injection engine', detail: prechecked ? 'Included in precheck' : 'Not run', done: prechecked },
    { icon: BrainCircuit, title: 'Local classifier', detail: request?.receipt?.classifier_mode ?? measured(request?.latency.ollama_ms), done: request?.local_risk != null },
    { icon: CircleCheck, title: 'Policy engine', detail: measured(request?.latency.policy_ms), done: request?.latency.policy_ms != null },
    { icon: ClipboardCheck, title: 'Approval / Gemini', detail: request?.state === 'PENDING_APPROVAL' ? 'Awaiting review' : request?.cloud_attempted ? `Intent recorded · ${measured(request.latency.cloud_ms)}` : request?.reviewed_at_ms != null ? 'Reviewed' : 'Not run', done: request?.reviewed_at_ms != null },
  ];
  return <section className="ic-panel ic-pipeline-card" aria-label="Security pipeline">
    <div className="ic-section-head"><div><h2>Security pipeline</h2><p>Measured stages for this request</p></div>{busy && <span className="ic-live" role="status"><span/> Inspecting</span>}</div>
    <ol className="ic-pipeline">
      {stages.map((stage, index) => <motion.li key={stage.title} initial={false} animate={{ borderColor: stage.done ? '#0d9488' : '#203247' }} transition={{ duration: reduced ? 0 : 0.25 }}>
        <span className={`ic-stage-icon${stage.done ? ' is-complete' : ''}`}><stage.icon size={16}/></span>
        <span className="ic-stage-copy"><strong>{stage.title}</strong><small>{stage.detail}</small></span>
        {index < stages.length - 1 && <ArrowRight className="ic-stage-arrow" aria-hidden="true" size={14}/>}
      </motion.li>)}
    </ol>
    <p className="ic-pipeline-note">Normalizer, DLP and injection share one precheck measurement: <strong>{measured(request?.latency.preprocess_ms)}</strong>. Individual timings are not available.</p>
  </section>;
}
