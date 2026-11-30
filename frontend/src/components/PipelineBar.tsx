import type { RequestView } from '../api/types'

function timing(value: number | null): string {
  return value === null ? 'Not run' : `${value} ms`
}

export default function PipelineBar({ request, busy }: { request: RequestView | null; busy: boolean }) {
  const stages = [
    { name: 'Input', detail: request ? 'Received' : busy ? 'Submitting' : 'Waiting', done: !!request },
    { name: 'Canonical / DLP', detail: request ? timing(request.latency.preprocess_ms) : 'Not run', done: request?.latency.preprocess_ms != null },
    { name: 'Local AI', detail: request ? timing(request.latency.ollama_ms) : 'Not run', done: request?.latency.ollama_ms != null },
    { name: 'Policy', detail: request ? timing(request.latency.policy_ms) : 'Not run', done: request?.latency.policy_ms != null },
    { name: 'Human gate', detail: request?.state === 'PENDING_APPROVAL' ? 'Awaiting review' : request?.reviewed_at_ms != null ? 'Reviewed' : 'Not run', done: request?.reviewed_at_ms != null },
    { name: 'Cloud / output', detail: request?.cloud_attempted ? `Dispatch intent · ${timing(request.latency.cloud_ms)}` : 'Not run', done: request?.cloud_attempted ?? false },
  ]
  return (
    <section aria-label="Inspection pipeline">
      <div className="row"><h2>Request path</h2>{busy && <span className="muted" role="status">Inspection in progress…</span>}</div>
      <ol className="pipeline">
        {stages.map((stage) => <li className={`pipeline-item${stage.done ? ' pipeline-done' : ''}`} key={stage.name}>
          <strong>{stage.name}</strong><span className="muted">{stage.detail}</span>
        </li>)}
      </ol>
    </section>
  )
}
