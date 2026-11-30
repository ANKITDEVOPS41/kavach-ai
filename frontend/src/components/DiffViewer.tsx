import type { Span } from '../api/types'

type Segment = { kind: 'text'; value: string } | { kind: 'redaction'; value: string; token: string }

/** Offsets from the API are Unicode code points, not JavaScript UTF-16 units. */
export function buildDiff(original: string, sanitized: string, spans: Span[]): Segment[] | null {
  const chars = Array.from(original)
  const ordered = [...spans].sort((a, b) => a.original_span[0] - b.original_span[0])
  const segments: Segment[] = []
  let cursor = 0
  let reconstructed = ''
  for (const span of ordered) {
    const [start, end] = span.original_span
    if (!Number.isInteger(start) || !Number.isInteger(end) || start < cursor || end <= start || end > chars.length) return null
    const before = chars.slice(cursor, start).join('')
    segments.push({ kind: 'text', value: before })
    segments.push({ kind: 'redaction', value: chars.slice(start, end).join(''), token: span.token })
    reconstructed += before + span.token
    cursor = end
  }
  const tail = chars.slice(cursor).join('')
  segments.push({ kind: 'text', value: tail })
  return reconstructed + tail === sanitized ? segments : null
}

export default function DiffViewer({ original, sanitized, spans }: { original: string | null; sanitized: string | null; spans: Span[] }) {
  if (sanitized === null) {
    return <div className="notice muted">No outbound payload is available for this request.</div>
  }
  const segments = original === null ? null : buildDiff(original, sanitized, spans)
  return (
    <div className="diff-layout">
      {original !== null && (
        <section aria-label="Redaction comparison">
          <h3>Local comparison</h3>
          {segments ? (
            <p className="diff-source mono">{segments.map((segment, index) => segment.kind === 'text'
              ? <span key={index}>{segment.value}</span>
              : <span key={index}><del className="diff-removed">{segment.value}</del><ins className="diff-token">{segment.token}</ins></span>)}</p>
          ) : <p className="notice">Comparison unavailable: the returned spans do not reconstruct the sanitized payload.</p>}
          <p className="muted">Original text stays in this browser session.</p>
        </section>
      )}
      <section aria-label="Sanitized outbound payload">
        <h3>Sanitized outbound payload</h3>
        <pre className="diff-output mono">{sanitized}</pre>
      </section>
    </div>
  )
}
