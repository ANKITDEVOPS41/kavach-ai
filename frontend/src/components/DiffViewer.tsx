import { ArrowRightLeft, EyeOff, FileCheck2 } from 'lucide-react';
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
    return <div className="ic-empty"><EyeOff size={18}/><div><strong>No outbound payload</strong><p>This request did not produce a sanitized candidate.</p></div></div>
  }
  const segments = original === null ? null : buildDiff(original, sanitized, spans)
  return (
    <div className="ic-diff-layout">
      {original !== null && (
        <section className="ic-diff-column" aria-label="Redaction comparison">
          <div className="ic-diff-heading"><span><ArrowRightLeft size={15}/> Original / redaction</span><small>Browser memory only</small></div>
          {segments ? (
            <p className="ic-diff-text mono">{segments.map((segment, index) => segment.kind === 'text'
              ? <span key={index}>{segment.value}</span>
              : <span key={index}><del className="ic-diff-removed">{segment.value}</del><ins className="ic-diff-token">{segment.token}</ins></span>)}</p>
          ) : <p className="ic-diff-text">Comparison unavailable: the returned spans do not reconstruct the sanitized payload.</p>}
        </section>
      )}
      <section className="ic-diff-column" aria-label="Sanitized outbound payload">
        <div className="ic-diff-heading"><span><FileCheck2 size={15}/> Sanitized payload</span><small>Authoritative output</small></div>
        <pre className="ic-diff-text mono">{sanitized}</pre>
      </section>
    </div>
  )
}
