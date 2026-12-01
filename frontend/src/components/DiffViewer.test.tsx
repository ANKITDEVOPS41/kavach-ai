import { describe, expect, it } from 'vitest';
import { buildDiff } from './DiffViewer';
import type { Span } from '../api/types';

describe('redaction comparison', () => {
  const span: Span = { original_span:[2,18], token:'[EMAIL_1]', category:'EMAIL', confidence:'format', validator_used:'format' };
  it('uses Unicode code points rather than UTF-16 offsets', () => {
    const result = buildDiff('😀 demo@example.com', '😀 [EMAIL_1]', [span]);
    expect(result).not.toBeNull();
    expect(result?.find(item => item.kind === 'redaction')?.value).toBe('demo@example.com');
  });
  it('rejects mismatched or overlapping spans', () => {
    expect(buildDiff('😀 demo@example.com', 'unexpected', [span])).toBeNull();
    expect(buildDiff('😀 demo@example.com', '😀 [EMAIL_1]', [span, span])).toBeNull();
  });
});
