import { useEffect, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Check, Clock3, X } from 'lucide-react';
import { Link } from 'react-router-dom';
import { api } from '../api/client';
import { money, usePayments, type Transaction, type Transactions } from '../api/payments';
import { useAuth } from '../store/AuthContext';

export function PaymentReview({ tx, onReview }: {tx: Transaction; onReview?: (tx: Transaction) => void}) {
  const { user, token } = useAuth();
  const [note, setNote] = useState('');
  const [now, setNow] = useState(Date.now);
  const cache = useQueryClient();
  const review = useMutation({
    mutationFn: (approve: boolean) => api<Transaction>(token, '/payments/transactions/' + tx.tx_id + '/decision',
      { body: { approve, note: note.trim() } }),
    onSuccess: onReview, retry: false,
    onSettled: () => { void cache.invalidateQueries({queryKey: ['payments']}); },
  });
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  const seconds = Math.max(0, Math.ceil((tx.release_after_ms - now) / 1000));
  const expired = now >= tx.expires_at_ms;
  const disabled = note.trim().length < 3 || review.isPending || review.isSuccess;
  return <div className="pay-review">
    <div className="row"><Clock3 size={15}/><strong>{expired ? 'Release window expired' : seconds ? 'Cooling period · ' + seconds + 's' : 'Awaiting independent review'}</strong>
      <span className="small">Expires {new Date(tx.expires_at_ms).toLocaleTimeString()}</span></div>
    {user?.role === 'APPROVER' ? <>
      <label>Review note
        <input maxLength={240} value={note} disabled={review.isPending} onChange={e => setNote(e.target.value)} placeholder="Record how you confirmed the payee and amount"/>
      </label>
      <div className="row">
        <button className="button button-danger" disabled={disabled} onClick={() => review.mutate(false)}><X size={14}/> Reject</button>
        <button className="button button-primary" disabled={disabled || !!seconds || expired} onClick={() => review.mutate(true)}><Check size={14}/> Release hold</button>
      </div>
      {review.error && <p role="alert" className="error">{review.error.message}</p>}
    </> : <p>A CFO or trusted approver must review this payment in the Approval Queue.</p>}
  </div>;
}

export function PaymentQueue() {
  const [offset, setOffset] = useState(0);
  const query = usePayments<Transactions>('transactions?decision=STEP_UP_HOLD&limit=5&offset=' + offset, 3000);
  const [reviewed, setReviewed] = useState<Transaction>();
  const page = query.data;
  return <section className="panel pay-queue">
    <div className="section-heading"><h2>Payment holds</h2><span className="pill warning">{page?.total ?? '—'} held</span></div>
    {reviewed && <p className="pay-success" role="status">Recorded {reviewed.decision} for {reviewed.payee_id} · receipt #{reviewed.receipt.seq}</p>}
    {query.error ? <p className="error" role="alert">{query.error.message}</p> : page?.items.map(tx =>
      <details key={tx.tx_id}>
        <summary>{money(tx.amount, tx.currency)} · {tx.payee_id} · {tx.tx_id.slice(0, 8)}</summary>
        <p>From {tx.actor_id} · {tx.reason_codes.join(' / ')}</p>
        <Link className="token" to={'/firewall?tx=' + tx.tx_id}>Inspect transaction and network →</Link>
        <PaymentReview tx={tx} onReview={setReviewed}/>
      </details>)}
    {!query.isError && page && !page.items.length && <p>No pending payment reviews on this page.</p>}
    {(offset > 0 || (page && page.total > 5)) && <div className="row">
      <button className="button" disabled={!offset} onClick={() => setOffset(offset - 5)}>Previous</button>
      <button className="button" disabled={!page || offset + 5 >= page.total} onClick={() => setOffset(offset + 5)}>Next</button>
    </div>}
  </section>;
}
