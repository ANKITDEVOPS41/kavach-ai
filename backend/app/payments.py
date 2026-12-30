"""Authenticated payment routes and append-only, receipt-bound payment history."""
from __future__ import annotations

from contextlib import closing
import json
import math
import time
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from pydantic import StringConstraints

from app import db
from app.core import audit, payment_firewall as fw, policy
from app.core.canonical import canonical_hash, canonical_json
from app.models.schemas import Id, Strict
from app.services.gateway import WorkflowError


class PaymentReview(Strict):
    approve: bool
    note: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=240)]


def init_payments(conn):
    """Additive v2 extension inside the caller's startup transaction."""
    conn.execute("""CREATE TABLE IF NOT EXISTS payment_events(
        seq INTEGER PRIMARY KEY REFERENCES audit_ledger(seq),
        proof TEXT NOT NULL CHECK(json_valid(proof)),
        measurements TEXT NOT NULL CHECK(json_valid(measurements)),
        nonce TEXT UNIQUE
    )""")


def _now():
    return time.time_ns() // 1_000_000


def _identity(conn, user, required):
    # Recheck authorization after waiting for the database write lock.
    if user['role'] != required or not conn.execute(
        'SELECT 1 FROM users WHERE id=? AND enabled=1 AND role=?', (user['id'], required)
    ).fetchone():
        raise WorkflowError('FORBIDDEN', 403)


def _ledger_id(conn):
    return conn.execute('SELECT ledger_id FROM settings WHERE singleton=1').fetchone()[0]


def _history(conn):
    """Derive latest state from signed events, never a mutable approval flag.

    The left join detects deleted evidence too. Timing and receipt presentation
    fields are kept separate from the proof because signing itself is timed.
    """
    records = {}
    for row in conn.execute("""
        SELECT p.proof,p.measurements,a.canonical_body,a.receipt_hash,a.ed25519_signature
        FROM audit_ledger a LEFT JOIN payment_events p ON p.seq=a.seq
        WHERE a.event_type IN ('PAYMENT_VERIFY','PAYMENT_REVIEW') ORDER BY a.seq"""):
        receipt = json.loads(row['canonical_body'])
        if row['proof'] is None:
            raise WorkflowError('PAYMENT_INTEGRITY_FAILURE', 503)
        proof = json.loads(row['proof'])
        if canonical_hash(proof) != receipt['payload_hash']:
            raise WorkflowError('PAYMENT_INTEGRITY_FAILURE', 503)
        timing = json.loads(row['measurements'])
        receipt.update(receipt_hash=row['receipt_hash'], ed25519_signature=row['ed25519_signature'])
        records[proof['tx_id']] = {**proof, 'receipt': receipt, 'latency_ms': timing['latency_ms'],
                                    'integrity_ms': timing['integrity_ms'], 'stages': timing['stages']}
    return records


def _record(conn, key, proof, user, note=None):
    event = 'PAYMENT_REVIEW' if 'reviewed_at_ms' in proof else 'PAYMENT_VERIFY'
    return audit.append_receipt(
        conn, key, event_type=event, actor_id=user['id'], actor_role=user['role'],
        decision=proof['decision'], reason_codes=proof['reason_codes'],
        payload_hash=canonical_hash(proof), classifier_mode='deterministic-edge',
        review_note_hash=canonical_hash(note) if note is not None else None)


def _save(conn, result):
    proof = dict(result)
    receipt = proof.pop('receipt')
    timings = {k: proof.pop(k) for k in ('latency_ms','stages','integrity_ms')}
    nonce = proof['consumed_nonce'] if receipt['event_type'] == 'PAYMENT_VERIFY' else None
    conn.execute('INSERT INTO payment_events(seq,proof,measurements,nonce) VALUES (?,?,?,?)',
                 (receipt['seq'], canonical_json(proof), canonical_json(timings), nonce))


def _review(conn, key, item, user, now, decision, reason, note=None):
    proof = {k:v for k,v in item.items() if k not in ('receipt','latency_ms','integrity_ms','stages')}
    proof.update(decision=decision, reviewer_id=user['id'], reviewed_at_ms=now,
                 verification_receipt_hash=item['receipt']['receipt_hash'],
                 reason_codes=sorted([*proof['reason_codes'], reason]))
    result = {**item, **proof, 'receipt':_record(conn, key, proof, user, note)}
    _save(conn, result)
    return result


def expire_holds(path, key):
    """Never release an expired hold, even when the periodic sweep is delayed."""
    with db.transaction(path) as conn:
        if not conn.execute("SELECT 1 FROM audit_ledger WHERE event_type='PAYMENT_VERIFY' LIMIT 1").fetchone():
            return
        policy.require_valid_audit(conn, key)
        now = _now()
        for item in _history(conn).values():
            if item['decision'] == 'STEP_UP_HOLD' and item['expires_at_ms'] <= now:
                _review(conn, key, item, {'id':None, 'role':'SYSTEM'}, now, 'HARD_BLOCK', 'hold_expired')


def _metrics(items, valid):
    amounts = {'INR':0, 'USD':0}
    rails = {'UPI':0, 'FIDO_AP2':0, 'OPENAI_ACP':0, 'X402_M2M':0}
    counts = {'ALLOW':0, 'STEP_UP_HOLD':0, 'HARD_BLOCK':0}
    samples = []
    for item in items:
        amounts[item['currency']] += fw.minor(item['amount'])
        rails[item['protocol']] += 1
        counts[item['decision']] += 1
        samples.append(item['latency_ms'])
    samples.sort()
    def percentile(p):
        return samples[math.ceil(len(samples)*p)-1] if samples else None
    return dict(total=len(samples), protected_volume={k:v/100 for k,v in amounts.items()},
                blocked=counts['HARD_BLOCK'], held=counts['STEP_UP_HOLD'], allowed=counts['ALLOW'],
                p50_ms=percentile(.5), p95_ms=percentile(.95), by_rail=rails, audit_valid=valid)


def register_payments(app, current):
    router = APIRouter(prefix='/api/v1/payments', tags=['Payments'])

    @router.get('/scenarios')
    def scenarios(user=Depends(current)):
        return {'items':fw.scenarios()}

    @router.get('/mule-graph')
    def graph(user=Depends(current)):
        return fw.network('upi:user@oksbi', fw.BENEFICIARY)

    @router.post('/mandates/issue', status_code=201)
    def issue(body: fw.Intent, user=Depends(current)):
        key = app.state.key
        with db.transaction(app.state.settings.kavach_db_path) as conn:
            _identity(conn, user, 'EMPLOYEE')
            policy.require_valid_audit(conn, key)
            mandate = fw.issue_mandate(body, user['id'], _ledger_id(conn), key, _now())
            receipt = audit.append_receipt(conn, key, event_type='PAYMENT_ISSUE', actor_id=user['id'],
                                           actor_role=user['role'], payload_hash=canonical_hash(mandate))
            return {'mandate':mandate, 'receipt':receipt}

    @router.post('/verify')
    def verify(body: fw.Verification, user=Depends(current)):
        key = app.state.key
        with db.transaction(app.state.settings.kavach_db_path) as conn:
            _identity(conn, user, 'EMPLOYEE')
            started = time.perf_counter_ns()
            policy.require_valid_audit(conn, key)
            history = list(_history(conn).values())
            integrity_ms = (time.perf_counter_ns()-started)/1e6
            result = fw.verify_payment_intent(body, key, user['id'], _ledger_id(conn), history, _now(),
                         2000 if app.state.settings.kavach_demo_mode else 60_000,
                         lambda proof: _record(conn, key, proof, user))
            result['integrity_ms'] = integrity_ms
            _save(conn, result)
            return result

    @router.get('/transactions')
    def transactions(decision: fw.Decision | None = None, tx_id: Id | None = None,
                     offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=100), user=Depends(current)):
        with closing(db.connect(app.state.settings.kavach_db_path)) as conn:
            conn.execute('BEGIN')
            policy.require_valid_audit(conn, app.state.key)
            items = [t for t in reversed(_history(conn).values())
                     if (not decision or t['decision'] == decision) and (not tx_id or t['tx_id'] == tx_id)
                     and (user['role'] != 'EMPLOYEE' or t['issuer_id'] == user['id'])]
            return dict(items=items[offset:offset+limit], total=len(items), offset=offset, limit=limit)

    @router.post('/transactions/{tx_id}/decision')
    def decision(tx_id: Id, body: PaymentReview, user=Depends(current)):
        key = app.state.key
        with db.transaction(app.state.settings.kavach_db_path) as conn:
            _identity(conn, user, 'APPROVER')
            policy.require_valid_audit(conn, key)
            item = _history(conn).get(tx_id)
            if item is None:
                raise WorkflowError('PAYMENT_NOT_FOUND', 404)
            if item['issuer_id'] == user['id']:
                raise WorkflowError('SELF_APPROVAL', 403)
            if item['decision'] != 'STEP_UP_HOLD':
                raise WorkflowError('INVALID_STATE', 409)
            now = _now()
            if now >= item['expires_at_ms']:
                raise WorkflowError('EXPIRED', 409)
            if body.approve and now < item['release_after_ms']:
                raise WorkflowError('COOLING_OFF', 409)
            return _review(conn, key, item, user, now, 'ALLOW' if body.approve else 'HARD_BLOCK',
                           'reviewer_approved' if body.approve else 'reviewer_rejected', body.note)

    @router.get('/metrics')
    def metrics(user=Depends(current)):
        with closing(db.connect(app.state.settings.kavach_db_path)) as conn:
            conn.execute('BEGIN')
            valid = audit.verify_ledger(conn, app.state.key.public_key())['valid']
            return _metrics(_history(conn).values() if valid else [], valid)

    app.include_router(router)
