"""Authenticated payment routes and append-only, receipt-bound payment history."""
from __future__ import annotations

from contextlib import closing
import json
import math
import sqlite3
import time
from typing import Annotated
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, Query
from pydantic import Field, StringConstraints, ValidationError

from app import db, enterprise, simulation, webhooks
from app.core import audit, payment_firewall as fw, policy
from app.core.canonical import canonical_hash, canonical_json
from app.models.schemas import Id, Strict
from app.services.gateway import WorkflowError


class PaymentReview(Strict):
    approve: bool
    note: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=240)]


class ReplayPolicy(Strict):
    ceiling_minor: int | None = Field(default=None, ge=1, le=10_000_000_000)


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
    if 'scope' in user:
        enterprise.refresh(conn, user)
        if user['role'] != required:
            raise WorkflowError('FORBIDDEN', 403)
        return
    if user['role'] != required or not conn.execute(
        'SELECT 1 FROM users WHERE id=? AND enabled=1 AND role=?', (user['id'], required)
    ).fetchone():
        raise WorkflowError('FORBIDDEN', 403)


def _ledger_id(conn):
    return conn.execute('SELECT ledger_id FROM settings WHERE singleton=1').fetchone()[0]


def _active_policy(conn, user):
    """Read inside a verified ledger snapshot. Older v3 tenants stored only mode."""
    if 'scope' not in user:
        return fw.PaymentPolicy(enforcement_mode=user['mode'])
    tenant = user['tenant_id']
    row = conn.execute('SELECT policy_json FROM tenant_policies WHERE tenant_id=?', (tenant,)).fetchone()
    signed = conn.execute("""SELECT canonical_body FROM audit_ledger WHERE event_type='POLICY_UPDATE'
        AND json_extract(canonical_body,'$.tenant_id')=? ORDER BY seq DESC LIMIT 1""", (tenant,)).fetchone()
    try:
        if row:
            rules = fw.PaymentPolicy.model_validate_json(row[0])
            payload = rules.model_dump()
        else:
            rules = fw.PaymentPolicy(enforcement_mode=user['mode'])
            payload = {'mode': user['mode']}
    except ValidationError as exc:
        raise WorkflowError('PAYMENT_POLICY_INTEGRITY_FAILURE', 503) from exc
    if (rules.enforcement_mode != user['mode'] or (row and not signed)
            or (signed and canonical_hash(payload) != json.loads(signed[0])['payload_hash'])):
        raise WorkflowError('PAYMENT_POLICY_INTEGRITY_FAILURE', 503)
    return rules


def _merge_policy(active, fields):
    if fields is None:
        return active
    try:
        return fw.PaymentPolicy.model_validate({**active.model_dump(), **fields.model_dump(exclude_unset=True)})
    except ValidationError as exc:
        raise WorkflowError('VALIDATION_ERROR', 422) from exc


def _history_events(conn, tenant, *, before=None):
    """Read ordered evidence, including reviews. The left join detects missing proofs."""
    query = """
        SELECT p.proof,p.measurements,a.canonical_body,a.receipt_hash,a.ed25519_signature
        FROM audit_ledger a LEFT JOIN payment_events p ON p.seq=a.seq
        WHERE a.event_type IN ('PAYMENT_VERIFY','PAYMENT_REVIEW')"""
    params = []
    if tenant is not None:
        query += " AND COALESCE(json_extract(a.canonical_body,'$.tenant_id'),?)=?"
        params.extend(('sandbox' if tenant == 'sandbox' else 'local', tenant))
    if before is not None:
        query += ' AND a.seq<?'
        params.append(before)
    for row in conn.execute(query + ' ORDER BY a.seq', params):
        receipt = json.loads(row['canonical_body'])
        if row['proof'] is None:
            raise WorkflowError('PAYMENT_INTEGRITY_FAILURE', 503)
        proof = json.loads(row['proof'])
        if canonical_hash(proof) != receipt['payload_hash']:
            raise WorkflowError('PAYMENT_INTEGRITY_FAILURE', 503)
        receipt.update(receipt_hash=row['receipt_hash'], ed25519_signature=row['ed25519_signature'])
        yield dict(seq=receipt['seq'], event_type=receipt['event_type'], tx_id=proof['tx_id'],
                   proof=proof, receipt=receipt, measurements=row['measurements'])


def _history(conn, tenant=None, *, before=None):
    """Derive the most recent signed state per payment for live decisions."""
    records = {}
    for event in _history_events(conn, tenant, before=before):
        timing = json.loads(event['measurements'])
        records[event['tx_id']] = {**event['proof'], 'receipt': event['receipt'], 'latency_ms': timing['latency_ms'],
                                   'integrity_ms': timing['integrity_ms'], 'stages': timing['stages']}
    return records


def _record(conn, key, proof, user, note=None):
    event = 'PAYMENT_REVIEW' if 'reviewed_at_ms' in proof else 'PAYMENT_VERIFY'
    return audit.append_receipt(
        conn, key, event_type=event, tenant_id=user['tenant_id'], actor_id=user['id'], actor_role=user['role'],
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
    proof.update(decision=decision, effective_action=decision, reviewer_id=user['id'], reviewed_at_ms=now,
                 verification_receipt_hash=item['receipt']['receipt_hash'],
                 reason_codes=sorted([*proof['reason_codes'], reason]))
    user = dict(user, tenant_id=item['receipt'].get('tenant_id', 'local'))
    result = {**item, **proof, 'receipt':_record(conn, key, proof, user, note)}
    _save(conn, result)
    webhooks.enqueue(conn, user['tenant_id'], 'approval.decided', result['receipt'])
    return result


def expire_holds(path, key):
    """Never release an expired hold, even when the periodic sweep is delayed."""
    with db.transaction(path) as conn:
        if not conn.execute("SELECT 1 FROM audit_ledger WHERE event_type='PAYMENT_VERIFY' LIMIT 1").fetchone():
            return
        policy.require_valid_audit(conn, key)
        now = _now()
        for item in _history(conn).values():
            if item.get('effective_action', item['decision']) == 'STEP_UP_HOLD' and item['expires_at_ms'] <= now:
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


def register_payments(app, scoped):
    read = scoped('audit:read')
    verify_scope = scoped('payments:verify')
    router = APIRouter(prefix='/api/v1/payments', tags=['Payments'])

    @router.get('/scenarios')
    def scenarios(user=Depends(verify_scope)):
        return {'items':fw.scenarios()}

    @router.get('/mule-graph')
    def graph(user=Depends(verify_scope)):
        return fw.network('upi:user@oksbi', fw.BENEFICIARY)

    @router.post('/mandates/issue', status_code=201)
    def issue(body: fw.Intent, user=Depends(scoped('mandates:issue')),
              idempotency_key: str | None = Header(default=None)):
        key = app.state.key
        with db.transaction(app.state.database) as conn:
            _identity(conn, user, 'EMPLOYEE')
            policy.require_valid_audit(conn, key)

            def execute():
                mandate = fw.issue_mandate(body, user['issuer_id'], _ledger_id(conn), key, _now(),
                                            issued_by=user['id'] if 'scope' in user else None)
                receipt = audit.append_receipt(conn, key, event_type='PAYMENT_ISSUE', actor_id=user['id'],
                                               actor_role=user['role'], tenant_id=user['tenant_id'],
                                               payload_hash=canonical_hash(mandate))
                return {'mandate':mandate, 'receipt':receipt}

            return enterprise.once(conn, app.state.settings.jwt_secret_bytes, user, 'issue',
                                   idempotency_key, body, execute)

    @router.post('/verify')
    def verify(body: fw.Verification, user=Depends(verify_scope),
               idempotency_key: str | None = Header(default=None)):
        key, tenant = app.state.key, user['tenant_id']
        settings = app.state.settings
        # BEGIN IMMEDIATE or the PG ledger advisory lock precedes the snapshot.
        # Hold through the nonce claim, signed spend, outbox and replay cache.
        with db.transaction(app.state.database) as conn:
            _identity(conn, user, 'EMPLOYEE')
            started = time.perf_counter_ns()
            policy.require_valid_audit(conn, key)

            def execute():
                active = _active_policy(conn, user)
                history = list(_history(conn, tenant).values())
                integrity_ms = (time.perf_counter_ns()-started)/1e6
                tx_id = str(uuid4())

                def claim(nonce):
                    return conn.execute("""INSERT INTO nonces(tenant_id,nonce,tx_id) VALUES (?,?,?)
                        ON CONFLICT(tenant_id,nonce) DO NOTHING""", (tenant, nonce, tx_id)).rowcount == 1

                result = fw.verify_payment_intent(
                    body, key, user['issuer_id'], _ledger_id(conn), history, _now(),
                    2000 if settings.kavach_demo_mode else 60_000,
                    lambda proof: _record(conn, key, proof, user), claim_nonce=claim, tx_id=tx_id,
                    active_policy=active, timeout_ms=settings.kavach_risk_timeout_ms,
                    verified_by=user['id'] if 'scope' in user else None)
                result['integrity_ms'] = integrity_ms
                _save(conn, result)
                if 'shadow_decision' in result:
                    conn.execute("""INSERT INTO policy_shadow_logs(tenant_id,tx_id,would_decide,receipt_hash)
                        VALUES (?,?,?,?)""", (tenant, tx_id, result['decision'], result['receipt']['receipt_hash']))
                event = {'HARD_BLOCK':'payment.blocked', 'STEP_UP_HOLD':'payment.held'}.get(result['effective_action'])
                if event:
                    webhooks.enqueue(conn, tenant, event, result['receipt'])
                return result

            return enterprise.once(conn, settings.jwt_secret_bytes, user, 'verify', idempotency_key, body, execute)

    policy_reader = scoped(('audit:read','policies:write'), sandbox_only=True)

    @router.get('/policy')
    def get_policy(user=Depends(policy_reader)):
        with closing(db.connect(app.state.database)) as conn:
            conn.execute('BEGIN')
            enterprise.refresh(conn, user)
            policy.require_valid_audit(conn, app.state.key)
            return _active_policy(conn, user).model_dump()

    @router.post('/policy')
    def set_policy(body: fw.PolicyFields, user=Depends(scoped('policies:write', api_only=True))):
        if not body.model_fields_set:
            raise WorkflowError('VALIDATION_ERROR', 422)
        with db.transaction(app.state.database) as conn:
            enterprise.refresh(conn, user)
            policy.require_valid_audit(conn, app.state.key)
            rules = _merge_policy(_active_policy(conn, user), body)
            mode, snapshot = rules.enforcement_mode, rules.model_dump()
            conn.execute('UPDATE tenants SET mode=? WHERE id=?', (mode, user['tenant_id']))
            conn.execute("""INSERT INTO tenant_policies(tenant_id,policy_json) VALUES (?,?)
                ON CONFLICT(tenant_id) DO UPDATE SET policy_json=excluded.policy_json""",
                (user['tenant_id'], canonical_json(snapshot)))
            receipt = audit.append_receipt(conn, app.state.key, event_type='POLICY_UPDATE', actor_id=user['id'],
                actor_role=user['role'], tenant_id=user['tenant_id'], payload_hash=canonical_hash(snapshot),
                reason_codes=['payment_mode_' + mode.lower()])
            return {'mode':mode, 'policy':snapshot, 'receipt':receipt}

    @router.post('/transactions/{tx_id}/replay')
    def replay(tx_id: Id, body: ReplayPolicy, user=Depends(scoped('audit:read', api_only=True))):
        """Re-evaluate the original inputs and snapshot without consuming a nonce."""
        tenant = user['tenant_id']
        with closing(db.connect(app.state.database)) as conn:
            conn.execute('BEGIN')
            enterprise.refresh(conn, user)
            policy.require_valid_audit(conn, app.state.key)
            item = _history(conn, tenant).get(tx_id)
            if not item:
                raise WorkflowError('PAYMENT_NOT_FOUND', 404)
            original = item.get('verification_receipt_hash', item['receipt']['receipt_hash'])
            seq = conn.execute('SELECT seq FROM audit_ledger WHERE receipt_hash=?', (original,)).fetchone()[0]
            history = list(_history(conn, tenant, before=seq).values())
            inputs = fw.Verification(mandate=item['mandate'], execution=item['execution'])
            result = fw.verify_payment_intent(inputs, app.state.key, item['issuer_id'], _ledger_id(conn),
                history, item['created_at_ms'], 60_000, lambda proof: None, ceiling_minor=body.ceiling_minor,
                active_policy=_active_policy(conn, user), timeout_ms=app.state.settings.kavach_risk_timeout_ms)
            return dict(tx_id=tx_id, would_decide=result['decision'], reason_codes=result['reason_codes'],
                        velocity=result['velocity'], original_receipt_hash=original)

    @router.get('/transactions')
    def transactions(decision: fw.Decision | None = None, tx_id: Id | None = None,
                     offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=100), user=Depends(read)):
        with closing(db.connect(app.state.database)) as conn:
            conn.execute('BEGIN')
            policy.require_valid_audit(conn, app.state.key)
            items = [t for t in reversed(_history(conn, user['tenant_id']).values())
                     if (not decision or t['decision'] == decision) and (not tx_id or t['tx_id'] == tx_id)
                     and (user['role'] != 'EMPLOYEE' or t['issuer_id'] == user['id'])]
            return dict(items=items[offset:offset+limit], total=len(items), offset=offset, limit=limit)

    @router.post('/transactions/{tx_id}/decision')
    def decision(tx_id: Id, body: PaymentReview, user=Depends(scoped('approvals:decide'))):
        key = app.state.key
        with db.transaction(app.state.database) as conn:
            _identity(conn, user, 'APPROVER')
            policy.require_valid_audit(conn, key)
            item = _history(conn, user['tenant_id']).get(tx_id)
            if item is None:
                raise WorkflowError('PAYMENT_NOT_FOUND', 404)
            if user['id'] in (item['issuer_id'], item.get('verified_by'), item['mandate'].get('issued_by')):
                raise WorkflowError('SELF_APPROVAL', 403)
            if item.get('effective_action', item['decision']) != 'STEP_UP_HOLD':
                raise WorkflowError('INVALID_STATE', 409)
            now = _now()
            if now >= item['expires_at_ms']:
                raise WorkflowError('EXPIRED', 409)
            if body.approve and now < item['release_after_ms']:
                raise WorkflowError('COOLING_OFF', 409)
            return _review(conn, key, item, user, now, 'ALLOW' if body.approve else 'HARD_BLOCK',
                           'reviewer_approved' if body.approve else 'reviewer_rejected', body.note)

    @router.get('/metrics')
    def metrics(user=Depends(read)):
        with closing(db.connect(app.state.database)) as conn:
            conn.execute('BEGIN')
            valid = audit.verify_ledger(conn, app.state.key.public_key())['valid']
            return _metrics(_history(conn, user['tenant_id']).values() if valid else [], valid)

    @app.post('/api/v1/policies/simulate', tags=['Payments'])
    def simulate(body: simulation.Batch, user=Depends(policy_reader)):
        with closing(db.connect(app.state.database)) as conn:
            if isinstance(conn, sqlite3.Connection):
                conn.execute('PRAGMA query_only=ON')
            conn.execute('BEGIN')
            enterprise.refresh(conn, user)
            # The live integrity error handler queues alerts. Dry runs never publish events.
            if not audit.verify_ledger(conn, app.state.key.public_key())['valid']:
                raise WorkflowError('SIMULATION_INTEGRITY_FAILURE', 503)
            active = _active_policy(conn, user)
            baseline = _merge_policy(active, body.baseline_policy)
            candidate = _merge_policy(active, body.candidate_policy)
            history = list(_history_events(conn, user['tenant_id'])) if body.use_stored_history else []
            ledger = _ledger_id(conn)
        return simulation.run(body, user, ledger, app.state.key, history, _now(), baseline, candidate)

    app.include_router(router)
