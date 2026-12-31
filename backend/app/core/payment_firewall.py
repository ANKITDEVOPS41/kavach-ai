"""Signed payment preauthorizations. No provider, model or money movement."""
from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
import secrets
from threading import BoundedSemaphore
import time
from typing import Annotated, Literal
from uuid import uuid4

from pydantic import AfterValidator, AliasChoices, Field, PlainSerializer, StringConstraints, model_validator

from app.core.canonical import canonical_hash
from app.core.crypto import sign_hash, signing_kid, verification_key, verify_hash
from app.models.schemas import Hash, Id, Strict


DOMAIN = b'KAVACH-PAYMENT-MANDATE-v1\0'
Currency = Literal['INR', 'USD']
Rail = Literal['UPI', 'FIDO_AP2', 'OPENAI_ACP', 'X402_M2M']
Identity = Annotated[str, StringConstraints(pattern=r'^[a-zA-Z0-9][a-zA-Z0-9:@._-]{1,119}$')]
Direction = Literal['push', 'collect']
Decision = Literal['ALLOW', 'HARD_BLOCK', 'STEP_UP_HOLD']


def minor(value: float) -> int:
    """Perform comparisons and aggregation in integer paise/cents."""
    amount = Decimal(str(value)) * 100
    if amount != amount.to_integral_value():
        raise ValueError('At most two fractional digits permitted')
    return int(amount)


def _money(value: float) -> float:
    minor(value)
    return value


# Preserve the signed representation through JSON.parse/stringify in the browser.
Money = Annotated[float, Field(gt=0, le=100_000_000, allow_inf_nan=False), AfterValidator(_money),
                  PlainSerializer(lambda v: int(v) if v.is_integer() else v)]


class PolicyFields(Strict):
    enforcement_mode: Literal['ENFORCE', 'SHADOW', 'FAIL_OPEN_ON_TIMEOUT'] = Field(
        default='ENFORCE', validation_alias=AliasChoices('enforcement_mode', 'mode'))
    max_single_tx_amount_inr: Money = 100_000_000.0
    new_payee_step_up_threshold_inr: Money = 10_000.0
    m2m_rolling_60s_cap_usd: Money = 2500.0
    step_up_risk_threshold: int = Field(default=40, ge=0, le=100)
    hard_block_risk_threshold: int = Field(default=100, ge=1, le=100)
    block_mule_graph_hops_lte: int = Field(default=1, ge=0, le=20)

    @model_validator(mode='before')
    @classmethod
    def mode_alias(cls, data):
        if isinstance(data, dict) and 'mode' in data and 'enforcement_mode' in data:
            if data['mode'] != data['enforcement_mode']:
                raise ValueError('Conflicting enforcement modes')
            return {name:value for name, value in data.items() if name != 'mode'}
        return data


class PaymentPolicy(PolicyFields):
    """Cross-field limits apply to the complete policy after partial updates."""

    @model_validator(mode='after')
    def thresholds(self):
        if self.step_up_risk_threshold > self.hard_block_risk_threshold:
            raise ValueError('Step-up threshold cannot exceed the block threshold')
        return self


class Intent(Strict):
    actor_type: Literal['human_upi', 'ai_agent', 'm2m_node']
    actor_id: Identity
    protocol: Rail
    payee_id: Identity
    currency: Currency
    max_amount: Money
    ttl_seconds: int = Field(default=300, ge=1, le=3600)
    cart_hash: Hash
    intent: Direction = 'push'


class Mandate(Intent):
    kid: str | None = Field(default=None, pattern=r'^[A-Za-z0-9._-]{1,128}$')
    issued_by: Id | None = None
    mandate_id: Id
    issuer_id: Id
    ledger_id: Id
    issued_at_ms: int = Field(ge=0, le=9_000_000_000_000_000)
    nonce: Hash
    payee_hash: Hash
    signature: str = Field(min_length=1, max_length=128, pattern=r'^[a-zA-Z0-9_-]+$')


class Execution(Strict):
    amount: Money
    payee_id: Identity
    currency: Currency
    cart_hash: Hash
    intent: Direction = 'push'


class Verification(Strict):
    mandate: Mandate
    execution: Execution


def issue_mandate(intent: Intent, issuer_id: str, ledger_id: str, key, now_ms: int, *, issued_by=None) -> dict:
    data = dict(intent.model_dump(), mandate_id=str(uuid4()), issuer_id=issuer_id, kid=signing_kid(key),
                ledger_id=ledger_id, issued_at_ms=now_ms, nonce=secrets.token_hex(32),
                payee_hash=canonical_hash(intent.payee_id))
    if issued_by:
        data['issued_by'] = issued_by
    return {**data, 'signature': sign_hash(key, DOMAIN, canonical_hash(data))}


# Synthetic risk feed. Each directed edge is an observed transfer in a sample
# minute. A shared device is a separate signal, never a real DPIP lookup.
BENEFICIARY = 'rewards-desk@demo'
RELAY = 'clearing-42@demo'
MULE = 'cashout-12@demo'
TRANSFERS = ((BENEFICIARY, RELAY), (RELAY, MULE), ('promo-07@demo', RELAY),
             ('shop-14@demo', RELAY), (RELAY, 'cashout-31@demo'))
DEVICES = {BENEFICIARY: 'device-8', RELAY: 'device-8', MULE: 'device-2'}
TRUSTED = {'metro@demo', 'merchant:aws-cloud-in', 'merchant:gpu-compute'}


def _path(payee: str) -> list[str]:
    queue = deque([[payee]])
    seen = {payee}
    while queue:
        route = queue.popleft()
        if route[-1] == MULE:
            return route
        for source, target in TRANSFERS:
            if source == route[-1] and target not in seen:
                seen.add(target)
                queue.append([*route, target])
    return [payee]


def network(actor: str, payee: str) -> dict:
    route = _path(payee)
    nodes = [dict(id='payer', label=actor, kind='payer', risk='low')]
    edges = []
    for i, name in enumerate(route):
        kind = 'payee' if not i else 'mule' if name == MULE else 'relay'
        risk = 'high' if name == MULE else 'medium' if route[-1] == MULE else 'low'
        edges.append(dict(source=nodes[-1]['id'], target=kind,
                          label='Requested' if not i else 'Shared device' if DEVICES.get(name)
                          and DEVICES[name] == DEVICES.get(route[i-1]) else 'Transfer'))
        nodes.append(dict(id=kind, label=name, kind=kind, risk=risk))
    return dict(nodes=nodes, edges=edges, source='synthetic', hops=len(route)-1 if route[-1] == MULE else None)


def scenarios() -> list[dict]:
    def case(name, title, kind, actor, protocol, payee, currency, amount, target=None, direction='push'):
        cart = canonical_hash({'sample_order': name})
        return dict(id=name, title=title, intent=dict(actor_type=kind, actor_id=actor, protocol=protocol,
                    payee_id=payee, currency=currency, max_amount=amount, cart_hash=cart,
                    ttl_seconds=300, intent='push'), execution=dict(payee_id=target or payee,
                    currency=currency, amount=amount, cart_hash=cart, intent=direction))
    return [
        case('upi', 'UPI collect scam', 'human_upi', 'upi:user@oksbi', 'UPI',
             BENEFICIARY, 'INR', 24500, direction='collect'),
        case('agent', 'Agent payee swap', 'ai_agent', 'agent:checkout', 'FIDO_AP2',
             'merchant:aws-cloud-in', 'USD', 1850, target='merchant:rogue-offshore-99'),
        case('m2m', 'GPU compute burst', 'm2m_node', 'cluster:nvidia-h100-procure', 'X402_M2M',
             'merchant:gpu-compute', 'USD', 3200),
        case('clean', 'Verified payment', 'human_upi', 'upi:commuter@demo', 'UPI',
             'metro@demo', 'INR', 350),
    ]


def _velocity(m: Mandate, x: Execution, history: list[dict], now: int, ceiling_minor=None) -> tuple[int, int, int]:
    recent = [t for t in history if t['actor_id'] == m.actor_id and t['issuer_id'] == m.issuer_id
              and t.get('effective_action', t['decision']) != 'HARD_BLOCK' and t['created_at_ms'] > now - 60_000]
    total = minor(x.amount) + sum(minor(t['amount']) for t in recent if t['currency'] == x.currency)
    # Synthetic policy for this demonstration. Amounts are per 60-second window.
    ceiling = {'INR': 200_000, 'USD': 2500}[x.currency] * 100
    return len(recent) + 1, total, ceiling_minor or ceiling


def _gate(body: Verification, key, actor_id, ledger_id, history, now, claim_nonce, ceiling_minor, rules):
    m, x = body.mandate, body.execution
    try:
        public = verification_key(key, m.kid)
        authentic = verify_hash(public, DOMAIN, canonical_hash(m.model_dump(exclude={'signature'}, exclude_none=True)), m.signature)
    except ValueError:
        authentic = False
    if not authentic or m.ledger_id != ledger_id or m.issuer_id != actor_id:
        return ['mandate_signature_invalid' if not authentic else 'mandate_owner_mismatch'], False, 0, 0, 0
    reasons = []
    replay = any(t['consumed_nonce'] == m.nonce for t in history) or (claim_nonce is not None and not claim_nonce(m.nonce))
    if replay:
        reasons.append('nonce_replay')
    if not m.issued_at_ms <= now < m.issued_at_ms + m.ttl_seconds * 1000:
        reasons.append('mandate_expired')
    if m.payee_id != x.payee_id or canonical_hash(x.payee_id) != m.payee_hash:
        reasons.append('payee_hash_mismatch')
    if m.cart_hash != x.cart_hash:
        reasons.append('cart_hash_mismatch')
    if m.currency != x.currency:
        reasons.append('currency_mismatch')
    if minor(x.amount) > minor(m.max_amount):
        reasons.append('amount_ceiling_exceeded')
    if x.currency == 'INR' and minor(x.amount) > minor(rules.max_single_tx_amount_inr):
        reasons.append('single_payment_limit')
    if ceiling_minor is None and m.protocol == 'X402_M2M' and x.currency == 'USD':
        ceiling_minor = minor(rules.m2m_rolling_60s_cap_usd)
    count, total, limit = _velocity(m, x, history, now, ceiling_minor)
    if total > limit or count > 8:
        reasons.append('velocity_circuit_breaker')
    return reasons, not replay, count, total, limit


def _risk(m, x, history, count, total, limit, gate, rules):
    graph = network(m.actor_id, x.payee_id)
    reasons = []
    drift = 0
    if x.intent != m.intent:
        drift = 28
        reasons.append('collect_push_mismatch')
    if any(r in gate for r in ('payee_hash_mismatch', 'cart_hash_mismatch', 'currency_mismatch',
                               'amount_ceiling_exceeded', 'mandate_signature_invalid', 'mandate_owner_mismatch')):
        drift = 100
    graph_score = 0
    if graph['hops'] is not None:
        graph_score = {0: 100, 1: 65, 2: 16}.get(graph['hops'], 10)
        reasons.append(f"mule_proximity_{graph['hops']}_hops")
        route = _path(x.payee_id)
        if any(sum(a == n for a, _ in TRANSFERS) >= 2 and sum(b == n for _, b in TRANSFERS) >= 3 for n in route):
            graph_score += 6
            reasons.append('rapid_fan_in_out')
        if any(e['label'] == 'Shared device' for e in graph['edges']):
            graph_score += 5
            reasons.append('shared_device_cluster')
    trust = 0
    known = x.payee_id in TRUSTED or any(t['decision'] == 'ALLOW' and t['issuer_id'] == m.issuer_id
               and t['actor_id'] == m.actor_id and t['payee_id'] == x.payee_id for t in history)
    if not known and minor(x.amount) > {'INR': minor(rules.new_payee_step_up_threshold_inr), 'USD': 50_000}[x.currency]:
        trust = 40
        reasons.append('high_value_new_payee')
    velocity = 100 if {'velocity_circuit_breaker', 'nonce_replay'}.intersection(gate) else 0
    if not velocity and limit and m.actor_type != 'human_upi' and (count >= 4 or total * 5 >= limit * 4):
        velocity = 40
        reasons.append('autonomous_spend_spike')
    factors = dict(intent_drift_score=drift, mule_graph_score=min(graph_score, 100),
                   payee_trust_score=trust, velocity_anomaly_score=velocity)
    return factors, reasons, graph


# Timed-out scorers cannot touch the transaction. Bound both worker count and
# outstanding submissions so repeated timeouts cannot build an unbounded queue.
_scorers = ThreadPoolExecutor(max_workers=4, thread_name_prefix='payment-risk')
_slots = BoundedSemaphore(4)


def _score(timeout_ms, *args):
    if not _slots.acquire(blocking=False):
        raise TimeoutError
    try:
        future = _scorers.submit(_risk, *args)
    except BaseException:
        _slots.release()
        raise
    future.add_done_callback(lambda _: _slots.release())
    return future.result(timeout=timeout_ms / 1000)


def verify_payment_intent(body: Verification, key, user_id: str, ledger_id: str, history: list[dict],
                          now: int, cooling_ms: int, record, *, claim_nonce=None, tx_id=None,
                          mode='ENFORCE', timeout_ms=250, ceiling_minor=None, verified_by=None,
                          active_policy: PaymentPolicy | None = None, simulation_policy: PaymentPolicy | None = None) -> dict:
    """Live callers hold the database writer lock through the signed decision."""
    start = time.perf_counter_ns()
    m, x = body.mandate, body.execution
    rules = simulation_policy or active_policy or PaymentPolicy(enforcement_mode=mode)
    mode = rules.enforcement_mode
    gate, consume, count, total, limit = _gate(body, key, user_id, ledger_id, history, now, claim_nonce, ceiling_minor, rules)
    first = time.perf_counter_ns()
    try:
        inputs = (m, x, history, count, total, limit, tuple(gate), rules)
        # Keep dry runs out of the live scoring pool.
        factors, reasons, graph = _risk(*inputs) if simulation_policy else _score(timeout_ms, *inputs)
    except TimeoutError:
        # Only the optional risk stage may time out. Identity, nonce, velocity
        # and persistence failures cannot be bypassed by a timeout policy.
        factors, reasons, graph = {}, ['risk_timeout'], network(m.actor_id, x.payee_id)
        if mode != 'FAIL_OPEN_ON_TIMEOUT':
            gate.append('risk_timeout')
    risk = min(sum(factors.values()), 100)
    second = time.perf_counter_ns()
    mule_block = graph['hops'] is not None and graph['hops'] <= rules.block_mule_graph_hops_lte
    if gate or mule_block or risk >= rules.hard_block_risk_threshold:
        decision = 'HARD_BLOCK'
    elif risk >= rules.step_up_risk_threshold or m.intent != x.intent or graph['hops'] is not None:
        decision = 'STEP_UP_HOLD'
    else:
        decision = 'ALLOW'
    execution = x.model_dump()
    proof = dict(tx_id=tx_id or str(uuid4()), issuer_id=user_id, actor_id=m.actor_id, actor_type=m.actor_type,
                 protocol=m.protocol, payee_id=x.payee_id, currency=x.currency, amount=execution['amount'],
                 mandate=m.model_dump(exclude_none=True), execution=execution, created_at_ms=now,
                 expires_at_ms=m.issued_at_ms + m.ttl_seconds * 1000, consumed_nonce=m.nonce if consume else None,
                 release_after_ms=now + cooling_ms if decision == 'STEP_UP_HOLD' else now,
                 decision=decision, risk_score=risk, factors=factors, graph_path=graph,
                 velocity=dict(window_seconds=60, count=count, projected_minor=total, cap_minor=limit),
                 reason_codes=sorted(set(gate + reasons)) or ['within_mandate'])
    proof.update(enforcement_mode=mode, effective_action='ALLOW' if mode == 'SHADOW' else decision)
    if mode == 'SHADOW':
        proof['shadow_decision'] = decision
    if verified_by:
        proof['verified_by'] = verified_by
    receipt = record(proof)
    end = time.perf_counter_ns()
    stages = [
        dict(stage='A', latency_ms=(first-start)/1e6, status='BLOCK' if gate else 'PASS'),
        dict(stage='B', latency_ms=(second-first)/1e6, status='TIMEOUT' if 'risk_timeout' in reasons
             else 'BLOCK' if risk >= rules.hard_block_risk_threshold or mule_block
             else 'HOLD' if reasons else 'PASS'),
        dict(stage='C', latency_ms=(end-second)/1e6,
             status={'HARD_BLOCK':'BLOCK','STEP_UP_HOLD':'HOLD','ALLOW':'PASS'}[decision]),
    ]
    return {**proof, 'receipt':receipt, 'stages':stages, 'latency_ms':(end-start)/1e6}
