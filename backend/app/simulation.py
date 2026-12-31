"""Compare policies over an ordered cohort with isolated nonce and velocity histories."""
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import Field, model_validator

from app.core import payment_firewall as fw
from app.models.schemas import Strict


class Scenario(Strict):
    intent: fw.Intent
    execution: fw.Execution


class Item(Strict):
    tx_id: str = Field(min_length=1, max_length=128)
    rail: fw.Rail
    amount: fw.Money
    currency: fw.Currency
    expected_outcome: Literal['ALLOW','BLOCK_OR_HOLD'] | None = None
    payload: fw.Verification | Scenario

    @model_validator(mode='after')
    def check_metadata(self):
        intent = self.payload.mandate if isinstance(self.payload, fw.Verification) else self.payload.intent
        execution = self.payload.execution
        if (self.rail, self.amount, self.currency) != (intent.protocol, execution.amount, execution.currency):
            raise ValueError('Metadata must match the execution and mandate rail')
        return self


class Batch(Strict):
    baseline_policy: fw.PolicyFields | None = None
    candidate_policy: fw.PolicyFields
    use_stored_history: bool = False
    history_limit: int = Field(default=200, ge=1, le=500)
    transactions: list[Item] = Field(default_factory=list, max_length=500)

    @model_validator(mode='after')
    def check_source(self):
        if self.use_stored_history == bool(self.transactions):
            raise ValueError('Choose stored history or a nonempty transaction list')
        if len({t.tx_id for t in self.transactions}) != len(self.transactions):
            raise ValueError('Transaction IDs must be unique')
        return self


def _inputs(batch, user, ledger, key, history, now, histories):
    if batch.use_stored_history:
        cohort = deque((e['seq'] for e in history if e['event_type'] == 'PAYMENT_VERIFY'),
                       maxlen=batch.history_limit)
        if not cohort:
            return
        for event in history:
            row, tx_id = event['proof'], event['tx_id']
            if event['seq'] < cohort[0]:
                for records in histories:
                    records[tx_id] = row
                continue
            if event['event_type'] == 'PAYMENT_REVIEW':
                # Apply observed outcomes only to branches that actually paused.
                for records in histories:
                    current = records[tx_id]
                    if current.get('effective_action', current['decision']) == 'STEP_UP_HOLD':
                        records[tx_id] = dict(current, decision=row['decision'], effective_action=row['decision'],
                                              reviewed_at_ms=row['reviewed_at_ms'], reason_codes=row['reason_codes'])
                continue
            body = fw.Verification(mandate=row['mandate'], execution=row['execution'])
            yield tx_id, body, row['issuer_id'], row['created_at_ms'], key, None
        return

    # Stress fixtures never receive a production signature. Real verification
    # payloads still go through the configured key ring and tenant ownership gate.
    scratch = Ed25519PrivateKey.generate()
    for item in batch.transactions:
        body = item.payload
        signer = key
        if isinstance(body, Scenario):
            signer = scratch
            mandate = fw.issue_mandate(body.intent, user['issuer_id'], ledger, scratch, now)
            body = fw.Verification(mandate=mandate, execution=body.execution)
        yield item.tx_id, body, user['issuer_id'], now, signer, item.expected_outcome


def _deltas(results, field):
    changes = Counter()
    transitions = Counter()
    for row in results:
        before, after = row['baseline_' + field], row['candidate_' + field]
        if before != after:
            changes[after] += 1
            transitions[f'{before}->{after}'] += 1
    return dict(unchanged=len(results)-sum(changes.values()), newly_blocked=changes['HARD_BLOCK'],
                newly_held=changes['STEP_UP_HOLD'], newly_allowed=changes['ALLOW'], transition_matrix=dict(transitions))


def run(batch, user, ledger, key, history, now, baseline, candidate):
    histories = ({}, {})
    counts = [dict(ALLOW=0, STEP_UP_HOLD=0, HARD_BLOCK=0) for _ in histories]
    protected = {'INR':0, 'USD':0}
    labels = Counter()
    results = []
    for tx_id, body, issuer, at, signer, expected in _inputs(batch, user, ledger, key, history, now, histories):
        for rules, records, totals in zip((baseline, candidate), histories, counts):
            result = fw.verify_payment_intent(body, signer, issuer, ledger, list(records.values()), at, 0,
                lambda proof: None, tx_id=tx_id, simulation_policy=rules)
            records[tx_id] = result
            totals[result['decision']] += 1

        old, new = (records[tx_id] for records in histories)
        a, b = old['decision'], new['decision']
        if a == 'ALLOW' and a != b:
            protected[new['currency']] += fw.minor(new['amount'])
        if expected:
            labels[expected] += int(b != 'ALLOW') - int(a != 'ALLOW')
        results.append(dict(tx_id=tx_id, rail=new['protocol'], amount=new['amount'], currency=new['currency'],
            baseline_decision=a, candidate_decision=b, changed=a != b,
            baseline_effective_action=old['effective_action'], candidate_effective_action=new['effective_action'],
            effective_action_changed=old['effective_action'] != new['effective_action'],
            baseline_risk_score=old['risk_score'], candidate_risk_score=new['risk_score'],
            added_reason_codes=sorted(set(new['reason_codes']) - set(old['reason_codes'])),
            removed_reason_codes=sorted(set(old['reason_codes']) - set(new['reason_codes']))))

    return dict(simulation_id='sim_'+str(uuid4()), tenant_id=user['tenant_id'],
        evaluated_at=datetime.fromtimestamp(now/1000, timezone.utc).isoformat(),
        total_evaluated=len(results), baseline_policy_snapshot=baseline.model_dump(),
        candidate_policy_snapshot=candidate.model_dump(), baseline_counts=counts[0], candidate_counts=counts[1],
        decision_deltas=_deltas(results, 'decision'),
        effective_action_changed=sum(row['effective_action_changed'] for row in results),
        effective_action_deltas=_deltas(results, 'effective_action'),
        impact_metrics=dict(estimated_volume_newly_protected={k:v/100 for k,v in protected.items()},
            has_ground_truth_labels=bool(labels), false_positive_delta=labels['ALLOW'] if labels else None,
            fraud_catch_delta=labels['BLOCK_OR_HOLD'] if labels else None), results=results)
