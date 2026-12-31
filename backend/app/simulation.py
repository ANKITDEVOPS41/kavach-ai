"""Compare policies over an ordered cohort with isolated nonce and velocity histories."""
from collections import Counter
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
    baseline_policy: fw.PaymentPolicy | None = None
    candidate_policy: fw.PaymentPolicy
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


def _inputs(batch, user, ledger, key, history, now):
    if batch.use_stored_history:
        for row in history[-batch.history_limit:]:
            body = fw.Verification(mandate=row['mandate'], execution=row['execution'])
            yield row['tx_id'], body, row['issuer_id'], row['created_at_ms'], key, None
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


def run(batch, user, ledger, key, history, now):
    active = fw.PaymentPolicy(enforcement_mode=user['mode'])
    baseline = batch.baseline_policy or active
    candidate = batch.candidate_policy
    if 'enforcement_mode' not in candidate.model_fields_set:
        candidate = candidate.model_copy(update={'enforcement_mode':active.enforcement_mode})
    prior = history[:-batch.history_limit] if batch.use_stored_history else []
    histories = (list(prior), list(prior))
    counts = [dict(ALLOW=0, STEP_UP_HOLD=0, HARD_BLOCK=0) for _ in histories]
    changes = Counter()
    transitions = Counter()
    protected = {'INR':0, 'USD':0}
    labels = Counter()
    results = []
    for tx_id, body, issuer, at, signer, expected in _inputs(batch, user, ledger, key, history, now):
        for rules, records, totals in zip((baseline, candidate), histories, counts):
            result = fw.verify_payment_intent(body, signer, issuer, ledger, records, at, 0,
                lambda proof: None, tx_id=tx_id, simulation_policy=rules)
            records.append(result)
            totals[result['decision']] += 1

        old, new = (records[-1] for records in histories)
        a, b = old['decision'], new['decision']
        if a != b:
            changes[b] += 1
            transitions[f'{a}->{b}'] += 1
            if a == 'ALLOW':
                protected[new['currency']] += fw.minor(new['amount'])
        if expected:
            labels[expected] += int(b != 'ALLOW') - int(a != 'ALLOW')
        results.append(dict(tx_id=tx_id, rail=new['protocol'], amount=new['amount'], currency=new['currency'],
            baseline_decision=a, candidate_decision=b, changed=a != b,
            baseline_effective_action=old['effective_action'], candidate_effective_action=new['effective_action'],
            baseline_risk_score=old['risk_score'], candidate_risk_score=new['risk_score'],
            added_reason_codes=sorted(set(new['reason_codes']) - set(old['reason_codes'])),
            removed_reason_codes=sorted(set(old['reason_codes']) - set(new['reason_codes']))))

    return dict(simulation_id='sim_'+str(uuid4()), tenant_id=user['tenant_id'],
        evaluated_at=datetime.fromtimestamp(now/1000, timezone.utc).isoformat(),
        total_evaluated=len(results), baseline_policy_snapshot=baseline.model_dump(),
        candidate_policy_snapshot=candidate.model_dump(), baseline_counts=counts[0], candidate_counts=counts[1],
        decision_deltas=dict(unchanged=len(results)-sum(changes.values()), newly_blocked=changes['HARD_BLOCK'],
            newly_held=changes['STEP_UP_HOLD'], newly_allowed=changes['ALLOW'], transition_matrix=dict(transitions)),
        impact_metrics=dict(estimated_volume_newly_protected={k:v/100 for k,v in protected.items()},
            has_ground_truth_labels=bool(labels), false_positive_delta=labels['ALLOW'] if labels else None,
            fraud_catch_delta=labels['BLOCK_OR_HOLD'] if labels else None), results=results)

