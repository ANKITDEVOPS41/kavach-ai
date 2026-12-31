"""Black-box simulation tests using the same database as real signed decisions."""
from contextlib import closing
from copy import deepcopy
import json

from fastapi.testclient import TestClient
import pytest

from app import db, enterprise, payments
from app.config import Settings
from app.core.payment_firewall import scenarios
from app.main import create_app

URL = '/api/v1/policies/simulate'
PAY = '/api/v1/payments/'
CASES = {s['id']:s for s in scenarios()}


@pytest.fixture
def service(tmp_path, database):
    settings = Settings(_env_file=None, jwt_secret='B'*43, kavach_db_path=tmp_path/'db'/'ledger.db',
                        database_url=database.url if isinstance(database, db.PostgresTarget) else '',
                        kavach_key_path=tmp_path/'keys'/'key.pem', kavach_demo_mode=False)
    with TestClient(create_app(settings)) as client:
        with db.transaction(settings.database) as conn:
            keys = {}
            for tenant in ('alpha','bravo'):
                enterprise.create_tenant(conn, tenant, mode='SHADOW' if tenant == 'bravo' else 'ENFORCE')
                keys[tenant] = {'X-API-Key':enterprise.create_key(conn, tenant, enterprise.SCOPES)}
            for scope in ['policies:write','audit:read','payments:verify','approvals:decide']:
                keys[scope] = {'X-API-Key':enterprise.create_key(conn, 'alpha', [scope])}
        yield client, keys, settings.database


def row(tx, case='clean', label=None):
    s = CASES[case]
    return dict(tx_id=tx, rail=s['intent']['protocol'], amount=s['execution']['amount'],
                currency=s['execution']['currency'], expected_outcome=label,
                payload=deepcopy(dict(intent=s['intent'], execution=s['execution'])))


def snapshot(database):
    # payment_events includes velocity, holds and review state in Sprint 1.
    with closing(db.connect(database)) as conn:
        conn.execute('BEGIN')
        return {table:sorted(json.dumps(dict(r), sort_keys=True) for r in conn.execute('SELECT * FROM '+table))
                for table in ('audit_ledger','payment_events','nonces','requests','webhooks','webhook_outbox',
                              'idempotency_records','policy_shadow_logs','tenants','settings','tamper_alerts',
                              'tenant_policies','workflow_leases')}


def issue(client, auth, case):
    item = row('real',case)
    intent = item['payload'].pop('intent')
    result = client.post(PAY+'mandates/issue', headers=auth, json=intent).raise_for_status().json()
    item['payload']['mandate'] = result['mandate']
    return item


def test_inline_exact_impact_and_read_only(service):
    client, keys, database = service
    items = [issue(client, keys['alpha'], 'clean'), row('held','upi','BLOCK_OR_HOLD'),
             row('burst','m2m','BLOCK_OR_HOLD'), row('swap','agent')]
    items[0]['expected_outcome'] = 'ALLOW'
    request = dict(baseline_policy=None, candidate_policy=dict(
        max_single_tx_amount_inr=300, m2m_rolling_60s_cap_usd=10000), transactions=items)
    before = snapshot(database)
    result = client.post(URL, headers=keys['policies:write'], json=request).raise_for_status().json()
    assert snapshot(database) == before
    assert result['baseline_counts'] == {'ALLOW':1,'STEP_UP_HOLD':1,'HARD_BLOCK':2}
    assert result['candidate_counts'] == {'ALLOW':1,'STEP_UP_HOLD':0,'HARD_BLOCK':3}
    assert result['decision_deltas'] == dict(unchanged=1,newly_blocked=2,newly_allowed=1,newly_held=0,
        transition_matrix={'ALLOW->HARD_BLOCK':1,'STEP_UP_HOLD->HARD_BLOCK':1,'HARD_BLOCK->ALLOW':1})
    assert result['impact_metrics'] == dict(estimated_volume_newly_protected={'INR':350,'USD':0},
        false_positive_delta=1,fraud_catch_delta=-1,has_ground_truth_labels=True)
    assert result['results'][0]['added_reason_codes']
    assert result['results'][2]['removed_reason_codes']
    assert client.post(PAY+'verify', headers=keys['alpha'], json=items[0]['payload']).json()['decision']=='ALLOW'


def test_isolation_scopes_and_history(service):
    client, keys, database = service
    req = dict(candidate_policy={'max_single_tx_amount_inr':100},use_stored_history=True,history_limit=1)
    assert client.post(URL,json=req).status_code == 401
    assert client.post(URL,headers=keys['payments:verify'],json=req).status_code == 403
    assert client.post(URL,headers=keys['audit:read'],json=req).json()['total_evaluated']==0
    for tenant,case in [('alpha','clean'),('alpha','upi'),('bravo','agent')]:
        item = issue(client,keys[tenant],case)
        auth = dict(keys[tenant], **{'Idempotency-Key':case})
        result = client.post(PAY+'verify',headers=auth,json=item['payload']).raise_for_status().json()
        if case=='upi':
            held = result['tx_id']
    before = snapshot(database)
    a = client.post(URL,headers=keys['audit:read'],json=req).raise_for_status().json()
    b = client.post(URL,headers=keys['bravo'],json=req).raise_for_status().json()
    assert snapshot(database)==before
    assert a['tenant_id']=='alpha' and [r['tx_id'] for r in a['results']]==[held]
    assert [r['tx_id'] for r in b['results']]==[result['tx_id']]
    assert b['baseline_policy_snapshot']['enforcement_mode']=='SHADOW'
    assert a['impact_metrics']['false_positive_delta'] is None
    assert a['impact_metrics']['fraud_catch_delta'] is None
    assert a['impact_metrics']['has_ground_truth_labels'] is False


def send_upi(client, headers, amount, ttl=300):
    item = row('payment')['payload']
    intent = dict(item['intent'], actor_id='payer01', payee_id='payee@merchant', max_amount=amount, ttl_seconds=ttl)
    mandate = client.post(PAY+'mandates/issue', headers=headers, json=intent).raise_for_status().json()['mandate']
    execution = dict(item['execution'], payee_id=intent['payee_id'], amount=amount)
    payload = dict(mandate=mandate, execution=execution)
    return client.post(PAY+'verify', headers=headers, json=payload).raise_for_status().json()


def test_rejected_hold_replay_agrees_across_window_sizes(service):
    client, keys, database = service
    first = send_upi(client, keys['alpha'], 100_000)
    assert first['decision'] == 'STEP_UP_HOLD'
    response = client.post(PAY+'transactions/'+first['tx_id']+'/decision', headers=keys['approvals:decide'],
                           json=dict(approve=False, note='Independent rejection'))
    assert response.raise_for_status().json()['decision'] == 'HARD_BLOCK'
    second = send_upi(client, keys['alpha'], 110_000)
    assert second['decision'] == 'STEP_UP_HOLD'
    before = snapshot(database)
    replay = client.post(PAY+'transactions/'+second['tx_id']+'/replay', headers=keys['audit:read'], json={})
    assert replay.raise_for_status().json()['would_decide'] == second['decision']
    for limit in (1, 2):
        body = dict(use_stored_history=True, history_limit=limit, candidate_policy={})
        rows = client.post(URL, headers=keys['audit:read'], json=body).raise_for_status().json()['results']
        assert len(rows) == limit and rows[-1]['tx_id'] == second['tx_id']
        assert rows[-1]['baseline_decision'] == rows[-1]['candidate_decision'] == second['decision']
    # A branch that allowed the first payment must still count its spend.
    body['candidate_policy'] = dict(new_payee_step_up_threshold_inr=200_000)
    rows = client.post(URL, headers=keys['alpha'], json=body).raise_for_status().json()['results']
    assert [r['candidate_decision'] for r in rows] == ['ALLOW', 'HARD_BLOCK']
    assert snapshot(database) == before


def test_review_after_cohort_start_does_not_change_earlier_spend(service):
    client, keys, _ = service
    first = send_upi(client, keys['alpha'], 100_000)
    second = send_upi(client, keys['alpha'], 110_000)
    assert second['decision'] == 'HARD_BLOCK'
    client.post(PAY+'transactions/'+first['tx_id']+'/decision', headers=keys['approvals:decide'],
                json=dict(approve=False, note='Late rejection')).raise_for_status()
    third = send_upi(client, keys['alpha'], 110_000)
    assert third['decision'] == 'STEP_UP_HOLD'
    body = dict(use_stored_history=True, history_limit=2, candidate_policy={})
    rows = client.post(URL, headers=keys['alpha'], json=body).raise_for_status().json()['results']
    assert [r['baseline_decision'] for r in rows] == [second['decision'], third['decision']]


@pytest.mark.parametrize('outcome', ['approval', 'expiry'])
def test_stored_replay_applies_approvals_and_expiry(service, monkeypatch, outcome):
    client, keys, database = service
    now = payments._now()
    monkeypatch.setattr(payments, '_now', lambda: now)
    first = send_upi(client, keys['alpha'], 100_000, ttl=1 if outcome == 'expiry' else 300)
    if outcome == 'expiry':
        now = first['expires_at_ms']
        payments.expire_holds(database, client.app.state.key)
        expected = 'STEP_UP_HOLD'
    else:
        now = first['release_after_ms']
        client.post(PAY+'transactions/'+first['tx_id']+'/decision', headers=keys['approvals:decide'],
                    json=dict(approve=True, note='Independent approval')).raise_for_status()
        expected = 'ALLOW'
    second = send_upi(client, keys['alpha'], 110_000)
    assert second['decision'] == expected
    before = snapshot(database)
    response = client.post(URL, headers=keys['audit:read'], json=dict(use_stored_history=True, candidate_policy={}))
    rows = response.raise_for_status().json()['results']
    assert [r['baseline_decision'] for r in rows] == ['STEP_UP_HOLD', expected]
    assert rows[-1]['candidate_decision'] == expected
    assert snapshot(database) == before


def test_persisted_policy_thresholds_and_shadow_deltas(service):
    client, keys, database = service
    url = PAY+'policy'
    assert client.get(url).status_code == 401
    assert client.get(url, headers=keys['payments:verify']).status_code == 403
    writer = keys['policies:write']
    assert client.post(url, headers=keys['audit:read'], json={'mode':'ENFORCE'}).status_code == 403
    fields = dict(enforcement_mode='ENFORCE', max_single_tx_amount_inr=300,
                  new_payee_step_up_threshold_inr=500, m2m_rolling_60s_cap_usd=4500,
                  step_up_risk_threshold=35, hard_block_risk_threshold=95, block_mule_graph_hops_lte=2)
    updated = client.post(url, headers=writer, json=dict(fields, mode='ENFORCE')).raise_for_status().json()
    assert updated['mode'] == 'ENFORCE' and updated['policy'] == fields
    for invalid in ({'mode':'SHADOW','enforcement_mode':'ENFORCE'}, {'step_up_risk_threshold':96}, {}):
        assert client.post(url, headers=writer, json=invalid).status_code == 422
    assert client.get(url, headers=keys['audit:read']).raise_for_status().json() == fields
    assert client.get(url, headers=keys['bravo']).json()['max_single_tx_amount_inr'] != 300
    payment = issue(client, keys['alpha'], 'clean')
    tx = client.post(PAY+'verify', headers=keys['alpha'], json=payment['payload']).raise_for_status().json()
    assert tx['decision'] == 'HARD_BLOCK' and 'single_payment_limit' in tx['reason_codes']
    replay = client.post(PAY+'transactions/'+tx['tx_id']+'/replay', headers=keys['audit:read'], json={})
    assert replay.json()['would_decide'] == 'HARD_BLOCK'
    before = snapshot(database)
    body = dict(use_stored_history=True, candidate_policy={'mode':'SHADOW'})
    result = client.post(URL, headers=writer, json=body).raise_for_status().json()
    assert snapshot(database) == before
    assert result['baseline_policy_snapshot'] == fields
    assert result['decision_deltas']['unchanged'] == 1
    assert result['results'][0]['effective_action_changed'] is True
    assert result['effective_action_changed'] == 1
    assert result['effective_action_deltas'] == dict(unchanged=0, newly_blocked=0, newly_held=0,
        newly_allowed=1, transition_matrix={'HARD_BLOCK->ALLOW':1})
    assert client.post(url, headers=writer, json={'mode':'SHADOW'}).json()['mode'] == 'SHADOW'
    with TestClient(create_app(client.app.state.settings)) as restarted:
        assert restarted.get(url, headers=writer).json() == dict(fields, enforcement_mode='SHADOW')
        payment = issue(restarted, keys['alpha'], 'clean')
        tx = restarted.post(PAY+'verify', headers=keys['alpha'], json=payment['payload']).json()
        assert tx['decision'] == 'HARD_BLOCK' and tx['effective_action'] == 'ALLOW'


def test_policy_tampering_fails_closed(service):
    client, keys, database = service
    client.post(PAY+'policy', headers=keys['alpha'], json={'max_single_tx_amount_inr':300}).raise_for_status()
    payload = issue(client, keys['alpha'], 'clean')['payload']
    with db.transaction(database) as conn:
        conn.execute("DELETE FROM tenant_policies WHERE tenant_id='alpha'")
    before = snapshot(database)
    assert client.post(PAY+'verify', headers=keys['alpha'], json=payload).status_code == 503
    assert client.post(URL, headers=keys['alpha'], json=dict(use_stored_history=True, candidate_policy={})).status_code == 503
    assert snapshot(database) == before


def test_bounds_and_validation(service):
    client, keys, _ = service
    for bad in [dict(transactions=[]),dict(use_stored_history=True,history_limit=501),
                dict(transactions=[row(str(i)) for i in range(501)]),
                dict(transactions=[row('a')],use_stored_history=True),
                dict(transactions=[dict(row('a'),amount=1)])]:
        response = client.post(URL, headers=keys['alpha'], json=dict(candidate_policy={},**bad))
        assert response.status_code == 422 and response.json()['error']['details']


def test_risk_thresholds_and_tenant_demo(tmp_path):
    settings = Settings(_env_file=None,jwt_secret='C'*43,kavach_demo_mode=True,database_url='',
                        kavach_db_path=tmp_path/'db'/'demo.db',kavach_key_path=tmp_path/'keys'/'key.pem')
    with TestClient(create_app(settings)) as client:
        login = client.post('/api/v1/auth/demo-launch',json={'role':'EMPLOYEE'}).json()
        headers = {'Authorization':'Bearer '+login['access_token']}
        assert client.get(PAY+'policy', headers=headers).raise_for_status().json()['enforcement_mode'] == 'ENFORCE'
        item = row('high')
        item['payload']['intent']['payee_id'] = item['payload']['execution']['payee_id'] = 'new@merchant'
        data = client.post(URL,headers=headers,json=dict(transactions=[item,row('mule','upi')],
            candidate_policy=dict(new_payee_step_up_threshold_inr=100,block_mule_graph_hops_lte=2))).json()
        assert data['tenant_id']=='sandbox'
        assert data['decision_deltas']['transition_matrix']=={'ALLOW->STEP_UP_HOLD':1,'STEP_UP_HOLD->HARD_BLOCK':1}
        assert data['results'][0]['candidate_risk_score']==40
