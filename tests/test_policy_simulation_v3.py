"""Black-box simulation tests using the same database as real signed decisions."""
from contextlib import closing
from copy import deepcopy
import json

from fastapi.testclient import TestClient
import pytest

from app import db, enterprise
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
            for scope in ['policies:write','audit:read','payments:verify']:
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
                              'idempotency_records','policy_shadow_logs','tenants','settings','tamper_alerts')}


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
        item = row('high')
        item['payload']['intent']['payee_id'] = item['payload']['execution']['payee_id'] = 'new@merchant'
        data = client.post(URL,headers=headers,json=dict(transactions=[item,row('mule','upi')],
            candidate_policy=dict(new_payee_step_up_threshold_inr=100,block_mule_graph_hops_lte=2))).json()
        assert data['tenant_id']=='sandbox'
        assert data['decision_deltas']['transition_matrix']=={'ALLOW->STEP_UP_HOLD':1,'STEP_UP_HOLD->HARD_BLOCK':1}
        assert data['results'][0]['candidate_risk_score']==40

