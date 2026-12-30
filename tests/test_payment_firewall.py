"""Real FastAPI, Ed25519 and disk-backed SQLite. Only the payment clock is controlled."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app import db, payments
from app.config import Settings
from app.core import audit, auth
from app.core.canonical import canonical_hash
from app.main import create_app


BASE = '/api/v1/payments'


@pytest.fixture
def api(tmp_path, monkeypatch):
    settings = Settings(_env_file=None, jwt_secret='A' * 43, kavach_db_path=tmp_path/'db'/'ledger.sqlite3',
                        kavach_key_path=tmp_path/'keys'/'key.pem', kavach_demo_mode=False,
                        kavach_enable_tamper_demo=False, kavach_classifier_mode='deterministic')
    app = create_app(settings)
    clock = [payments._now()]
    monkeypatch.setattr(payments, '_now', lambda: clock[0])
    with TestClient(app) as client:
        headers = {}
        with db.transaction(settings.kavach_db_path) as conn:
            for name, role in [('owner','EMPLOYEE'), ('other','EMPLOYEE'), ('reviewer','APPROVER'), ('audit','AUDITOR')]:
                identity = dict(id=str(uuid4()), role=role)
                conn.execute('INSERT INTO users(id,email,password_hash,role,created_at_ms) VALUES (?,?,?,?,?)',
                             (identity['id'], name+'@example.com', 'disabled', role, clock[0]))
                headers[name] = {'Authorization': 'Bearer ' + auth.issue_token(settings.jwt_secret_bytes, identity)}

        def post(path, data, user='owner'):
            return client.post(BASE + path, headers=headers[user], json=data)

        def get(path, user='owner'):
            return client.get(BASE + path, headers=headers[user]).raise_for_status().json()

        def issue(name='clean', **changes):
            scenario = next(s for s in get('/scenarios')['items'] if s['id'] == name)
            mandate = post('/mandates/issue', {**scenario['intent'], **changes}).raise_for_status().json()['mandate']
            return {'mandate':mandate, 'execution':scenario['execution']}

        yield post, get, issue, clock, app


def test_four_decisions_and_independent_signed_export(api):
    post, get, issue, _, app = api
    for name, expected in [('clean','ALLOW'), ('agent','HARD_BLOCK'), ('m2m','HARD_BLOCK'), ('upi','STEP_UP_HOLD')]:
        result = post('/verify', issue(name)).raise_for_status().json()
        assert result['decision'] == expected
        assert [n['kind'] for n in result['graph_path']['nodes']] == (
            ['payer','payee','relay','mule'] if name == 'upi' else ['payer','payee'])
        assert result['latency_ms'] == pytest.approx(sum(s['latency_ms'] for s in result['stages']))
        assert result['integrity_ms'] >= 0
        receipt = result.pop('receipt')
        assert receipt['decision'] == expected
        assert receipt['payload_hash'] == canonical_hash({k:v for k,v in result.items()
                                                         if k not in ('latency_ms','integrity_ms','stages')})
        if name == 'agent':
            assert 'payee_hash_mismatch' in result['reason_codes']
        if name == 'm2m':
            assert 'velocity_circuit_breaker' in result['reason_codes']
        if name == 'upi':
            assert result['graph_path']['hops'] == 2
            assert result['graph_path'] == get('/mule-graph')
            assert {'high_value_new_payee','collect_push_mismatch','shared_device_cluster',
                    'rapid_fan_in_out'}.issubset(result['reason_codes'])
    stats = get('/metrics')
    assert (stats['total'], stats['blocked'], stats['held'], stats['allowed']) == (4, 2, 1, 1)
    assert stats['protected_volume'] == {'INR':24850, 'USD':5050}
    assert stats['p95_ms'] >= stats['p50_ms'] > 0
    with db.transaction(app.state.settings.kavach_db_path) as conn:
        ledger_id = conn.execute('SELECT ledger_id FROM settings').fetchone()[0]
        exported = audit.export_bundle(conn, app.state.key, ledger_id)
        assert audit.verify_bundle(exported, audit.key_id(app.state.key.public_key()))['valid']


@pytest.mark.parametrize('field,value,code', [
    ('cart_hash','1'*64,'cart_hash_mismatch'), ('payee_id','merchant:wrong','payee_hash_mismatch'),
    ('amount',350.01,'amount_ceiling_exceeded'), ('currency','USD','currency_mismatch'),
])
def test_execution_drift_consumes_nonce(api, field, value, code):
    post, _, issue, *_ = api
    body = issue()
    changed = deepcopy(body)
    changed['execution'][field] = value
    tx = post('/verify', changed).json()
    assert tx['decision'] == 'HARD_BLOCK' and code in tx['reason_codes']
    assert 'nonce_replay' in post('/verify', body).json()['reason_codes']


def test_expired_mandate_signature_ownership_and_cents(api):
    post, get, issue, clock, _ = api
    body = issue(ttl_seconds=1, max_amount=350.15)
    altered = deepcopy(body)
    altered['mandate']['actor_id'] = 'agent:other'
    assert 'mandate_signature_invalid' in post('/verify', altered).json()['reason_codes']
    assert 'mandate_owner_mismatch' in post('/verify', body, 'other').json()['reason_codes']
    assert get('/transactions')['total'] == 1
    assert get('/transactions', 'audit')['total'] == 2
    body['execution']['amount'] = 0.001
    assert post('/verify', body).status_code == 422
    body['execution']['amount'] = 350.15
    clock[0] += 1000
    assert 'mandate_expired' in post('/verify', body).json()['reason_codes']
    assert post('/verify', body, 'reviewer').status_code == 403


def test_concurrent_nonce_consumption(api):
    post, _, issue, *_ = api
    body = issue()
    with ThreadPoolExecutor(2) as pool:
        responses = list(pool.map(lambda _: post('/verify', body).raise_for_status().json(), range(2)))
    assert sorted(r['decision'] for r in responses) == ['ALLOW', 'HARD_BLOCK']
    assert sum('nonce_replay' in r['reason_codes'] for r in responses) == 1


def test_velocity_window_counts_real_issued_transactions(api):
    post, _, issue, clock, _ = api
    def send():
        body = issue('m2m', max_amount=950)
        body['execution']['amount'] = 950
        return post('/verify', body).json()
    assert send()['decision'] == 'ALLOW'
    assert send()['decision'] == 'ALLOW'
    blocked = send()
    assert blocked['decision'] == 'HARD_BLOCK' and 'velocity_circuit_breaker' in blocked['reason_codes']
    assert blocked['velocity']['count'] == 3
    clock[0] += 60_001
    assert send()['decision'] == 'ALLOW'


@pytest.mark.parametrize('approve', [True, False])
def test_independent_review_cooling_and_double_decision(api, approve):
    post, get, issue, clock, _ = api
    held = post('/verify', issue('upi')).json()
    path = f"/transactions/{held['tx_id']}/decision"
    data = {'approve':approve, 'note':'Verified via independent callback'}
    assert post(path, data).status_code == 403
    assert post(path, data, 'audit').status_code == 403
    if approve:
        assert post(path, data, 'reviewer').json()['error']['code'] == 'COOLING_OFF'
        clock[0] = held['release_after_ms']
    final = post(path, data, 'reviewer').raise_for_status().json()
    assert final['decision'] == ('ALLOW' if approve else 'HARD_BLOCK')
    assert final['verification_receipt_hash'] == held['receipt']['receipt_hash']
    assert post(path, data, 'reviewer').status_code == 409
    assert get('/transactions?decision=STEP_UP_HOLD', 'reviewer')['total'] == 0
    assert get('/transactions?tx_id=' + held['tx_id'])['items'] == [final]
    assert get('/metrics')['total'] == 1


def test_expiration_is_a_signed_terminal_transition(api):
    post, get, issue, clock, app = api
    held = post('/verify', issue('upi')).json()
    path = f"/transactions/{held['tx_id']}/decision"
    clock[0] = held['expires_at_ms']
    response = post(path, {'approve':True,'note':'Too late'}, 'reviewer')
    assert response.json()['error']['code'] == 'EXPIRED'
    payments.expire_holds(app.state.settings.kavach_db_path, app.state.key)
    final = get('/transactions')['items'][0]
    assert final['decision'] == 'HARD_BLOCK' and final['receipt']['actor_role'] == 'SYSTEM'
    assert 'hold_expired' in final['reason_codes']


def test_modified_held_payload_cannot_be_released(api):
    post, _, issue, clock, app = api
    held = post('/verify', issue('upi')).json()
    with db.transaction(app.state.settings.kavach_db_path) as conn:
        conn.execute("UPDATE payment_events SET proof=json_set(proof,'$.amount',1)")
    clock[0] = held['release_after_ms']
    response = post(f"/transactions/{held['tx_id']}/decision", {'approve':True,'note':'Reviewed'}, 'reviewer')
    assert response.status_code == 503 and response.json()['error']['code'] == 'PAYMENT_INTEGRITY_FAILURE'
