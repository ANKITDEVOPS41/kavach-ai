"""Sprint 1 contracts through HTTP, real signatures and independent DB connections."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import hmac
import json
import time
from threading import Barrier, Event
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from fastapi.testclient import TestClient
import pytest

from app import db, enterprise, webhooks
from app.config import Settings
from app.core import auth, crypto, payment_firewall as fw, policy
from app.core.canonical import canonical_hash
from app.main import create_app

BASE = '/api/v1/payments'
CASES = {case['id']: case for case in fw.scenarios()}


@pytest.fixture
def config(tmp_path, monkeypatch, database):
    for name in ('DATABASE_URL', 'KAVACH_SIGNING_PRIVATE_KEY_PEM', 'KAVACH_SIGNING_KID', 'KAVACH_VERIFY_JWKS'):
        monkeypatch.delenv(name, raising=False)
    return Settings(_env_file=None, jwt_secret='A'*43, kavach_db_path=tmp_path/'private'/'db.sqlite3',
                    database_url=database.url if isinstance(database, db.PostgresTarget) else '',
                    kavach_key_path=tmp_path/'keys'/'key.pem', kavach_demo_mode=False)


def provision(config, name, scopes=None, mode='ENFORCE'):
    with db.transaction(config.database) as conn:
        enterprise.create_tenant(conn, name, mode=mode)
        token = enterprise.create_key(conn, name, scopes or enterprise.SCOPES)
        assert token.startswith('kv_live_')
        assert token not in repr([dict(row) for row in conn.execute('SELECT * FROM api_keys')])
    return {'Authorization': 'Bearer ' + token}


@pytest.fixture
def api(config):
    with TestClient(create_app(config)) as client:
        yield client, provision(config, 'alpha')


def issue(client, headers, case='clean', amount=None):
    intent = dict(CASES[case]['intent'])
    execution = dict(CASES[case]['execution'])
    if amount:
        intent['max_amount'] = execution['amount'] = amount
    data = client.post(BASE+'/mandates/issue', headers=headers, json=intent).raise_for_status().json()
    return {'mandate': data['mandate'], 'execution': execution}


def verify(client, headers, body):
    return client.post(BASE+'/verify', headers=headers, json=body).raise_for_status().json()


def test_jwks_rotation_across_restarts(config, monkeypatch):
    receipts = []
    for kid in ('kid-1', 'kid-2'):
        private = Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        monkeypatch.setenv('KAVACH_SIGNING_PRIVATE_KEY_PEM', base64.b64encode(private).decode())
        monkeypatch.setenv('KAVACH_SIGNING_KID', kid)
        with TestClient(create_app(config)) as client:
            keys = client.get('/.well-known/jwks.json').raise_for_status().json()
            if kid == 'kid-1':
                headers = provision(config, 'alpha')
                data = client.post(BASE+'/mandates/issue', headers=headers, json=CASES['clean']['intent']).json()
                body = {'mandate': data['mandate'], 'execution': CASES['clean']['execution']}
                monkeypatch.setenv('KAVACH_VERIFY_JWKS', json.dumps(keys))
            else:
                data = verify(client, headers, body)
                assert data['decision'] == 'ALLOW'
            assert data['receipt']['kid'] == kid
            receipts.append(data['receipt'])
    public = {j['kid']: j for j in keys['keys']}
    assert set(public) == {'kid-1', 'kid-2'}
    for receipt in receipts:
        jwk = public[receipt['kid']]
        assert jwk['kty'] == 'OKP' and jwk['crv'] == 'Ed25519' and 'd' not in jwk
        digest = receipt.pop('receipt_hash')
        signature = crypto.unb64url(receipt.pop('ed25519_signature'))
        assert canonical_hash(receipt) == digest
        Ed25519PublicKey.from_public_bytes(crypto.unb64url(jwk['x'])).verify(
            signature, crypto.RECEIPT_DOMAIN + bytes.fromhex(digest))


def test_isolation_and_scopes(api, config):
    client, a = api
    b = provision(config, 'bravo')
    restricted = provision(config, 'charlie', {'payments:verify'})
    body = issue(client, a)
    result = verify(client, a, body)
    seq = str(result['receipt']['seq'])
    assert client.get('/api/v1/audit/'+seq, headers=a).json() == result['receipt']
    assert client.get('/api/v1/audit/'+seq, headers=b).status_code == 404
    assert client.get('/api/v1/audit', headers=b).json()['total'] == 0
    assert client.get(BASE+'/transactions', headers=b).json()['total'] == 0
    assert client.get(BASE+'/metrics', headers=b).json()['total'] == 0
    assert client.get('/api/v1/audit/export', headers=b).status_code == 401
    assert client.get(BASE+'/transactions', headers=restricted).status_code == 403
    assert client.post(BASE+'/mandates/issue', headers=restricted, json=CASES['clean']['intent']).status_code == 403
    assert verify(client, b, body)['decision'] == 'HARD_BLOCK'
    assert client.post('/api/v1/auth/demo-launch', json={'role':'AUDITOR'}).status_code == 403


def race(bodies, client, headers):
    barrier = Barrier(len(bodies))
    def submit(body):
        barrier.wait(timeout=15)
        return verify(client, headers, body)
    with ThreadPoolExecutor(max_workers=len(bodies)) as pool:
        return list(pool.map(submit, bodies))


@pytest.mark.parametrize('parallelism', [20, 50])
def test_atomic_nonce(api, parallelism):
    client, headers = api
    results = race([issue(client, headers)] * parallelism, client, headers)
    assert sum(r['decision'] == 'ALLOW' for r in results) == 1
    assert sum('nonce_replay' in r['reason_codes'] and r['decision'] == 'HARD_BLOCK' for r in results) == parallelism-1


def test_atomic_rolling_spend(api):
    client, headers = api
    results = race([issue(client, headers, amount=100000) for _ in range(50)], client, headers)
    assert sum(r['decision'] == 'ALLOW' for r in results) == 2
    assert sum('velocity_circuit_breaker' in r['reason_codes'] for r in results) == 48


@pytest.mark.parametrize('path', ['/mandates/issue', '/verify'])
def test_idempotency(api, path):
    client, headers = api
    body = issue(client, headers) if path == '/verify' else dict(CASES['clean']['intent'])
    headers = {**headers, 'Idempotency-Key': 'checkout-1'}
    def send():
        return client.post(BASE+path, headers=headers, json=body)
    first = send().raise_for_status()
    assert send().json() == first.json()
    if path == '/verify':
        body['execution']['amount'] = 1
    else:
        body['max_amount'] = 1
    assert send().status_code == 409


def test_shadow_policy_replay(api, config):
    client, headers = api
    shadow = provision(config, 'observe', mode='SHADOW')
    for auth, action in [(headers, 'HARD_BLOCK'), (shadow, 'ALLOW')]:
        data = verify(client, auth, issue(client, auth, 'agent'))
        assert data['effective_action'] == action
    assert data['shadow_decision'] == data['receipt']['decision'] == 'HARD_BLOCK'
    with db.transaction(config.database) as conn:
        row = conn.execute('SELECT * FROM policy_shadow_logs').fetchone()
        assert row['would_decide'] == 'HARD_BLOCK' and row['receipt_hash'] == data['receipt']['receipt_hash']
    path = BASE+'/transactions/'+data['tx_id']+'/replay'
    assert client.post(path, headers=headers, json={}).status_code == 404
    assert client.post(path, headers=shadow, json={}).json()['would_decide'] == 'HARD_BLOCK'
    assert client.get(BASE+'/transactions', headers=shadow).json()['total'] == 1
    assert client.post(BASE+'/policy', headers=shadow, json={'mode':'ENFORCE'}).status_code == 200
    assert verify(client, shadow, issue(client, shadow, 'agent'))['effective_action'] == 'HARD_BLOCK'


def test_fail_open_only_on_risk_timeout(api, config, monkeypatch):
    client, headers = api
    timeout = provision(config, 'timeout', mode='FAIL_OPEN_ON_TIMEOUT')
    def slow(*args):
        raise TimeoutError
    monkeypatch.setattr(fw, '_risk', slow)
    body = issue(client, timeout)
    assert verify(client, timeout, body)['effective_action'] == 'ALLOW'
    assert verify(client, timeout, body)['effective_action'] == 'HARD_BLOCK'
    assert verify(client, headers, issue(client, headers))['effective_action'] == 'HARD_BLOCK'


def test_metrics_and_request_id(api, caplog):
    client, headers = api
    caplog.set_level('INFO', logger='kavach.requests')
    body = issue(client, headers)
    verify(client, headers, body)
    result = client.post(BASE+'/verify', headers=headers, json=body)
    assert any(json.loads(r.message)['request_id'] == result.headers['X-Request-ID']
               for r in caplog.records if r.name == 'kavach.requests')
    data = client.get('/metrics', headers=headers).text
    assert 'kavach_race_blocks_total 1' in data and 'kavach_engine_seconds_bucket' in data
    assert 'kavach_active_holds 0' in data and 'rail="UPI",decision="ALLOW"' in data


def test_webhook_hmac():
    timestamp, secret, body = int(time.time()), b'x'*32, b'{"event":"payment.held"}'
    header = webhooks.signature(secret, body, timestamp)
    digest = hmac.new(secret, str(timestamp).encode()+b'.'+body, hashlib.sha256).hexdigest()
    assert header == f't={timestamp},v1={digest}'
    assert webhooks.verify_signature(secret, body, header)
    assert not webhooks.verify_signature(secret, body+b' ', header)


def test_transactional_events_and_tamper_alert(config, monkeypatch):
    async def offline(path):
        pass
    monkeypatch.setattr(webhooks, 'worker', offline)
    monkeypatch.setenv('KAVACH_WEBHOOK_SECRET_ALPHA', 'a'*32)
    with TestClient(create_app(config)) as client:
        headers = provision(config, 'alpha')
        with db.transaction(config.database) as conn:
            webhooks.configure(conn, 'alpha', 'https://merchant.example/events', 'KAVACH_WEBHOOK_SECRET_ALPHA')
            reviewer = {'X-API-Key': enterprise.create_key(conn, 'alpha', ['approvals:decide'])}
        verify(client, headers, issue(client, headers, 'agent'))
        held = verify(client, headers, issue(client, headers, 'upi'))
        path = BASE+'/transactions/'+held['tx_id']+'/decision'
        payload = {'approve':False, 'note':'Rejected by reviewer'}
        assert client.post(path, json=payload, headers=headers).status_code == 403
        assert client.post(path, json=payload, headers=reviewer).status_code == 200
        with db.transaction(config.database) as conn:
            conn.execute("UPDATE audit_ledger SET timestamp_ns='1' WHERE seq=1")
        for _ in range(2):
            assert client.get('/api/v1/audit/verify', headers=headers).json()['valid'] is False
        with db.transaction(config.database) as conn:
            events = sorted(json.loads(row[0])['type'] for row in conn.execute('SELECT body FROM webhook_outbox'))
        assert events == ['approval.decided','audit.tamper_detected','payment.blocked','payment.held']


def test_shadow_holds_are_not_reviewable(api, config):
    client, _ = api
    headers = provision(config, 'observer', mode='SHADOW')
    result = verify(client, headers, issue(client, headers, 'upi'))
    assert result['shadow_decision'] == 'STEP_UP_HOLD' and result['effective_action'] == 'ALLOW'
    assert 'kavach_active_holds 0' in client.get('/metrics', headers=headers).text
    with db.transaction(config.database) as conn:
        reviewer = {'X-API-Key': enterprise.create_key(conn, 'observer', ['approvals:decide'])}
    response = client.post(BASE+'/transactions/'+result['tx_id']+'/decision', headers=reviewer,
                           json={'approve':False, 'note':'No live action'})
    assert response.status_code == 409


def test_demo_denies_production_key_and_revocation(config):
    with TestClient(create_app(config)) as client:
        headers = provision(config, 'alpha')
        with db.transaction(config.database) as conn:
            enterprise.create_tenant(conn, 'beta', environment='test')
            token = enterprise.create_key(conn, 'beta', ['audit:read'])
            assert token.startswith('kv_test_')
            conn.execute("UPDATE api_keys SET enabled=0 WHERE tenant_id='beta'")
        assert client.get(BASE+'/transactions', headers={'X-API-Key': token}).status_code == 401
    with TestClient(create_app(config.model_copy(update={'kavach_demo_mode':True}))) as client:
        assert client.get(BASE+'/transactions', headers=headers).status_code == 403
        assert client.post('/api/v1/auth/demo-launch', json={'role':'AUDITOR'}).status_code == 403


def test_idempotent_concurrent_and_scoped(api, config):
    client, headers = api
    headers = {**headers, 'Idempotency-Key':'cart-123'}
    body = issue(client, headers)
    results = race([body]*20, client, headers)
    assert len({r['receipt']['receipt_hash'] for r in results}) == 1
    other = {**provision(config, 'other'), 'Idempotency-Key':'cart-123'}
    assert issue(client, other)['mandate']['issuer_id'] != body['mandate']['issuer_id']


def test_separate_issuer_and_verifier_and_replay(api, config):
    client, headers = api
    with db.transaction(config.database) as conn:
        issuer = {'X-API-Key': enterprise.create_key(conn, 'alpha', ['mandates:issue'])}
        verifier = {'X-API-Key': enterprise.create_key(conn, 'alpha', ['payments:verify'])}
    body = issue(client, issuer)
    assert client.post(BASE+'/verify', headers=issuer, json=body).status_code == 403
    result = verify(client, verifier, body)
    assert result['decision'] == 'ALLOW'
    replay = client.post(BASE+'/transactions/'+result['tx_id']+'/replay', headers=headers,
                         json={'ceiling_minor':100}).raise_for_status().json()
    assert replay['would_decide'] == 'HARD_BLOCK'
    assert 'velocity_circuit_breaker' in replay['reason_codes']
    assert client.get(BASE+'/transactions', headers=headers).json()['items'] == [result]


def test_risk_deadline_returns_before_stalled_scorer(config, monkeypatch):
    release = Event()
    def stall(*args):
        if not release.wait(3):
            raise AssertionError('Request waited on stalled risk scorer')
    monkeypatch.setattr(fw, '_risk', stall)
    config.kavach_risk_timeout_ms = 30
    with TestClient(create_app(config)) as client:
        headers = provision(config, 'timeout', mode='FAIL_OPEN_ON_TIMEOUT')
        try:
            result = verify(client, headers, issue(client, headers))
            assert result['effective_action'] == 'ALLOW' and 'risk_timeout' in result['reason_codes']
        finally:
            release.set()


def workflow_users(config):
    ids = {role: str(uuid4()) for role in ('EMPLOYEE', 'APPROVER', 'AUDITOR')}
    with db.transaction(config.database) as conn:
        for role, uid in ids.items():
            conn.execute("INSERT INTO users(id,email,password_hash,role,created_at_ms) VALUES (?,?,'disabled',?,0)",
                         (uid, role.lower()+'@example.test', role))
    return ids


def test_existing_v3_additive_upgrade(config):
    # Recreate the pre-2B schema in the disposable database, preserving a scoped tenant.
    db.initialize(config.database)
    reader = provision(config, 'merchant', ['audit:read'], mode='SHADOW')
    with db.transaction(config.database) as conn:
        conn.execute('DROP TABLE workflow_leases')
        conn.execute('DROP TABLE tenant_policies')
    db.initialize(config.database)
    with TestClient(create_app(config)) as client:
        response = client.get(BASE+'/policy', headers=reader).raise_for_status().json()
        assert response['enforcement_mode'] == 'SHADOW'
        with closing(db.connect(config.database)) as conn:
            assert conn.execute('SELECT COUNT(*) FROM workflow_leases').fetchone()[0] == 0


def test_startup_preserves_inflight_inspection(config):
    entered, release = Event(), Event()

    def slow(text):
        entered.set()
        assert release.wait(12)
        return dict(risk='safe', rationale='Controlled', detected_categories=[])

    first = create_app(config, classifier=slow)
    with TestClient(first) as client, ThreadPoolExecutor(1) as pool:
        ids = workflow_users(config)
        token = auth.issue_token(config.jwt_secret_bytes, dict(id=ids['EMPLOYEE'], role='EMPLOYEE'))
        headers = {'Authorization':'Bearer '+token, 'Idempotency-Key':str(uuid4())}
        future = pool.submit(client.post, '/api/v1/gateway/inspect', headers=headers,
                             json={'text':'Summarize the public transit schedule.'})
        try:
            assert entered.wait(5)
            with TestClient(create_app(config)), closing(db.connect(config.database)) as conn:
                assert conn.execute('SELECT state FROM requests').fetchone()[0] == 'SUBMITTED'
                lease = conn.execute("SELECT owner_id FROM workflow_leases WHERE kind='gateway'").fetchone()
                assert lease[0] == first.state.gateway.worker_id
        finally:
            release.set()
        response = future.result(timeout=5)
        assert response.status_code == 201 and response.json()['state'] == 'PENDING_APPROVAL'
        with closing(db.connect(config.database)) as conn:
            assert conn.execute('SELECT COUNT(*) FROM workflow_leases').fetchone()[0] == 0


@pytest.mark.parametrize('kind', ['benchmark', 'gateway'])
def test_lease_heartbeat_during_external_work(config, kind):
    entered, release = Event(), Event()

    def wait_for_release():
        entered.set()
        assert release.wait(12)

    def classify(text):
        if kind == 'benchmark':
            wait_for_release()
        return dict(risk='safe', rationale='Controlled', detected_categories=[])

    def cloud(payload):
        wait_for_release()
        return dict(summary='Reviewed draft.', action='draft_only', preserved_tokens=[])

    app = create_app(config, classifier=classify, cloud=cloud, cloud_ready=lambda: True)
    with TestClient(app), ThreadPoolExecutor(1) as pool:
        ids = workflow_users(config)
        gateway, benchmarks = app.state.gateway, app.state.benchmarks
        service = benchmarks if kind == 'benchmark' else gateway
        service.lease_ttl_ms = 1500
        if kind == 'benchmark':
            item = benchmarks.start(ids['AUDITOR'], ['N01'])['run_id']
        else:
            request, _ = gateway.inspect(ids['EMPLOYEE'], 'Summarize our brochure.', str(uuid4()))
            item = request['request_id']
            future = pool.submit(gateway.decide, ids['APPROVER'], item, True, 'Reviewed sanitized draft.')
        try:
            assert entered.wait(5)
            with closing(db.connect(config.database)) as conn:
                def expiry():
                    return conn.execute("SELECT lease_expires_at_ms FROM workflow_leases WHERE kind=? AND item_id=?",
                                        (kind, item)).fetchone()[0]
                initial = expiry()
                deadline = time.monotonic() + 5
                while expiry() == initial and time.monotonic() < deadline:
                    time.sleep(.05)
                assert expiry() > initial
                service.recover()
        finally:
            release.set()
        if kind == 'benchmark':
            deadline = time.monotonic() + 5
            while benchmarks.detail(ids['AUDITOR'], item)['run']['state'] == 'RUNNING' and time.monotonic() < deadline:
                time.sleep(.05)
            assert benchmarks.detail(ids['AUDITOR'], item)['run']['state'] == 'COMPLETED'
        else:
            assert future.result(timeout=5)['state'] == 'COMPLETED'
        with closing(db.connect(config.database)) as conn:
            assert conn.execute('SELECT COUNT(*) FROM workflow_leases').fetchone()[0] == 0


def test_expired_workflow_leases_recover_once(config):
    app = create_app(config)
    with TestClient(app):
        ids = workflow_users(config)
        with db.transaction(config.database) as conn:
            active = policy.get_active(conn, app.state.key)
            fields = (active['id'], active['policy_hash'])
            for state in ('SUBMITTED', 'APPROVED_ROUTING'):
                item = str(uuid4())
                conn.execute("""INSERT INTO requests(id,submitter_id,idempotency_key,input_fingerprint,policy_id,
                    policy_hash,state,created_at_ms,updated_at_ms) VALUES (?,?,?,?,?,?,?,0,0)""",
                    (item, ids['EMPLOYEE'], str(uuid4()), '0'*64, *fields, state))
                conn.execute("INSERT INTO workflow_leases VALUES ('gateway',?,'crashed',1)", (item,))
            run = str(uuid4())
            conn.execute("""INSERT INTO benchmark_runs(id,actor_id,policy_id,policy_hash,mode,state,fixture_ids_json,
                total,started_at_ms) VALUES (?,?,?,?,'LIVE_LOCAL','RUNNING','["N01"]',1,0)""",
                (run, ids['AUDITOR'], *fields))
            conn.execute("INSERT INTO workflow_leases VALUES ('benchmark',?,'crashed',1)", (run,))
        for _ in range(2):
            app.state.gateway.recover()
            app.state.benchmarks.recover()
        with closing(db.connect(config.database)) as conn:
            assert {r[0] for r in conn.execute('SELECT state FROM requests')} == {'INTERNAL_ERROR','CLOUD_ERROR'}
            assert conn.execute('SELECT state FROM benchmark_runs').fetchone()[0] == 'INTERRUPTED'
            assert conn.execute('SELECT COUNT(*) FROM workflow_leases').fetchone()[0] == 0
            assert conn.execute("""SELECT COUNT(*) FROM audit_ledger
                WHERE event_type IN ('RECOVERY','BENCHMARK_COMPLETION')""").fetchone()[0] == 3
