"""Upgrade, cloud configuration and HTTP contracts using disposable local storage."""
import base64
from contextlib import closing
from uuid import uuid4

from fastapi.testclient import TestClient

from app import db
from app.config import Settings
from app.core import audit, crypto
from app.main import create_app


def config(tmp_path, **options):
    return Settings(_env_file=None, jwt_secret=base64.b64encode(bytes(range(32))).decode(),
                    kavach_db_path=tmp_path / 'db' / 'ledger.sqlite3',
                    kavach_key_path=tmp_path / 'keys' / 'key.pem', **options)


def test_upgrade_preserves_existing_signed_receipts(tmp_path):
    settings = config(tmp_path)
    old = db.SCHEMA_PATH.read_text(encoding='utf8').replace(
        ",'PAYMENT_ISSUE','PAYMENT_VERIFY','PAYMENT_REVIEW'", "")
    with closing(db.connect(settings.kavach_db_path)) as conn:
        conn.executescript(old)
    with db.transaction(settings.kavach_db_path) as conn:
        key = crypto.load_or_create_key(settings.kavach_key_path, conn)
        before = audit.append_receipt(conn, key, event_type='INSPECTION', decision='ALLOW')
        assert 'classifier_mode' not in before
        db.extend_audit_events(conn)
        db.extend_audit_events(conn)
        after = audit.append_receipt(conn, key, event_type='PAYMENT_VERIFY', decision='HARD_BLOCK')
        assert after['previous_hash'] == before['receipt_hash']
        assert audit.verify_ledger(conn, key.public_key())['verified_entries'] == 2
        assert not conn.execute('PRAGMA foreign_key_check').fetchall()
        assert conn.execute('PRAGMA user_version').fetchone()[0] == 2
        conn.execute("UPDATE audit_ledger SET timestamp_ns='1' WHERE seq=1")
        assert audit.verify_ledger(conn, key.public_key())['failure_type'] == 'METADATA_MISMATCH'


def test_capacity_returns_503_and_rolls_back_request(tmp_path, monkeypatch):
    settings = config(tmp_path, kavach_demo_mode=True)
    with TestClient(create_app(settings)) as client:
        user = client.post('/api/v1/auth/demo-launch', json={'role': 'EMPLOYEE'}).json()
        monkeypatch.setattr(audit, 'MAX_ENTRIES', 1)
        reply = client.post('/api/v1/gateway/inspect', json={'text': 'Public information.'},
                            headers={'Authorization': 'Bearer ' + user['access_token'], 'Idempotency-Key': str(uuid4())})
        assert reply.status_code == 503
        assert reply.json()['error']['code'] == 'CAPACITY_REACHED'
        assert reply.json()['error']['request_id'] == reply.headers['x-request-id']
        with closing(db.connect(settings.kavach_db_path)) as conn:
            assert conn.execute('SELECT COUNT(*) FROM requests').fetchone()[0] == 0


def test_demo_isolation_across_mode_change(tmp_path):
    settings = config(tmp_path, kavach_demo_mode=True, gemini_api_key='unused')
    with TestClient(create_app(settings)) as client:
        demo = client.post('/api/v1/auth/demo-launch', json={'role': 'AUDITOR'}).json()
        headers = {'Authorization': 'Bearer ' + demo['access_token']}
        assert client.get('/api/v1/health', headers=headers).json()['gemini']['configuration'] == 'MISSING'
    with TestClient(create_app(config(tmp_path))) as client:
        assert client.get('/api/v1/audit', headers=headers).status_code == 403


def test_cloud_aliases_and_opt_in_preview_cors(tmp_path, monkeypatch):
    monkeypatch.setenv('KAVACH_JWT_SECRET', base64.b64encode(b'\xff' * 32).decode())
    monkeypatch.setenv('KAVACH_CORS_ORIGINS', 'https://k.example, https://app.example')
    monkeypatch.setenv('KAVACH_ALLOW_NON_LOOPBACK', 'true')
    settings = Settings(_env_file=None, kavach_host='0.0.0.0', kavach_allow_vercel_previews=True,
                        kavach_db_path=tmp_path / 'db' / 'ledger.sqlite3', kavach_key_path=tmp_path / 'keys' / 'key.pem')
    assert settings.jwt_secret_bytes == b'\xff' * 32
    with TestClient(create_app(settings)) as client:
        monkeypatch.setenv('RENDER_GIT_COMMIT', 'd'*40)
        for path in ('/healthz', '/.well-known/jwks.json'):
            response = client.get(path)
            assert response.status_code == 200
            assert response.headers['x-kavach-revision'] == 'd'*40
        assert client.post('/api/v1/auth/demo-launch', json={'role': 'AUDITOR'}).status_code == 403
        for origin in ('https://k.example', 'https://app.example', 'https://pr-25.vercel.app'):
            response = client.options('/api/v1/health', headers={'Origin': origin, 'Access-Control-Request-Method': 'GET'})
            assert response.headers['access-control-allow-origin'] == origin
        for origin in ('https://pr.vercel.app.bad.org', 'http://pr.vercel.app', 'https://bad.org'):
            assert client.get('/healthz', headers={'Origin': origin}).status_code == 403


def test_health_cache_is_authenticated_and_expires(tmp_path, monkeypatch):
    settings = config(tmp_path, kavach_demo_mode=True, kavach_classifier_mode='ollama')
    probes = []
    async def probe(**kwargs):
        probes.append(kwargs)
        return 'OFFLINE'
    monkeypatch.setattr('app.services.ollama_client.health', probe)
    with TestClient(create_app(settings)) as client:
        user = client.post('/api/v1/auth/demo-launch', json={'role': 'AUDITOR'}).json()
        headers = {'Authorization': 'Bearer ' + user['access_token']}
        for _ in range(2):
            assert client.get('/api/v1/health', headers=headers).json()['ollama']['status'] == 'OFFLINE'
        assert client.get('/api/v1/health').status_code == 401
        assert len(probes) == 1
        import time
        from types import SimpleNamespace
        monkeypatch.setattr('app.main.time', SimpleNamespace(monotonic=lambda: time.monotonic()+6, time_ns=time.time_ns))
        assert client.get('/api/v1/health', headers=headers).status_code == 200
        assert len(probes) == 2
