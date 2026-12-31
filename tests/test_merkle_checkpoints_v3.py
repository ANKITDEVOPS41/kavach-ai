"""Real tenant receipts, rotated signing keys and offline-only verification."""
import base64
from contextlib import closing
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from fastapi.testclient import TestClient
import pytest

from app import db, enterprise
from app.config import Settings
from app.core import audit, crypto, merkle, payment_firewall as fw
from app.main import create_app

BASE = '/api/v1/audit'


@pytest.fixture
def ledger(database, tmp_path, monkeypatch):
    monkeypatch.delenv('KAVACH_VERIFY_JWKS', raising=False)
    config = Settings(_env_file=None, jwt_secret='a'*43, kavach_demo_mode=False,
                      database_url=database.url if isinstance(database, db.PostgresTarget) else '',
                      kavach_db_path=tmp_path/'db'/'ledger.sqlite', kavach_key_path=tmp_path/'keys'/'key.pem')

    def rotate(kid):
        pem = Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        monkeypatch.setenv('KAVACH_SIGNING_PRIVATE_KEY_PEM', base64.b64encode(pem).decode())
        monkeypatch.setenv('KAVACH_SIGNING_KID', kid)
        return TestClient(create_app(config))

    def issue(client, headers):
        data = client.post('/api/v1/payments/mandates/issue', headers=headers,
                           json=fw.scenarios()[-1]['intent']).raise_for_status().json()
        return data['receipt']['seq']

    with rotate('kid-1') as client:
        with db.transaction(config.database) as conn:
            def key(tenant, scopes=enterprise.SCOPES):
                enterprise.create_tenant(conn, tenant)
                return {'X-API-Key': enterprise.create_key(conn, tenant, scopes)}
            a, b, restricted = key('alpha'), key('bravo'), key('charlie', {'payments:verify'})
        seqs = [issue(client, a)]
        foreign = issue(client, b)
        old = client.get(f'{BASE}/{seqs[0]}/proof', headers=a).raise_for_status().json()
        monkeypatch.setenv('KAVACH_VERIFY_JWKS', json.dumps(client.get('/.well-known/jwks.json').json()))
    with rotate('kid-2') as client:
        seqs.extend(issue(client, a) for _ in range(4))
        yield client, config, a, restricted, seqs, foreign, old


def test_first_middle_last_rotated_and_offline(ledger, tmp_path):
    client, config, a, _, seqs, _, old = ledger
    jwks = client.get('/.well-known/jwks.json').json()
    keys = crypto.parse_jwks(jwks)
    assert old['kid'] == 'kid-1' and merkle.verify_proof(old, keys)
    path = BASE + '/checkpoints'
    snapshots = client.get(path, headers=a).raise_for_status().json()
    assert snapshots == client.get(path, headers=a).json()
    cp, = snapshots['items']
    assert (cp['kid'], cp['leaf_count'], cp['from_seq'], cp['to_seq']) == ('kid-2', 5, seqs[0], seqs[-1])
    for seq in seqs[::2]:
        proof = client.get(f'{BASE}/{seq}/proof', headers=a).raise_for_status().json()
        assert proof['checkpoint'] == cp and len(proof['siblings']) == 3
        assert proof['receipt'] == client.get(f'{BASE}/{seq}', headers=a).json()
        assert merkle.verify_proof(proof, keys)
    with closing(db.connect(config.database)) as conn:
        bundle = audit.export_bundle(conn, client.app.state.key, cp['ledger_id'])

    def run(doc, ring=jwks, full=True):
        for name, value in [('bundle', bundle), ('jwks', ring), ('proof', doc)]:
            (tmp_path/name).write_text(json.dumps(value), encoding='utf-8')
        script = Path(__file__).resolve().parents[1]/'scripts'/'verify_audit_chain.py'
        return subprocess.run([sys.executable, '-B', str(script), *(['bundle'] if full else []),
                               '--jwks', 'jwks', '--proof', 'proof'], cwd=tmp_path,
                              capture_output=True, text=True, check=False)
    verified = run(old)
    print('Offline bundle + JWKS + proof', verified.returncode, verified.stdout)
    assert verified.returncode == 0 and json.loads(verified.stdout)['proof_valid']
    assert run(proof, full=False).returncode == 0
    assert run(proof, {'keys': [k for k in jwks['keys'] if k['kid'] == 'kid-2']}).returncode == 1
    bundle['entries'][0]['receipt_hash'] = '0'*64
    assert run(proof).returncode == 1


def test_tampered_proof(ledger):
    client, _, a, _, seqs, _, _ = ledger
    keys = crypto.parse_jwks(client.get('/.well-known/jwks.json').json())
    original = client.get(f'{BASE}/{seqs[0]}/proof', headers=a).json()
    for path, value in [(('leaf_hash',), '0'*64), (('siblings', 0, 'hash'), '0'*64),
                        (('siblings', 0, 'position'), 'left'), (('receipt', 'event_type'), 'FORGED'),
                        (('checkpoint', 'tenant_id'), 'bravo'), (('leaf_index',), False),
                        (('checkpoint_signature',), ''), (('siblings',), [])]:
        proof = deepcopy(original)
        target = proof
        for name in path[:-1]:
            target = target[name]
        target[path[-1]] = value
        assert not merkle.verify_proof(proof, keys), path


def test_checkpoint_boundary(ledger, monkeypatch):
    client, _, a, _, seqs, _, _ = ledger
    monkeypatch.setattr(merkle, 'BLOCK', 4)
    keys = crypto.parse_jwks(client.get('/.well-known/jwks.json').json())
    first, tail = client.get(BASE+'/checkpoints', headers=a).json()['items']
    assert first['to_seq'] == seqs[3] and tail['from_seq'] == seqs[4]
    proof = client.get(f'{BASE}/{seqs[4]}/proof', headers=a).json()
    assert proof['checkpoint'] == tail and proof['siblings'] == []
    assert merkle.verify_proof(proof, keys)


def test_scope_and_corrupt_ledger(ledger):
    client, config, a, restricted, seqs, foreign, _ = ledger
    assert client.get(f'{BASE}/{foreign}/proof', headers=a).status_code == 404
    for suffix in ('checkpoints', f'{seqs[0]}/proof'):
        assert client.get(f'{BASE}/{suffix}', headers=restricted).status_code == 403
    with db.transaction(config.database) as conn:
        conn.execute('UPDATE audit_ledger SET receipt_hash=? WHERE seq=?', ('0'*64, seqs[0]))
    assert client.get(BASE+'/checkpoints', headers=a).status_code == 409
