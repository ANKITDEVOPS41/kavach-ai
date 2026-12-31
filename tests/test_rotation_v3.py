"""Exercise restart, historical receipts and independent offline verification."""
import base64
import json
import sqlite3

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import db
from app.core import audit, crypto, policy
from app.core.canonical import canonical_hash, canonical_receipt


@pytest.fixture
def ledger(monkeypatch):
    monkeypatch.delenv('KAVACH_VERIFY_JWKS', raising=False)
    conn = sqlite3.connect(':memory:')
    conn.row_factory = sqlite3.Row
    conn.executescript(db.SCHEMA_PATH.read_text(encoding='utf-8'))
    conn.execute('BEGIN')
    try:
        yield conn
    finally:
        conn.close()


def configure(monkeypatch, kid, *, encoded=False):
    pem = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    monkeypatch.setenv('KAVACH_SIGNING_KID', kid)
    monkeypatch.setenv('KAVACH_SIGNING_PRIVATE_KEY_PEM',
                       (base64.b64encode(pem) if encoded else pem).decode())


def test_rotate_and_export_against_prior_checkpoint(ledger, tmp_path, monkeypatch):
    path = tmp_path / 'keys' / 'unused.pem'
    configure(monkeypatch, 'kid-1')
    old = crypto.load_or_create_key(path, ledger)
    active = policy.seed_profiles(ledger, old)
    ledger_id = ledger.execute('SELECT ledger_id FROM settings').fetchone()[0]
    anchor = audit.export_bundle(ledger, old, ledger_id)
    configure(monkeypatch, 'kid-2', encoded=True)
    monkeypatch.setenv('KAVACH_VERIFY_JWKS', json.dumps(crypto.jwks(old)))
    new = crypto.load_or_create_key(path, ledger)
    assert not path.exists()
    assert policy.get_active(ledger, new) == active
    receipt = audit.append_receipt(ledger, new, event_type='PAYMENT_VERIFY', tenant_id='org-1')
    assert receipt['kid'] == 'kid-2' and receipt['tenant_id'] == 'org-1'
    assert audit.verify_ledger(ledger, new.public_key(), anchor)['valid']
    bundle = audit.export_bundle(ledger, new, ledger_id)
    fingerprint = crypto.key_id(new.public_key())
    assert audit.verify_bundle(bundle, fingerprint, anchor)['valid']
    assert not audit.verify_bundle(bundle, crypto.key_id(old.public_key()))['valid']
    bundle['manifest']['jwks']['keys'].pop()
    assert not audit.verify_bundle(bundle, fingerprint)['valid']


def test_rotation_requires_explicit_trust_and_unique_kid(ledger, tmp_path, monkeypatch):
    path = tmp_path / 'keys' / 'unused.pem'
    configure(monkeypatch, 'kid-1')
    old = crypto.load_or_create_key(path, ledger)
    policy.seed_profiles(ledger, old)
    configure(monkeypatch, 'kid-1')
    with pytest.raises(RuntimeError, match='does not match'):
        crypto.load_or_create_key(path, ledger)
    monkeypatch.setenv('KAVACH_VERIFY_JWKS', json.dumps(crypto.jwks(old)))
    with pytest.raises(ValueError, match='duplicate'):
        crypto.load_or_create_key(path, ledger)
    assert policy.get_active(ledger, old)


def test_invalid_secret_never_falls_back_to_disk(ledger, tmp_path, monkeypatch):
    monkeypatch.setenv('KAVACH_SIGNING_PRIVATE_KEY_PEM', 'invalid-secret')
    path = tmp_path / 'keys' / 'unused.pem'
    with pytest.raises(ValueError, match='invalid signing key'):
        crypto.load_or_create_key(path, ledger)
    assert not path.exists()


def test_retired_worker_cannot_append_to_rotated_ledger(ledger, tmp_path, monkeypatch):
    path = tmp_path / 'keys' / 'unused.pem'
    configure(monkeypatch, 'kid-1')
    old = crypto.load_or_create_key(path, ledger)
    policy.seed_profiles(ledger, old)
    configure(monkeypatch, 'kid-2')
    monkeypatch.setenv('KAVACH_VERIFY_JWKS', json.dumps(crypto.jwks(old)))
    crypto.load_or_create_key(path, ledger)
    with pytest.raises(RuntimeError, match='inactive signing key'):
        audit.append_receipt(ledger, old, event_type='PAYMENT_VERIFY')


def test_legacy_receipt_without_kid_stays_verifiable(ledger, tmp_path, monkeypatch):
    configure(monkeypatch, 'kid-1')
    key = crypto.load_or_create_key(tmp_path / 'unused.pem', ledger)
    audit.append_receipt(ledger, key, event_type='INSPECTION')
    body = json.loads(ledger.execute('SELECT canonical_body FROM audit_ledger').fetchone()[0])
    del body['kid']
    digest = canonical_hash(body)
    signature = crypto.sign_hash(key, crypto.RECEIPT_DOMAIN, digest)
    ledger.execute('UPDATE audit_ledger SET canonical_body=?,receipt_hash=?,ed25519_signature=?',
                   (canonical_receipt(body), digest, signature))
    audit.append_receipt(ledger, key, event_type='INSPECTION')
    assert audit.verify_ledger(ledger, key.public_key())['verified_entries'] == 2
