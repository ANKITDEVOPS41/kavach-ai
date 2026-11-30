"""CONTROLLED identity/policy tests: real SQLite, PBKDF2, JWT and signatures."""
import json
import secrets
import sqlite3
import time
import threading
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import jwt
import pytest
from pydantic import ValidationError

from app import db
from app.core import auth, policy
from app.core.audit import verify_ledger
from app.core.crypto import load_or_create_key
from app.core.canonical import canonical_hash, canonical_json
from app.services.locks import policy_egress_lock


@pytest.fixture
def governance(tmp_path):
    path = tmp_path / 'private' / 'kavach.sqlite3'
    db.initialize(path)
    with db.transaction(path) as conn:
        key = load_or_create_key(tmp_path / 'keys' / 'key.pem', conn)
        active = policy.seed_profiles(conn, key)
        auditor = auth.bootstrap_user(conn, key, 'auditor@example.com', 'AUDITOR', 'safe-password-123')
        employee = auth.bootstrap_user(conn, key, 'employee@example.com', 'EMPLOYEE', 'safe-password-456')
    return path, key, active, auditor, employee, secrets.token_bytes(32)


def test_login_valid(governance):
    path, _, _, _, employee, secret = governance
    conn = db.connect(path)
    try:
        response = auth.login(conn, secret, 'EMPLOYEE@example.com', 'safe-password-456', '127.0.0.1', auth.LoginLimiter())
        assert response['user'] == employee and response['expires_in'] == 900
        assert auth.authenticate_token(conn, secret, response['access_token']) == employee
    finally:
        conn.close()


@pytest.mark.parametrize('email,password', [('employee@example.com', 'wrong-password-123'), ('missing@example.com', 'safe-password-456')])
def test_login_invalid(governance, email, password):
    path, _, _, _, _, secret = governance
    conn = db.connect(path)
    try:
        with pytest.raises(auth.AuthError, match='INVALID_CREDENTIALS'):
            auth.login(conn, secret, email, password, '127.0.0.1', auth.LoginLimiter())
    finally:
        conn.close()


def test_expired_jwt(governance):
    path, _, _, _, employee, secret = governance
    token = auth.issue_token(secret, employee, now=int(time.time()) - 901)
    conn = db.connect(path)
    try:
        with pytest.raises(auth.AuthError, match='INVALID_TOKEN'):
            auth.authenticate_token(conn, secret, token)
    finally:
        conn.close()


def test_role_changed_jwt(governance):
    path, _, _, _, employee, secret = governance
    token = auth.issue_token(secret, employee)
    with db.transaction(path) as conn:
        conn.execute('UPDATE users SET role=? WHERE id=?', ('APPROVER', employee['id']))
    conn = db.connect(path)
    try:
        with pytest.raises(auth.AuthError, match='INVALID_TOKEN'):
            auth.authenticate_token(conn, secret, token)
    finally:
        conn.close()


def test_jwt_rejects_wrong_algorithm_and_audience(governance):
    path, _, _, _, employee, secret = governance
    now = int(time.time())
    claims = {'sub': employee['id'], 'role': employee['role'], 'jti': str(uuid4()), 'iss': 'kavach-local', 'aud': ['kavach-api', 'other'], 'iat': now, 'nbf': now, 'exp': now + 900}
    token = jwt.encode(claims, secret, algorithm='HS256')
    conn = db.connect(path)
    try:
        with pytest.raises(auth.AuthError, match='INVALID_TOKEN'):
            auth.authenticate_token(conn, secret, token)
        with pytest.raises(auth.AuthError, match='INVALID_TOKEN'):
            auth.authenticate_token(conn, secret, jwt.encode(claims, secret, algorithm='HS384'))
    finally:
        conn.close()


def test_password_format_and_salts():
    first = auth.hash_password('safe-password-123')
    second = auth.hash_password('safe-password-123')
    assert first != second
    assert first.startswith('pbkdf2_sha256$600000$')
    assert auth.verify_password('safe-password-123', first)
    assert not auth.verify_password('safe-password-124', first)
    with pytest.raises(ValueError):
        auth.hash_password('short')


def test_login_rate_limit_and_expiry():
    now = [10.0]
    limiter = auth.LoginLimiter(clock=lambda: now[0])
    for _ in range(5):
        limiter.check('e@example.com', '127.0.0.1')
    with pytest.raises(auth.AuthError) as error:
        limiter.check('e@example.com', '127.0.0.1')
    assert error.value.code == 'RATE_LIMIT' and error.value.retry_after == 60
    now[0] += 60
    limiter.check('e@example.com', '127.0.0.1')


def test_login_rate_limit_ip_and_bounded_cache():
    limiter = auth.LoginLimiter()
    for i in range(30):
        limiter.check(f'user{i}@example.com', '127.0.0.1')
    with pytest.raises(auth.AuthError, match='RATE_LIMIT'):
        limiter.check('next@example.com', '127.0.0.1')
    tiny = auth.LoginLimiter(max_entries=2)
    tiny.check('first@example.com', '127.0.0.1')
    with pytest.raises(auth.AuthError, match='RATE_LIMIT'):
        tiny.check('second@example.com', '127.0.0.2')


def test_policy_version_immutable(governance):
    path, key, active, auditor, _, _ = governance
    document = {**active['document'], 'version': 2, 'max_payload_length': 1000}
    with db.transaction(path) as conn:
        saved = policy.create_policy(conn, key, auditor['id'], document)
        assert saved['policy_hash'] != active['policy_hash']
        assert policy.get_active(conn, key)['id'] == active['id']
    with db.transaction(path) as conn:
        with pytest.raises(policy.PolicyError, match='POLICY_VERSION_EXISTS'):
            policy.create_policy(conn, key, auditor['id'], document)
        assert policy.get_policy(conn, key, active['id'])['document'] == active['document']


def test_policy_activation_audited(governance):
    path, key, active, auditor, _, _ = governance
    conn = db.connect(path)
    try:
        row = conn.execute("SELECT id FROM policies WHERE profile_name='Zero-Cloud-Sovereign'").fetchone()
    finally:
        conn.close()
    changed = policy.activate_policy(path, key, auditor['id'], row['id'])
    conn = db.connect(path)
    try:
        assert changed['active'] and not changed['document']['allow_cloud_egress']
        assert changed['policy_hash'] != active['policy_hash']
        assert conn.execute('SELECT event_type FROM audit_ledger ORDER BY seq DESC LIMIT 1').fetchone()[0] == 'POLICY_ACTIVATION'
        assert verify_ledger(conn, key.public_key())['valid']
    finally:
        conn.close()


def test_redact_only_policy_rejected(governance):
    _, _, active, _, _, _ = governance
    for unsafe in ({**active['document'], 'require_human_approval': 'REDACT_ONLY'}, {**active['document'], 'separation_of_duties': False}):
        with pytest.raises(policy.PolicyError, match='UNSAFE_POLICY'):
            policy.normalize_document(unsafe)


def test_policy_rejects_bad_fields_and_precision(governance):
    _, _, active, _, _, _ = governance
    for invalid in ({**active['document'], 'unknown': True}, {**active['document'], 'max_entropy_threshold': 3.81}, {**active['document'], 'allow_cloud_egress': 'true'}, {**active['document'], 'enabled_categories': ['EMAIL', 'EMAIL']}):
        with pytest.raises(ValidationError):
            policy.normalize_document(invalid)


def test_non_auditor_cannot_change_policy(governance):
    path, key, active, _, employee, _ = governance
    with db.transaction(path) as conn:
        with pytest.raises(policy.PolicyError, match='FORBIDDEN'):
            policy.create_policy(conn, key, employee['id'], {**active['document'], 'version': 2})


def test_audit_tamper_blocks_policy_write(governance):
    path, key, active, auditor, _, _ = governance
    with db.transaction(path) as conn:
        row = conn.execute('SELECT canonical_body FROM audit_ledger WHERE seq=1').fetchone()
        data = json.loads(row['canonical_body'])
        data['cloud_called'] = True
        conn.execute('UPDATE audit_ledger SET canonical_body=? WHERE seq=1', (json.dumps(data),))
    with db.transaction(path) as conn:
        with pytest.raises(policy.PolicyError, match='AUDIT_INTEGRITY_FAILURE'):
            policy.create_policy(conn, key, auditor['id'], {**active['document'], 'version': 2})
        assert conn.execute('SELECT COUNT(*) FROM policies').fetchone()[0] == 3


def test_policy_hash_mismatch_detected(governance):
    path, key, active, _, _, _ = governance
    with db.transaction(path) as conn:
        doc = dict(active['document'])
        doc['max_payload_length'] = 1
        conn.execute('UPDATE policies SET document_json=? WHERE id=?', (json.dumps(doc), active['id']))
    conn = db.connect(path)
    try:
        with pytest.raises(policy.PolicyError, match='POLICY_INTEGRITY_FAILURE'):
            policy.get_active(conn, key)
    finally:
        conn.close()


def test_rehashed_policy_tamper_rejected_by_signed_creation(governance):
    path, key, active, _, _, _ = governance
    modified = {**active['document'], 'allow_cloud_egress': False}
    with db.transaction(path) as conn:
        conn.execute('UPDATE policies SET document_json=?, policy_hash=? WHERE id=?', (canonical_json(modified), canonical_hash(modified), active['id']))
    conn = db.connect(path)
    try:
        with pytest.raises(policy.PolicyError, match='POLICY_INTEGRITY_FAILURE'):
            policy.get_active(conn, key)
    finally:
        conn.close()


def test_unsigned_active_pointer_change_rejected(governance):
    path, key, _, _, _, _ = governance
    with db.transaction(path) as conn:
        row = conn.execute("SELECT id FROM policies WHERE profile_name='Zero-Cloud-Sovereign'").fetchone()
        conn.execute('UPDATE settings SET active_policy_id=? WHERE singleton=1', (row['id'],))
    conn = db.connect(path)
    try:
        with pytest.raises(policy.PolicyError, match='POLICY_INTEGRITY_FAILURE'):
            policy.get_active(conn, key)
    finally:
        conn.close()


def test_activation_waits_for_egress_lock_before_transaction(governance):
    path, key, active, auditor, _, _ = governance
    conn = db.connect(path)
    try:
        target = conn.execute("SELECT id FROM policies WHERE profile_name='Zero-Cloud-Sovereign'").fetchone()['id']
    finally:
        conn.close()
    started = threading.Event()
    def activate():
        started.set()
        return policy.activate_policy(path, key, auditor['id'], target)
    with ThreadPoolExecutor(max_workers=1) as pool:
        with policy_egress_lock:
            future = pool.submit(activate)
            assert started.wait(timeout=2)
            assert not future.done()
            # A write transaction can still be acquired while activation waits.
            with db.transaction(path) as conn:
                assert policy.get_active(conn, key)['id'] == active['id']
        assert future.result(timeout=5)['id'] == target


def test_yaml_rejects_duplicate_alias_and_tags(governance):
    for data in ('a: 1\na: 2', 'a: &anchor yes\nb: *anchor', 'a: !!python/object:os.system {}'):
        with pytest.raises(policy.PolicyError, match='INVALID_YAML'):
            policy.import_yaml(data)


def test_yaml_valid_import_preserves_policy_contract(governance):
    import yaml
    _, _, active, _, _, _ = governance
    result = policy.import_yaml(yaml.safe_dump(active['document']))
    assert result == active['document']


def test_demo_switch_disabled(governance):
    path, key, _, _, employee, secret = governance
    with db.transaction(path) as conn:
        with pytest.raises(auth.AuthError, match='DEMO_DISABLED'):
            auth.demo_switch(conn, key, secret, employee['id'], 'APPROVER', demo_enabled=False, demo_token='x', expected_demo_token='x', client_host='127.0.0.1')


def test_demo_users_are_random_and_switch_audited(governance):
    path, key, _, _, _, secret = governance
    with db.transaction(path) as conn:
        credentials = auth.seed_demo_users(conn, key, enabled=True)
        assert len(credentials) == 3 and len(set(credentials.values())) == 3
        assert auth.seed_demo_users(conn, key, enabled=True) == {}
        employee = conn.execute("SELECT id FROM users WHERE email='employee@fusionx.local'").fetchone()['id']
        demo_token = secrets.token_urlsafe(32)
        response = auth.demo_switch(conn, key, secret, employee, 'APPROVER', demo_enabled=True, demo_token=demo_token, expected_demo_token=demo_token, client_host='127.0.0.1')
        assert response['user']['role'] == 'APPROVER'
        assert auth.authenticate_token(conn, secret, response['access_token']) == response['user']
        receipt = conn.execute('SELECT * FROM audit_ledger ORDER BY seq DESC LIMIT 1').fetchone()
        assert receipt['event_type'] == 'DEMO_ROLE_SWITCH' and receipt['actor_id'] == employee
        assert 'target_' + response['user']['id'].replace('-', '') in json.loads(receipt['canonical_body'])['reason_codes']
        assert verify_ledger(conn, key.public_key())['valid']


def test_demo_switch_denies_invalid_token_and_non_loopback(governance):
    path, key, _, _, _, secret = governance
    with db.transaction(path) as conn:
        auth.seed_demo_users(conn, key, enabled=True)
        actor = conn.execute("SELECT id FROM users WHERE email='employee@fusionx.local'").fetchone()['id']
        token = secrets.token_urlsafe(32)
        for supplied in ('wrong', 'é', ''):
            with pytest.raises(auth.AuthError, match='DEMO_TOKEN_INVALID'):
                auth.demo_switch(conn, key, secret, actor, 'APPROVER', demo_enabled=True, demo_token=supplied, expected_demo_token=token, client_host='127.0.0.1')
        with pytest.raises(auth.AuthError, match='DEMO_DISABLED'):
            auth.demo_switch(conn, key, secret, actor, 'APPROVER', demo_enabled=True, demo_token=token, expected_demo_token=token, client_host='192.0.2.1')


def test_restarting_seed_does_not_replace_policies_or_events(governance):
    path, key, active, _, _, _ = governance
    with db.transaction(path) as conn:
        before = conn.execute('SELECT COUNT(*) FROM audit_ledger').fetchone()[0]
        assert policy.seed_profiles(conn, key) == active
        assert conn.execute('SELECT COUNT(*) FROM audit_ledger').fetchone()[0] == before


def test_bootstrap_refuses_duplicate_email(governance):
    path, key, _, _, employee, _ = governance
    with db.transaction(path) as conn:
        with pytest.raises(sqlite3.IntegrityError):
            auth.bootstrap_user(conn, key, employee['email'], 'AUDITOR', 'safe-password-123')
