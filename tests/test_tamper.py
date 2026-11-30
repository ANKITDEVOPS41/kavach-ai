"""CONTROLLED: real Ed25519/SQLite; corruption targets an isolated backup."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import threading
from uuid import uuid4

import pytest

from app import db
from app.core import audit, policy
from app.core.crypto import load_or_create_key
from app.services.gateway import WorkflowError
from app.services.tamper import TamperLab, _COPY, _MARKER, _PREFIX


@pytest.fixture
def system(tmp_path):
    primary = tmp_path / 'primary' / 'ledger.sqlite3'
    db.initialize(primary)
    with closing(db.connect(primary)) as conn:
        key = load_or_create_key(tmp_path / 'keys' / 'signing.pem', conn)
    users = {role: str(uuid4()) for role in ('EMPLOYEE', 'APPROVER', 'AUDITOR')}
    with db.transaction(primary) as conn:
        policy.seed_profiles(conn, key)
        for role, ident in users.items():
            conn.execute('INSERT INTO users (id,email,password_hash,role,created_at_ms) VALUES (?,?,?,?,0)',
                         (ident, role.lower() + '@fusionx.local', 'test-only', role))
    clock = [1000]
    root = tmp_path / 'demo-copies'
    lab = TamperLab(primary, key, root, demo_enabled=True, tamper_enabled=True,
                    demo_token='controlled-token', now_ms=lambda: clock[0])
    yield {'primary': primary, 'key': key, 'users': users, 'root': root, 'lab': lab, 'clock': clock}
    lab.close()


def _snapshot(system):
    with closing(db.connect(system['primary'])) as conn:
        return [tuple(row) for row in conn.execute('SELECT * FROM audit_ledger ORDER BY seq')]


def _simulate(system, seq=1, mode='body', role='AUDITOR', token='controlled-token', host='127.0.0.1'):
    return system['lab'].simulate(system['users'][role], token, host, seq, mode)


def _restore(system, session_id):
    return system['lab'].restore(system['users']['AUDITOR'], 'controlled-token', '::1', session_id)


def _error(code, status, call):
    with pytest.raises(WorkflowError) as err:
        call()
    assert (err.value.code, err.value.status) == (code, status)


@pytest.mark.parametrize('mode,findings', [
    ('body', {'HASH_MISMATCH', 'INVALID_SIGNATURE'}),
    ('link', {'HASH_MISMATCH', 'PREV_LINK_BROKEN', 'INVALID_SIGNATURE'}),
    ('signature', {'INVALID_SIGNATURE'}),
])
def test_tamper_copy_restore_primary_unchanged(system, mode, findings):
    before = _snapshot(system)
    result = _simulate(system, seq=1, mode=mode)
    assert result['scope'] == 'ISOLATED_DEMO_COPY' and result['state'] == 'CORRUPTED'
    assert result['verification']['first_broken_seq'] == 1
    assert findings <= set(result['verification']['findings'])
    assert result['primary_verification']['valid']
    assert _snapshot(system) == before
    restored = _restore(system, result['session_id'])
    assert restored['state'] == 'RESTORED' and restored['verification']['valid']
    assert restored['primary_verification']['valid'] and _snapshot(system) == before
    assert list(system['root'].iterdir()) == []


def test_demo_requires_both_flags(system):
    for demo, tamper in [(False, False), (True, False), (False, True)]:
        lab = TamperLab(system['primary'], system['key'], system['root'], demo_enabled=demo,
                        tamper_enabled=tamper, demo_token='controlled-token')
        _error('DEMO_DISABLED', 403, lambda: lab.simulate(system['users']['AUDITOR'], 'controlled-token', '127.0.0.1', 1, 'body'))


def test_demo_requires_loopback_token_and_auditor(system):
    _error('DEMO_DISABLED', 403, lambda: _simulate(system, host='192.0.2.5'))
    _error('DEMO_TOKEN_INVALID', 403, lambda: _simulate(system, token='bad-token'))
    for role in ('EMPLOYEE', 'APPROVER'):
        _error('FORBIDDEN', 403, lambda: _simulate(system, role=role))
    with db.transaction(system['primary']) as conn:
        conn.execute('UPDATE users SET enabled=0 WHERE id=?', (system['users']['AUDITOR'],))
    _error('INVALID_TOKEN', 401, lambda: _simulate(system))


def test_invalid_inputs_and_unknown_receipt(system):
    _error('VALIDATION_ERROR', 422, lambda: _simulate(system, seq=0))
    _error('VALIDATION_ERROR', 422, lambda: _simulate(system, seq=True))
    _error('VALIDATION_ERROR', 422, lambda: _simulate(system, mode='sql'))
    _error('RECEIPT_NOT_FOUND', 404, lambda: _simulate(system, seq=99999))
    assert list(system['root'].iterdir()) == []


def test_one_active_session_and_concurrent_calls(system):
    barrier = threading.Barrier(2)
    def run(_):
        barrier.wait()
        try:
            return _simulate(system)
        except WorkflowError as exc:
            return exc.code
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(run, range(2)))
    sessions = [x for x in results if isinstance(x, dict)]
    assert len(sessions) == 1 and results.count('DEMO_SESSION_ACTIVE') == 1
    _restore(system, sessions[0]['session_id'])


def test_expiry_cleans_copy_and_prevents_restore(system):
    result = _simulate(system)
    assert result['expires_at_ms'] == system['clock'][0] + 300_000
    system['clock'][0] = result['expires_at_ms']
    system['lab'].sweep_expired()
    assert list(system['root'].iterdir()) == []
    _error('DEMO_SESSION_NOT_FOUND', 404, lambda: _restore(system, result['session_id']))


def test_primary_invalid_refuses_to_snapshot(system):
    with db.transaction(system['primary']) as conn:
        conn.execute("UPDATE audit_ledger SET ed25519_signature='invalid' WHERE seq=1")
    _error('AUDIT_INTEGRITY_FAILURE', 409, lambda: _simulate(system))
    assert list(system['root'].iterdir()) == []


def test_startup_cleanup_only_recognized_dedicated_copies(system):
    root = system['root']
    abandoned = root / (_PREFIX + uuid4().hex)
    copy = abandoned / _COPY
    with closing(db.connect(copy)):
        pass
    (abandoned / _MARKER).write_text('KAVACH isolated SQLite demo copy\n', encoding='ascii')
    other = root / 'unrelated.txt'
    other.write_text('preserve', encoding='ascii')
    new_lab = TamperLab(system['primary'], system['key'], root, demo_enabled=True, tamper_enabled=True,
                        demo_token='controlled-token')
    assert not abandoned.exists() and other.read_text(encoding='ascii') == 'preserve'
    new_lab.close()


def test_cannot_use_primary_parent_or_ancestor_as_demo_root(system):
    with pytest.raises(ValueError):
        TamperLab(system['primary'], system['key'], system['primary'].parent,
                  demo_enabled=True, tamper_enabled=True, demo_token='controlled-token')


def test_wrong_session_does_not_restore(system):
    result = _simulate(system)
    _error('DEMO_SESSION_NOT_FOUND', 404, lambda: _restore(system, str(uuid4())))
    _restore(system, result['session_id'])
