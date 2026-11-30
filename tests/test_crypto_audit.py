"""CONTROLLED: SQLite and Ed25519 are real; no model or network is used."""
import json
import os
import stat
from types import SimpleNamespace
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import db
from app.core.audit import append_receipt, export_bundle, verify_bundle, verify_ledger
from app.core.canonical import canonical_hash, canonical_json
from app.core.crypto import _validate_unix_directory, _validate_unix_key, key_id, load_or_create_key


@pytest.fixture
def ledger(tmp_path):
    path = tmp_path / 'private' / 'audit.sqlite3'
    key_path = tmp_path / 'keys' / 'signing.pem'
    db.initialize(path)
    conn = db.connect(path)
    key = load_or_create_key(key_path, conn)
    conn.close()
    ledger_id = str(uuid4())
    policy_id = str(uuid4())
    with db.transaction(path) as conn:
        conn.execute('INSERT INTO policies VALUES (?,?,?,?,?,?,?)', (policy_id, 'Test-Policy', 1, '{}', '1' * 64, None, 1))
        conn.execute('INSERT INTO settings VALUES (1,?,?,?)', (policy_id, ledger_id, key_id(key.public_key())))
    return path, key_path, key, ledger_id


def add(path, key, decision='ALLOW'):
    with db.transaction(path) as conn:
        return append_receipt(conn, key, event_type='INSPECTION', decision=decision, timestamp_ns=1)


def verify(path, key, checkpoint=None):
    conn = db.connect(path)
    try:
        return verify_ledger(conn, key.public_key(), checkpoint)
    finally:
        conn.close()


def export(path, key, ledger_id):
    conn = db.connect(path)
    try:
        return export_bundle(conn, key, ledger_id)
    finally:
        conn.close()


def test_key_persistence(ledger):
    path, key_path, key, _ = ledger
    conn = db.connect(path)
    try:
        reloaded = load_or_create_key(key_path, conn)
        assert key_id(reloaded.public_key()) == key_id(key.public_key())
    finally:
        conn.close()


def test_missing_key_nonempty_db_fails(ledger):
    path, key_path, key, _ = ledger
    add(path, key)
    key_path.unlink()
    conn = db.connect(path)
    try:
        with pytest.raises(RuntimeError, match='missing'):
            load_or_create_key(key_path, conn)
        assert not key_path.exists()
    finally:
        conn.close()


def test_canonical_hash_stable():
    assert canonical_json({'z': 2, 'a': 'é'}) == '{"a":"é","z":2}'
    assert canonical_hash({'a': [1, True, None], 'b': 'x'}) == canonical_hash({'b': 'x', 'a': [1, True, None]})
    with pytest.raises(ValueError):
        canonical_json({'value': float('nan')})


def test_signature_valid(ledger):
    path, _, key, _ = ledger
    first = add(path, key)
    result = verify(path, key)
    assert result['valid'] is True
    assert result['verified_entries'] == 1
    assert result['head_hash'] == first['receipt_hash']
    assert first['timestamp_ns'] == '1'


def test_wrong_key_rejected(ledger):
    path, _, key, ledger_id = ledger
    add(path, key)
    wrong = Ed25519PrivateKey.generate()
    assert not verify(path, wrong)['valid']
    assert not verify_bundle(export(path, key, ledger_id), key_id(wrong.public_key()))['valid']


def test_body_tamper_first_seq(ledger):
    path, _, key, _ = ledger
    add(path, key)
    add(path, key)
    with db.transaction(path) as conn:
        row = conn.execute('SELECT canonical_body FROM audit_ledger WHERE seq=1').fetchone()
        body = json.loads(row['canonical_body'])
        body['decision'] = 'BLOCK'
        conn.execute('UPDATE audit_ledger SET canonical_body=? WHERE seq=1', (canonical_json(body),))
    result = verify(path, key)
    assert result['first_broken_seq'] == 1
    assert result['verified_entries'] == 0
    assert result['findings'] == ['HASH_MISMATCH', 'INVALID_SIGNATURE']


def test_link_tamper(ledger):
    path, _, key, _ = ledger
    add(path, key)
    add(path, key)
    with db.transaction(path) as conn:
        body = json.loads(conn.execute('SELECT canonical_body FROM audit_ledger WHERE seq=2').fetchone()[0])
        body['previous_hash'] = '0' * 64
        conn.execute('UPDATE audit_ledger SET canonical_body=? WHERE seq=2', (canonical_json(body),))
    result = verify(path, key)
    assert result['first_broken_seq'] == 2
    assert 'PREV_LINK_BROKEN' in result['findings']
    assert result['verified_entries'] == 1


def test_signature_tamper(ledger):
    path, _, key, _ = ledger
    add(path, key)
    with db.transaction(path) as conn:
        sig = conn.execute('SELECT ed25519_signature FROM audit_ledger WHERE seq=1').fetchone()[0]
        conn.execute('UPDATE audit_ledger SET ed25519_signature=? WHERE seq=1', (('A' if sig[0] != 'A' else 'B') + sig[1:],))
    result = verify(path, key)
    assert result['first_broken_seq'] == 1
    assert result['failure_type'] == 'INVALID_SIGNATURE'


def test_truncation_with_checkpoint(ledger):
    path, _, key, ledger_id = ledger
    add(path, key)
    add(path, key)
    checkpoint = export(path, key, ledger_id)
    with db.transaction(path) as conn:
        conn.execute('DELETE FROM audit_ledger WHERE seq=2')
    assert verify(path, key)['valid'] is True  # A chain alone cannot prove a suffix existed.
    result = verify(path, key, checkpoint)
    assert not result['valid'] and result['failure_type'] == 'CHECKPOINT_MISMATCH'
    assert not verify_bundle(export(path, key, ledger_id), key_id(key.public_key()), checkpoint)['valid']


def test_checkpoint_export_verify(ledger):
    path, _, key, ledger_id = ledger
    add(path, key)
    anchor = export(path, key, ledger_id)
    add(path, key, 'BLOCK')
    bundle = export(path, key, ledger_id)
    assert verify_bundle(bundle, key_id(key.public_key()), anchor)['valid']
    bundle['manifest']['head_hash'] = '0' * 64
    assert not verify_bundle(bundle, key_id(key.public_key()), anchor)['valid']


def test_concurrent_append_contiguous(ledger):
    path, _, key, _ = ledger
    with ThreadPoolExecutor(max_workers=4) as pool:
        receipts = list(pool.map(lambda _: add(path, key), range(16)))
    assert sorted(item['seq'] for item in receipts) == list(range(1, 17))
    assert verify(path, key)['verified_entries'] == 16


def test_unix_key_permission_and_ownership_rules():
    uid = 1234
    def key(mode=0o600, owner=uid, links=1):
        return SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=owner, st_nlink=links)
    _validate_unix_key(key(), uid)
    for bad in (key(0o640), key(owner=1235), key(links=2)):
        with pytest.raises(ValueError):
            _validate_unix_key(bad, uid)
    def directory(mode=0o700, owner=uid):
        return SimpleNamespace(st_mode=stat.S_IFDIR | mode, st_uid=owner)
    _validate_unix_directory(directory(), uid, leaf=True)
    _validate_unix_directory(directory(0o1777, 0), uid, leaf=False)
    for bad, leaf in ((directory(0o770), True), (directory(owner=1235), True), (directory(0o777, 0), False), (directory(0o1777, 0), True)):
        with pytest.raises(ValueError):
            _validate_unix_directory(bad, uid, leaf=leaf)


@pytest.mark.skipif(os.name == 'nt', reason='Unix file ownership and mode test')
def test_unix_rejects_exposed_key_and_directory(ledger):
    path, key_path, _, _ = ledger
    conn = db.connect(path)
    try:
        key_path.chmod(0o640)
        with pytest.raises(ValueError, match='permissions'):
            load_or_create_key(key_path, conn)
        key_path.chmod(0o600)
        key_path.parent.chmod(0o770)
        with pytest.raises(ValueError, match='directory permissions'):
            load_or_create_key(key_path, conn)
    finally:
        key_path.parent.chmod(0o700)
        conn.close()


@pytest.mark.skipif(os.name != 'nt', reason='Windows ACL test')
def test_windows_rejects_untrusted_key_directory(tmp_path):
    import csv
    import ctypes
    import subprocess
    from ctypes import wintypes

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [('length', wintypes.DWORD), ('descriptor', ctypes.c_void_p), ('inherit', wintypes.BOOL)]

    sid = next(csv.reader([subprocess.check_output(['whoami', '/user', '/fo', 'csv', '/nh'], text=True).strip()]))[1]
    advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD)]
    kernel.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(SecurityAttributes)]
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    descriptor = ctypes.c_void_p()
    # Explicitly add Everyone to an otherwise private user/SYSTEM ACL.
    assert advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(f'O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;WD)', 1, ctypes.byref(descriptor), None)
    unsafe = tmp_path / 'unsafe-key-dir'
    try:
        attrs = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        assert kernel.CreateDirectoryW(str(unsafe), ctypes.byref(attrs))
    finally:
        kernel.LocalFree(descriptor)
    path = tmp_path / 'empty-private' / 'audit.sqlite3'
    db.initialize(path)
    conn = db.connect(path)
    try:
        with pytest.raises(db.SchemaVersionError, match='ACL'):
            load_or_create_key(unsafe / 'signing.pem', conn)
        assert not (unsafe / 'signing.pem').exists()
    finally:
        conn.close()


@pytest.mark.skipif(os.name != 'nt', reason='Windows junction test')
def test_windows_rejects_key_parent_junction(ledger, tmp_path):
    import _winapi
    path, key_path, _, _ = ledger
    junction = tmp_path / 'key-junction'
    try:
        _winapi.CreateJunction(str(key_path.parent), str(junction))
    except PermissionError:
        pytest.skip('OS denied junction creation in this environment')
    conn = db.connect(path)
    try:
        with pytest.raises((ValueError, db.SchemaVersionError), match='reparse|path'):
            load_or_create_key(junction / key_path.name, conn)
    finally:
        conn.close()
        junction.rmdir()


@pytest.mark.skipif(os.name != 'nt', reason='Windows reparse attribute test')
def test_windows_rejects_key_parent_reparse_attribute(ledger, monkeypatch):
    path, key_path, _, _ = ledger
    path_type = type(key_path)
    original_lstat = path_type.lstat

    class ReparseStat:
        def __init__(self, original):
            self.original = original
            self.st_file_attributes = original.st_file_attributes | 0x400

        def __getattr__(self, name):
            return getattr(self.original, name)

    def lstat(target, *args, **kwargs):
        result = original_lstat(target, *args, **kwargs)
        return ReparseStat(result) if target == key_path.parent else result

    monkeypatch.setattr(path_type, 'lstat', lstat)
    conn = db.connect(path)
    try:
        with pytest.raises(db.SchemaVersionError, match='reparse'):
            load_or_create_key(key_path, conn)
    finally:
        conn.close()
