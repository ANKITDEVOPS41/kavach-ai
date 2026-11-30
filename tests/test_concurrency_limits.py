"""CONTROLLED concurrency tests with real SQLite and test-only model doubles."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import secrets
import threading
import time
from uuid import uuid4

import pytest

from app import db
from app.core import audit, auth, policy
from app.core.crypto import load_or_create_key
from app.services.gateway import Gateway, WorkflowError
from app.services.locks import ClassificationBusy, local_classification_slot, policy_egress_lock


@pytest.fixture
def setup(tmp_path):
    path = tmp_path / 'private' / 'workflow.sqlite3'
    db.initialize(path)
    with closing(db.connect(path)) as conn:
        key = load_or_create_key(tmp_path / 'keys' / 'signing.pem', conn)
    ids = {'employee': str(uuid4()), 'approver': str(uuid4())}
    with db.transaction(path) as conn:
        policy.seed_profiles(conn, key)
        pw = auth.hash_password('controlled-password')
        for role, identity in ids.items():
            conn.execute('INSERT INTO users(id,email,password_hash,role,created_at_ms) VALUES (?,?,?,?,?)', (identity, f'{role}@example.com', pw, role.upper(), 0))
    return path, key, ids, secrets.token_bytes(32)


def test_two_classifications_then_busy_persists_safe_terminal_state(setup):
    path, key, ids, secret = setup
    entered = threading.Event()
    release = threading.Event()
    counter_lock = threading.Lock()
    running, maximum, calls = 0, 0, []

    def classifier(payload):
        nonlocal running, maximum
        with counter_lock:
            calls.append(payload)
            running += 1
            maximum = max(maximum, running)
            if running == 2:
                entered.set()
        try:
            assert release.wait(15), 'test did not release classifier'
            return {'risk': 'safe', 'rationale': 'controlled', 'detected_categories': []}
        finally:
            with counter_lock:
                running -= 1

    gateway = Gateway(path, key, secret, classifier=classifier)
    keys = [str(uuid4()) for _ in range(3)]
    with ThreadPoolExecutor(max_workers=3) as pool:
        tasks = [pool.submit(gateway.inspect, ids['employee'], 'Summarize the public brochure.', idem) for idem in keys[:2]]
        try:
            assert entered.wait(12), 'two local calls did not start'
            started = time.monotonic()
            third = pool.submit(gateway.inspect, ids['employee'], 'Summarize the public brochure.', keys[2])
            with pytest.raises(WorkflowError) as error:
                third.result(timeout=12)
            assert (error.value.code, error.value.status) == ('BUSY', 503)
            assert time.monotonic() - started >= 1.9
            assert maximum == 2 and len(calls) == 2
            with closing(db.connect(path)) as conn:
                row = conn.execute('SELECT * FROM requests WHERE idempotency_key=?', (keys[2],)).fetchone()
                assert row['state'] == 'INTERNAL_ERROR' and row['sanitized_payload'] is None
                assert json.loads(row['reasons_json']) == ['busy']
                assert json.loads(row['latency_json'])['ollama_ms'] is None
                receipt = conn.execute("SELECT canonical_body FROM audit_ledger WHERE request_id=? AND event_type='INSPECTION'", (row['id'],)).fetchone()
                assert json.loads(receipt['canonical_body'])['state'] == 'INTERNAL_ERROR'
                assert audit.verify_ledger(conn, key.public_key())['valid']
        finally:
            release.set()
        assert all(task.result(timeout=15)[0]['state'] == 'PENDING_APPROVAL' for task in tasks)


def test_approval_times_out_before_commit_when_cloud_egress_busy(setup):
    path, key, ids, secret = setup
    calls = []
    gateway = Gateway(path, key, secret,
                      classifier=lambda _: {'risk': 'safe', 'rationale': 'controlled', 'detected_categories': []},
                      cloud=lambda payload: calls.append(payload) or {'summary': 'Draft', 'action': 'draft_only', 'preserved_tokens': []},
                      cloud_ready=lambda: True)
    request, _ = gateway.inspect(ids['employee'], 'Summarize the public brochure.', str(uuid4()))
    started = threading.Event()
    def approve():
        started.set()
        return gateway.decide(ids['approver'], request['request_id'], True, 'Reviewed sanitized draft.')
    with ThreadPoolExecutor(max_workers=1) as pool:
        with policy_egress_lock:
            future = pool.submit(approve)
            assert started.wait(5)
            with pytest.raises(WorkflowError) as error:
                future.result(timeout=10)
            assert (error.value.code, error.value.status) == ('BUSY', 503)
            with closing(db.connect(path)) as conn:
                row = conn.execute('SELECT state,reviewer_id,cloud_attempted FROM requests WHERE id=?', (request['request_id'],)).fetchone()
                assert row['state'] == 'PENDING_APPROVAL' and row['reviewer_id'] is None and row['cloud_attempted'] == 0
                assert conn.execute("SELECT COUNT(*) FROM audit_ledger WHERE request_id=? AND event_type IN ('APPROVAL','CLOUD_INTENT')", (request['request_id'],)).fetchone()[0] == 0
            assert calls == []
        assert gateway.decide(ids['approver'], request['request_id'], True, 'Reviewed sanitized draft.')['state'] == 'COMPLETED'
        assert len(calls) == 1


def test_classification_slot_released_after_failure():
    with pytest.raises(ValueError):
        with local_classification_slot():
            raise ValueError('controlled test exception')
    with local_classification_slot(), local_classification_slot():
        pass


def test_slot_wait_is_bounded_to_two_seconds():
    with local_classification_slot(), local_classification_slot():
        started = time.monotonic()
        with pytest.raises(ClassificationBusy):
            with local_classification_slot():
                pytest.fail('no slot should be available')
        elapsed = time.monotonic() - started
        assert 1.9 <= elapsed < 5
