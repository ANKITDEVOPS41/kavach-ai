"""CONTROLLED: only these tests inject local model doubles; no network calls."""
import json
import time
from threading import Event
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import db
from app.core import audit, dlp, policy
from app.services.benchmarks import BenchmarkService
from app.services.fixtures import fixtures
from app.services.gateway import WorkflowError
from app.services.locks import local_classification_slot
from app.services.telemetry import summary


@pytest.fixture
def setup(tmp_path):
    path = tmp_path / 'private' / 'benchmark.sqlite3'
    db.initialize(path)
    key = Ed25519PrivateKey.generate()
    auditor, employee = str(uuid4()), str(uuid4())
    with db.transaction(path) as conn:
        policy.seed_profiles(conn, key)
        for uid, role in ((auditor, 'AUDITOR'), (employee, 'EMPLOYEE')):
            conn.execute('INSERT INTO users(id,email,password_hash,role,created_at_ms) VALUES (?,?,?,?,?)',
                         (uid, uid + '@example.com', 'test-only-unused', role, 1))
    return path, key, auditor, employee


def safe_classifier(_text):
    return {'risk': 'safe', 'rationale': 'controlled test', 'detected_categories': []}


def finished(service, actor, run_id):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        detail = service.detail(actor, run_id)
        if detail['run']['state'] != 'RUNNING':
            return detail
        time.sleep(.02)
    pytest.fail('benchmark did not finish')


def test_twelve_fixtures_persist_real_assertions_without_cloud_or_raw_text(setup):
    path, key, auditor, _ = setup
    service = BenchmarkService(path, key, safe_classifier)
    ids = [item['id'] for item in fixtures()]
    result = finished(service, auditor, service.start(auditor, ids)['run_id'])
    assert result['run']['state'] == 'COMPLETED'
    assert result['run']['mode'] == 'LIVE_LOCAL'
    assert result['run']['completed'] == 12
    failures = [(item['fixture_id'], item['actual_decision'], item['reason_codes'], item['redactions'])
                for item in result['results'] if not item['passed'] or not item['zero_leak']]
    assert not failures, failures
    conn = db.connect(path)
    try:
        assert conn.execute('SELECT COUNT(*) FROM requests').fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_ledger WHERE event_type='CLOUD_INTENT'").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_ledger WHERE event_type='BENCHMARK_COMPLETION'").fetchone()[0] == 1
        assert audit.verify_ledger(conn, key.public_key())['valid']
        rows = '\n'.join(str(tuple(row)) for row in conn.execute('SELECT * FROM benchmark_results'))
        assert all(item['text'] not in rows for item in fixtures())
        source_values = [item['text'][span['original_span'][0]:span['original_span'][1]]
                         for item in fixtures() for span in dlp.inspect(item['text']).spans]
        storage = path.read_bytes()
        wal = path.with_name(path.name + '-wal')
        if wal.exists():
            storage += wal.read_bytes()
        assert all(value.encode('utf-8') not in storage for value in source_values)
    finally:
        conn.close()


def test_unavailable_classifier_reports_failed_results_without_inventing_output(setup):
    path, key, auditor, _ = setup
    service = BenchmarkService(path, key, None)
    result = finished(service, auditor, service.start(auditor, ['N01', 'I01'])['run_id'])
    benign, attack = result['results']
    assert (benign['actual_decision'], benign['passed'], benign['reason_codes']) == ('BLOCK', False, ['local_ai_unavailable'])
    assert attack['actual_decision'] == 'BLOCK' and attack['passed']
    assert attack['latency']['ollama_ms'] is None
    assert benign['latency']['ollama_ms'] is None


def test_busy_local_capacity_fails_benchmark_without_model_call(setup):
    path, key, auditor, _ = setup
    calls = []
    def classifier(text):
        calls.append(text)
        return safe_classifier(text)
    service = BenchmarkService(path, key, classifier)
    # Occupy both global slots, just as two concurrent gateway inspections do.
    with local_classification_slot(), local_classification_slot():
        result = finished(service, auditor, service.start(auditor, ['N01', 'I01'])['run_id'])
    benign, attack = result['results']
    assert result['run']['state'] == 'COMPLETED'
    assert (benign['actual_decision'], benign['passed'], benign['reason_codes']) == ('BLOCK', False, ['local_ai_busy'])
    assert benign['latency']['ollama_ms'] is None and calls == []
    assert attack['actual_decision'] == 'BLOCK' and attack['passed']
    assert attack['latency']['ollama_ms'] is None


def test_auditor_only_and_one_running_job(setup):
    path, key, auditor, employee = setup
    entered, release = Event(), Event()
    def slow(_text):
        entered.set()
        assert release.wait(10)
        return safe_classifier(_text)
    service = BenchmarkService(path, key, slow)
    with pytest.raises(WorkflowError) as err:
        service.start(employee, ['N01'])
    assert err.value.status == 403
    run = service.start(auditor, ['N01'])
    try:
        assert entered.wait(10)
        with pytest.raises(WorkflowError) as err:
            service.start(auditor, ['N02'])
        assert err.value.code == 'BENCHMARK_RUNNING'
    finally:
        release.set()
    assert finished(service, auditor, run['run_id'])['run']['state'] == 'COMPLETED'


def test_telemetry_uses_operational_receipts_not_benchmarks(setup):
    path, key, auditor, employee = setup
    service = BenchmarkService(path, key, safe_classifier)
    finished(service, auditor, service.start(auditor, ['N01', 'I01'])['run_id'])
    started = time.monotonic_ns()
    _ = sum(range(100))
    elapsed = (time.monotonic_ns() - started + 500_000) // 1_000_000
    with db.transaction(path) as conn:
        active = policy.get_active(conn, key)
        audit.append_receipt(conn, key, event_type='INSPECTION', actor_id=employee, actor_role='EMPLOYEE',
                             policy_id=active['id'], policy_hash=active['policy_hash'], decision='REDACT',
                             state='PENDING_APPROVAL', redactions={'EMAIL': 2, 'AWS_KEY': 1},
                             latency_breakdown_ms={'total_inspection_ms': elapsed})
        audit.append_receipt(conn, key, event_type='INSPECTION', actor_id=employee, actor_role='EMPLOYEE',
                             policy_id=active['id'], policy_hash=active['policy_hash'], decision='BLOCK',
                             state='BLOCKED_PRECHECK', reason_codes=['policy_override'])
    data = summary(path, auditor)
    assert data['total_inspected'] == 2
    assert data['blocked_attacks'] == 1 and data['pii_entities_redacted'] == 2
    assert data['cloud_calls_prevented_preapproval'] == 2
    assert data['mean_local_inspection_ms'] == elapsed
    assert data['latency_stage_mean_ms']['ollama_ms'] is None
    assert data['decision_distribution'] == {'ALLOW': 0, 'REDACT': 1, 'BLOCK': 1}
    with pytest.raises(WorkflowError):
        summary(path, employee)


def test_policy_mismatch_is_rejected_without_a_run(setup):
    path, key, auditor, _ = setup
    conn = db.connect(path)
    try:
        other = conn.execute("SELECT id FROM policies WHERE profile_name='Zero-Cloud-Sovereign'").fetchone()['id']
    finally:
        conn.close()
    policy.activate_policy(path, key, auditor, other)
    service = BenchmarkService(path, key, safe_classifier)
    with pytest.raises(WorkflowError) as err:
        service.start(auditor, ['N01'])
    assert (err.value.status, err.value.code) == (409, 'BENCHMARK_POLICY_MISMATCH')
    assert service.list(auditor)['total'] == 0


def test_startup_recovery_marks_unfinished_run_without_fake_results(setup):
    path, key, auditor, _ = setup
    run_id = str(uuid4())
    with db.transaction(path) as conn:
        active = policy.get_active(conn, key)
        conn.execute("INSERT INTO benchmark_runs(id,actor_id,policy_id,policy_hash,mode,state,fixture_ids_json,total,started_at_ms) VALUES (?,?,?,?,'LIVE_LOCAL','RUNNING',?,1,1)",
                     (run_id, auditor, active['id'], active['policy_hash'], json.dumps(['N01'])))
    service = BenchmarkService(path, key, safe_classifier)
    service.recover()
    detail = service.detail(auditor, run_id)
    assert detail['run']['state'] == 'INTERRUPTED'
    assert detail['run']['completed'] == 0 and detail['results'] == []
    conn = db.connect(path)
    try:
        assert audit.verify_ledger(conn, key.public_key())['valid']
        assert conn.execute("SELECT COUNT(*) FROM audit_ledger WHERE event_type='BENCHMARK_COMPLETION'").fetchone()[0] == 1
    finally:
        conn.close()
