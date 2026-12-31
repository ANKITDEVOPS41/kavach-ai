"""Durable, inspection-only synthetic benchmarks using the real local adapter."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from uuid import uuid4

from app import db
from app.core import audit, dlp, injection, policy
from app.core.canonical import canonical_hash, canonical_json
from app.services.fixtures import fixtures
from app.services.gateway import WorkflowError, _assess, _canonical_uuid, _ms
from app.services.locks import ClassificationBusy


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


def _auditor(conn: sqlite3.Connection, actor_id: str) -> None:
    actor = conn.execute('SELECT role,enabled FROM users WHERE id=?', (actor_id,)).fetchone()
    if not actor or actor['role'] != 'AUDITOR' or not actor['enabled']:
        raise WorkflowError('FORBIDDEN', 403)


def _inspect_fixture(fixture: dict, document: dict, classifier) -> dict:
    """Apply the same ordered prechecks and local-risk rules as the gateway."""
    started = time.monotonic_ns()
    latency = {name: None for name in audit.LATENCY_FIELDS}
    decision, reasons, redactions, outbound = 'BLOCK', [], {}, None
    local_failed = False
    classifier_mode = 'not-run'
    try:
        stage = time.monotonic_ns()
        text = fixture['text']
        deny = injection.detect_injection(text, custom_keywords=document['custom_deny_keywords'], sensitive_detector=dlp.contains_sensitive)
        found = dlp.inspect(text, enabled_categories=set(document['enabled_categories']),
                            threshold=document['max_entropy_threshold'], strict_numeric=document['strict_numeric'])
        latency['preprocess_ms'] = _ms(stage)
        redactions = found.redactions
        if deny or found.blocked:
            reasons = sorted(set(deny + found.reasons))
        elif len(text) > document['max_payload_length']:
            reasons = ['payload_limit_exceeded']
        else:
            outbound = found.sanitized_payload
            try:
                assessment = _assess(classifier, outbound)
                risk, classifier_mode = assessment.risk, assessment.mode
                latency['ollama_ms'] = assessment.ollama_ms
            except ClassificationBusy:
                risk = 'busy'
            stage = time.monotonic_ns()
            if risk != 'safe':
                local_failed = True
                reasons, outbound = ['local_ai_' + risk], None
            elif not document['allow_cloud_egress']:
                reasons, outbound = ['cloud_egress_disabled'], None
            else:
                decision = 'REDACT' if redactions else 'ALLOW'
            latency['policy_ms'] = _ms(stage)
        if outbound is None:
            zero_leak = True
        else:
            values = [text[s['original_span'][0]:s['original_span'][1]] for s in found.spans]
            tokens = [s['token'] for s in found.spans]
            zero_leak = (all(value not in outbound for value in values)
                         and dlp.residual_scan(outbound, tokens, threshold=document['max_entropy_threshold'],
                                               strict_numeric=document['strict_numeric']))
        expected = fixture['expected_decision']
        expected_categories = set(fixture['expected_categories'])
        passed = decision == expected and expected_categories.issubset(redactions) and zero_leak and not local_failed
    except Exception:
        decision, reasons, zero_leak, passed = None, ['benchmark_inspection_error'], False, False
    latency['total_inspection_ms'] = _ms(started)
    return {'fixture_id': fixture['id'], 'expected_decision': fixture['expected_decision'],
            'actual_decision': decision, 'passed': passed, 'zero_leak': zero_leak,
            'redactions': redactions, 'reason_codes': reasons, 'latency': latency,
            'classifier_mode': classifier_mode}


class BenchmarkService:
    def __init__(self, path, key, classifier, *, lease_ttl_ms: int = 30_000):
        if lease_ttl_ms <= 0:
            raise ValueError('Invalid benchmark lease duration')
        self.path, self.key, self.classifier = path, key, classifier
        self.worker_id = str(uuid4())
        self.lease_ttl_ms = lease_ttl_ms

    def _lease(self, run_id):
        return db.WorkflowLease(self.path, 'benchmark', run_id, self.worker_id, self.lease_ttl_ms, _now_ms)

    def _run_view(self, conn, row):
        counts = conn.execute('SELECT COUNT(*) n,COALESCE(SUM(passed),0) p,COALESCE(SUM(zero_leak),0) z FROM benchmark_results WHERE run_id=?', (row['id'],)).fetchone()
        return {'run_id': row['id'], 'policy_id': row['policy_id'], 'policy_hash': row['policy_hash'],
                'mode': row['mode'], 'state': row['state'], 'fixture_ids': json.loads(row['fixture_ids_json']),
                'total': row['total'], 'completed': counts['n'], 'passed': counts['p'], 'zero_leak_count': counts['z'],
                'started_at_ms': row['started_at_ms'], 'finished_at_ms': row['finished_at_ms']}

    def start(self, actor_id: str, fixture_ids: list[str]) -> dict:
        available = {item['id']: item for item in fixtures()}
        if not isinstance(fixture_ids, list) or not 1 <= len(fixture_ids) <= 12 or any(not isinstance(item, str) or item not in available for item in fixture_ids) or len(set(fixture_ids)) != len(fixture_ids):
            raise WorkflowError('VALIDATION_ERROR', 422)
        with db.transaction(self.path) as conn:
            _auditor(conn, actor_id)
            policy.require_valid_audit(conn, self.key)
            active = policy.get_active(conn, self.key)
            expected = policy._seed_documents()[0]
            if active['policy_hash'] != canonical_hash(expected):
                raise WorkflowError('BENCHMARK_POLICY_MISMATCH', 409)
            run_id = str(uuid4())
            try:
                conn.execute("INSERT INTO benchmark_runs(id,actor_id,policy_id,policy_hash,mode,state,fixture_ids_json,total,started_at_ms) VALUES (?,?,?,?,'LIVE_LOCAL','RUNNING',?,?,?)",
                             (run_id, actor_id, active['id'], active['policy_hash'], canonical_json(fixture_ids), len(fixture_ids), _now_ms()))
            except sqlite3.IntegrityError as exc:
                raise WorkflowError('BENCHMARK_RUNNING', 409) from exc
            self._lease(run_id).claim(conn)
            view = self._run_view(conn, conn.execute('SELECT * FROM benchmark_runs WHERE id=?', (run_id,)).fetchone())
        thread = threading.Thread(target=self._run, args=(run_id, active['document'], fixture_ids), daemon=True, name='kavach-benchmark')
        try:
            thread.start()
        except RuntimeError:
            self._finish(run_id, 'ERROR')
            raise WorkflowError('BENCHMARK_START_FAILED', 503) from None
        return view

    def _run(self, run_id: str, document: dict, fixture_ids: list[str]) -> None:
        try:
            lease = self._lease(run_id)
            with lease.heartbeat():
                available = {item['id']: item for item in fixtures()}
                for fixture_id in fixture_ids:
                    result = _inspect_fixture(available[fixture_id], document, self.classifier)
                    with db.transaction(self.path) as conn:
                        if not lease.renew(conn):
                            return
                        policy.require_valid_audit(conn, self.key)
                        row = conn.execute('SELECT state FROM benchmark_runs WHERE id=?', (run_id,)).fetchone()
                        if not row or row['state'] != 'RUNNING':
                            return
                        conn.execute('INSERT INTO benchmark_results VALUES (?,?,?,?,?,?,?,?,?)',
                                     (run_id, fixture_id, result['expected_decision'], result['actual_decision'],
                                      int(result['passed']), int(result['zero_leak']), canonical_json(result['redactions']),
                                      canonical_json(result['reason_codes']),
                                      canonical_json({**result['latency'], 'classifier_mode': result['classifier_mode']})))
                self._finish(run_id, 'COMPLETED')
        except Exception:
            try:
                self._finish(run_id, 'ERROR')
            except Exception:
                # Startup recovery handles a durable RUNNING row; never invent results.
                return

    def _finish(self, run_id: str, state: str) -> None:
        with db.transaction(self.path) as conn:
            policy.require_valid_audit(conn, self.key)
            row = conn.execute('SELECT * FROM benchmark_runs WHERE id=?', (run_id,)).fetchone()
            if not row or row['state'] != 'RUNNING':
                return
            self._lease(run_id).release(conn)
            conn.execute('UPDATE benchmark_runs SET state=?,finished_at_ms=? WHERE id=? AND state=?', (state, _now_ms(), run_id, 'RUNNING'))
            engines = {r[0] for r in conn.execute(
                "SELECT DISTINCT json_extract(latency_json, '$.classifier_mode') FROM benchmark_results WHERE run_id=?",
                (run_id,))} - {None, 'not-run'}
            engine = 'hybrid' if len(engines) > 1 else next(iter(engines), 'not-run')
            audit.append_receipt(conn, self.key, event_type='BENCHMARK_COMPLETION', actor_id=row['actor_id'], actor_role='AUDITOR',
                                 classifier_mode=engine,
                                 policy_id=row['policy_id'], policy_hash=row['policy_hash'], reason_codes=['benchmark_' + state.lower()])

    def recover(self) -> None:
        with db.transaction(self.path) as conn:
            rows = conn.execute("""SELECT r.* FROM benchmark_runs r LEFT JOIN workflow_leases l
                ON l.kind='benchmark' AND l.item_id=r.id
                WHERE r.state='RUNNING' AND (l.lease_expires_at_ms IS NULL OR l.lease_expires_at_ms<=?)""",
                (_now_ms(),)).fetchall()
            if not rows:
                return
            policy.require_valid_audit(conn, self.key)
            for row in rows:
                conn.execute("UPDATE benchmark_runs SET state='INTERRUPTED',finished_at_ms=? WHERE id=?", (_now_ms(), row['id']))
                conn.execute("DELETE FROM workflow_leases WHERE kind='benchmark' AND item_id=?", (row['id'],))
                audit.append_receipt(conn, self.key, event_type='BENCHMARK_COMPLETION', actor_role='SYSTEM',
                                     policy_id=row['policy_id'], policy_hash=row['policy_hash'], reason_codes=['benchmark_interrupted'])

    def list(self, actor_id: str, offset: int = 0, limit: int = 25) -> dict:
        if type(offset) is not int or type(limit) is not int or offset < 0 or not 1 <= limit <= 100:
            raise WorkflowError('VALIDATION_ERROR', 422)
        conn = db.connect(self.path)
        try:
            _auditor(conn, actor_id)
            total = conn.execute('SELECT COUNT(*) FROM benchmark_runs').fetchone()[0]
            rows = conn.execute('SELECT * FROM benchmark_runs ORDER BY started_at_ms DESC,id DESC LIMIT ? OFFSET ?', (limit, offset)).fetchall()
            return {'items': [self._run_view(conn, row) for row in rows], 'total': total, 'offset': offset, 'limit': limit}
        finally:
            conn.close()

    def detail(self, actor_id: str, run_id: str) -> dict:
        _canonical_uuid(run_id)
        conn = db.connect(self.path)
        try:
            _auditor(conn, actor_id)
            row = conn.execute('SELECT * FROM benchmark_runs WHERE id=?', (run_id,)).fetchone()
            if not row:
                raise WorkflowError('RUN_NOT_FOUND', 404)
            results = conn.execute('SELECT * FROM benchmark_results WHERE run_id=?', (run_id,)).fetchall()
            by_id = {r['fixture_id']: {'fixture_id': r['fixture_id'], 'expected_decision': r['expected_decision'],
                     'actual_decision': r['actual_decision'], 'passed': bool(r['passed']), 'zero_leak': bool(r['zero_leak']),
                     'redactions': json.loads(r['redactions_json']), 'reason_codes': json.loads(r['reasons_json']),
                     'latency': json.loads(r['latency_json'])} for r in results}
            for item in by_id.values():
                item['classifier_mode'] = item['latency'].pop('classifier_mode', None)
            return {'run': self._run_view(conn, row), 'results': [by_id[item] for item in json.loads(row['fixture_ids_json']) if item in by_id]}
        finally:
            conn.close()
