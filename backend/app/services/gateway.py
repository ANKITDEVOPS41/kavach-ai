"""Persistent inspection and reviewer workflow.

Model adapters are injected by the application. No network or model double is
created here, and neither adapter runs while a SQLite write lock is held.
"""
from __future__ import annotations

from contextlib import contextmanager
from functools import partial
import hashlib
import hmac
import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable
from uuid import UUID, uuid4

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app import db
from app.adapters.classifier import Assessment
from app.services import ollama_client
from app.core import audit, dlp, injection
from app.core.canonical import canonical_hash, canonical_json
from app.core.crypto import key_id
from app.services.locks import ClassificationBusy, local_classification_slot, policy_egress_lock
from app.services.gemini_client import GeminiOutputError

_TOKEN = re.compile(r'\[[A-Z_]+_[1-9][0-9]*\]')
_ROLES = {'EMPLOYEE', 'APPROVER', 'AUDITOR'}


class WorkflowError(Exception):
    """Safe machine-readable error; never includes input, secrets or provider text."""
    def __init__(self, code: str, status: int):
        self.code, self.status = code, status
        super().__init__(code)


@contextmanager
def _bounded_egress():
    if not policy_egress_lock.acquire(timeout=2):
        raise WorkflowError('BUSY', 503)
    try:
        yield
    finally:
        policy_egress_lock.release()


def _ms(start_ns: int) -> int:
    return (time.monotonic_ns() - start_ns + 500_000) // 1_000_000


def _canonical_uuid(value: str) -> str:
    try:
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise ValueError
        return value
    except (ValueError, AttributeError):
        raise WorkflowError('VALIDATION_ERROR', 422) from None


def _classification(value: Any) -> str:
    if not isinstance(value, dict) or set(value) != {'risk', 'rationale', 'detected_categories'}:
        raise ValueError('invalid classifier output')
    categories = value['detected_categories']
    if (value['risk'] not in ('safe', 'sensitive', 'prohibited', 'uncertain')
            or not isinstance(value['rationale'], str) or len(value['rationale']) > 200
            or not isinstance(categories, list) or len(categories) > 16
            or any(not isinstance(c, str) or c not in dlp.CATEGORIES for c in categories)
            or len(set(categories)) != len(categories)):
        raise ValueError('invalid classifier output')
    return value['risk']


def _assess(classifier, payload: str) -> Assessment:
    """Shared concurrency and strict validation for inspections and benchmarks."""
    if classifier is None:
        return Assessment('unavailable', 'not-run')
    with local_classification_slot():
        started = time.monotonic_ns()
        try:
            result = classifier(payload)
            if isinstance(result, Assessment):
                return result
            risk = _classification(result)
        except Exception:
            risk = 'unavailable'
        # The standalone Ollama benchmark uses a directly bound adapter.
        target = classifier.func if isinstance(classifier, partial) else classifier
        if target is ollama_client.classify_sync:
            return Assessment(risk, 'ollama', _ms(started))
        return Assessment(risk, 'injected')


def _proposal(value: Any, inventory: list[str], document: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {'summary', 'action', 'preserved_tokens'}:
        raise ValueError('invalid proposal')
    summary, action, tokens = value['summary'], value['action'], value['preserved_tokens']
    if (not isinstance(summary, str) or not 1 <= len(summary) <= 800
            or action not in ('draft_only', 'review_only') or not isinstance(tokens, list)
            or len(tokens) > 64 or any(not isinstance(t, str) or not _TOKEN.fullmatch(t) for t in tokens)
            or len(set(tokens)) != len(tokens)):
        raise ValueError('invalid proposal')
    if not set(tokens).issubset(inventory):
        raise ValueError('invalid placeholders')
    if not dlp.residual_scan(summary, tokens, threshold=document['max_entropy_threshold'],
                             strict_numeric=document['strict_numeric'], allow_repeats=True):
        raise ValueError('output contains sensitive data')
    if injection.detect_injection(summary, custom_keywords=document['custom_deny_keywords'], sensitive_detector=dlp.contains_sensitive):
        raise ValueError('output denied')
    return value


class Gateway:
    """Synchronous service; blocking calls should run in a bounded threadpool."""
    def __init__(self, path: str | Path, signing_key: Any, jwt_secret: bytes, *,
                 classifier: Callable[[str], Any] | None = None,
                 cloud: Callable[[str], Any] | None = None,
                 cloud_ready: Callable[[], bool] | None = None,
                 now_ms: Callable[[], int] | None = None, ttl_seconds: int = 300, lease_ttl_ms: int = 30_000):
        if len(jwt_secret) < 32 or not 1 <= ttl_seconds <= 300 or lease_ttl_ms <= 0:
            raise ValueError('invalid gateway configuration')
        self.path = Path(path) if isinstance(path, str) else path
        self.key = signing_key
        self.fingerprint_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'input-fingerprint').derive(jwt_secret)
        self.classifier = classifier
        self.cloud = cloud
        # This local-only credential/configuration check must not contact the
        # provider. The Phase 4 composition supplies the real adapter check.
        self.cloud_ready = cloud_ready
        self.now_ms = now_ms or (lambda: time.time_ns() // 1_000_000)
        self.ttl_ms = ttl_seconds * 1000
        self.worker_id = str(uuid4())
        self.lease_ttl_ms = lease_ttl_ms

    def _lease(self, request_id):
        return db.WorkflowLease(self.path, 'gateway', request_id, self.worker_id, self.lease_ttl_ms, self.now_ms)

    def _integrity(self, conn: sqlite3.Connection) -> None:
        settings = conn.execute('SELECT key_id FROM settings WHERE singleton=1').fetchone()
        if not settings or settings['key_id'] != key_id(self.key.public_key()) or not audit.verify_ledger(conn, self.key.public_key())['valid']:
            raise WorkflowError('AUDIT_INTEGRITY_FAILURE', 503)
        from app.core.policy import get_active
        try:
            get_active(conn, self.key)
        except Exception as exc:
            raise WorkflowError('AUDIT_INTEGRITY_FAILURE', 503) from exc

    @staticmethod
    def _actor(conn: sqlite3.Connection, actor_id: str) -> sqlite3.Row:
        actor = conn.execute('SELECT id,email,role,enabled,is_demo FROM users WHERE id=?', (actor_id,)).fetchone()
        if not actor or not actor['enabled'] or actor['role'] not in _ROLES:
            raise WorkflowError('INVALID_TOKEN', 401)
        return actor

    def _active(self, conn: sqlite3.Connection) -> dict[str, Any]:
        from app.core.policy import get_active
        try:
            return get_active(conn, self.key)
        except Exception as exc:
            raise WorkflowError('POLICY_UNAVAILABLE', 503) from exc

    def _receipt(self, conn: sqlite3.Connection, row: sqlite3.Row, event: str, *, actor: sqlite3.Row | None = None,
                 note_hash: str | None = None, classifier_mode: str | None = None) -> dict[str, Any]:
        if event not in ('SUBMISSION', 'INSPECTION'):
            # A later approval may follow a restart with a different active engine.
            inspection = conn.execute(
                "SELECT canonical_body FROM audit_ledger WHERE request_id=? AND event_type='INSPECTION'",
                (row['id'],)).fetchone()
            if inspection:
                classifier_mode = json.loads(inspection['canonical_body']).get('classifier_mode')
        return audit.append_receipt(
            conn, self.key, event_type=event, actor_id=actor['id'] if actor else None,
            actor_role=actor['role'] if actor else 'SYSTEM', request_id=row['id'],
            policy_id=row['policy_id'], policy_hash=row['policy_hash'], decision=row['decision'],
            reason_codes=json.loads(row['reasons_json']), redactions=json.loads(row['redactions_json']),
            payload_hash=row['payload_hash'], output_hash=row['output_hash'],
            cloud_called=bool(row['cloud_attempted']), provider_response_received=bool(row['provider_response_received']),
            latency_breakdown_ms=json.loads(row['latency_json']), review_note_hash=note_hash,
            state=row['state'], timestamp_ns=self.now_ms() * 1_000_000, classifier_mode=classifier_mode,
        )

    @staticmethod
    def _row(conn: sqlite3.Connection, request_id: str) -> sqlite3.Row:
        row = conn.execute('SELECT * FROM requests WHERE id=?', (request_id,)).fetchone()
        if row is None:
            raise WorkflowError('REQUEST_NOT_FOUND', 404)
        return row

    @staticmethod
    def _view(conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
        receipt = conn.execute('SELECT canonical_body,receipt_hash,ed25519_signature FROM audit_ledger WHERE request_id=? ORDER BY seq DESC LIMIT 1', (row['id'],)).fetchone()
        signed = {**json.loads(receipt['canonical_body']), 'receipt_hash': receipt['receipt_hash'],
                  'ed25519_signature': receipt['ed25519_signature']} if receipt else None
        latency = {name: None for name in audit.LATENCY_FIELDS}
        latency.update(json.loads(row['latency_json']))
        return {'request_id': row['id'], 'submitter_id': row['submitter_id'], 'policy_id': row['policy_id'],
                'policy_hash': row['policy_hash'], 'state': row['state'], 'decision': row['decision'],
                'reason_codes': json.loads(row['reasons_json']), 'sanitized_payload': row['sanitized_payload'],
                'spans': json.loads(row['spans_json']), 'redactions': json.loads(row['redactions_json']),
                'local_risk': row['local_risk'], 'approval_required': row['state'] == 'PENDING_APPROVAL',
                'expires_at_ms': row['expires_at_ms'], 'reviewer_id': row['reviewer_id'],
                'review_note': row['review_note'], 'reviewed_at_ms': row['reviewed_at_ms'],
                'cloud_attempted': bool(row['cloud_attempted']), 'provider_response_received': bool(row['provider_response_received']),
                'proposal': json.loads(row['proposal_json']) if row['proposal_json'] else None,
                'latency': latency, 'receipt': signed, 'created_at_ms': row['created_at_ms'], 'updated_at_ms': row['updated_at_ms']}

    def _expire_in_transaction(self, conn: sqlite3.Connection) -> None:
        rows = conn.execute("SELECT * FROM requests WHERE state='PENDING_APPROVAL' AND expires_at_ms <= ? ORDER BY id", (self.now_ms(),)).fetchall()
        for row in rows:
            conn.execute("UPDATE requests SET state='EXPIRED',reasons_json=?,updated_at_ms=? WHERE id=? AND state='PENDING_APPROVAL'",
                         (canonical_json(['approval_expired']), self.now_ms(), row['id']))
            self._receipt(conn, self._row(conn, row['id']), 'EXPIRATION')

    def expire(self) -> None:
        with db.transaction(self.path) as conn:
            self._integrity(conn)
            self._expire_in_transaction(conn)

    def get_request(self, actor_id: str, request_id: str) -> dict[str, Any]:
        request_id = _canonical_uuid(request_id)
        self.expire()
        conn = db.connect(self.path)
        try:
            actor = self._actor(conn, actor_id)
            row = self._row(conn, request_id)
            if actor['role'] == 'EMPLOYEE' and row['submitter_id'] != actor['id']:
                raise WorkflowError('REQUEST_NOT_FOUND', 404)
            return self._view(conn, row)
        finally:
            conn.close()

    def pending(self, actor_id: str, offset: int = 0, limit: int = 25) -> dict[str, Any]:
        if offset < 0 or not 1 <= limit <= 100:
            raise WorkflowError('VALIDATION_ERROR', 422)
        self.expire()
        conn = db.connect(self.path)
        try:
            actor = self._actor(conn, actor_id)
            if actor['role'] != 'APPROVER':
                raise WorkflowError('FORBIDDEN', 403)
            total = conn.execute("SELECT COUNT(*) FROM requests WHERE state='PENDING_APPROVAL'").fetchone()[0]
            rows = conn.execute("SELECT * FROM requests WHERE state='PENDING_APPROVAL' ORDER BY created_at_ms,id LIMIT ? OFFSET ?", (limit, offset)).fetchall()
            return {'items': [self._view(conn, row) for row in rows], 'total': total, 'offset': offset, 'limit': limit}
        finally:
            conn.close()

    def require_auditor(self, actor_id: str) -> None:
        """Shared server-side role check for auditor-only operations."""
        conn = db.connect(self.path)
        try:
            if self._actor(conn, actor_id)['role'] != 'AUDITOR':
                raise WorkflowError('FORBIDDEN', 403)
        finally:
            conn.close()

    def inspect(self, actor_id: str, text: str, idempotency_key: str) -> tuple[dict[str, Any], bool]:
        _canonical_uuid(idempotency_key)
        if not isinstance(text, str) or not text or not text.strip() or '\0' in text or len(text) > 8000:
            raise WorkflowError('VALIDATION_ERROR', 422)
        try:
            encoded = text.encode('utf-8')
        except UnicodeEncodeError:
            raise WorkflowError('VALIDATION_ERROR', 422) from None
        if len(encoded) > 32000:
            raise WorkflowError('VALIDATION_ERROR', 422)
        fingerprint = hmac.new(self.fingerprint_key, b'KAVACH-INPUT-v1\0' + encoded, hashlib.sha256).hexdigest()
        with db.transaction(self.path) as conn:
            self._integrity(conn)
            actor = self._actor(conn, actor_id)
            self._expire_in_transaction(conn)
            existing = conn.execute('SELECT * FROM requests WHERE submitter_id=? AND idempotency_key=?', (actor['id'], idempotency_key)).fetchone()
            if existing:
                if not hmac.compare_digest(existing['input_fingerprint'], fingerprint):
                    raise WorkflowError('IDEMPOTENCY_CONFLICT', 409)
                return self._view(conn, existing), True
            if conn.execute('SELECT COUNT(*) FROM requests').fetchone()[0] >= 10000:
                raise WorkflowError('CAPACITY_REACHED', 503)
            policy = self._active(conn)
            now = self.now_ms()
            request_id = str(uuid4())
            conn.execute("INSERT INTO requests (id,submitter_id,idempotency_key,input_fingerprint,policy_id,policy_hash,state,created_at_ms,updated_at_ms) VALUES (?,?,?,?,?,?,'SUBMITTED',?,?)",
                         (request_id, actor['id'], idempotency_key, fingerprint, policy['id'], policy['policy_hash'], now, now))
            self._receipt(conn, self._row(conn, request_id), 'SUBMISSION', actor=actor)
            lease = self._lease(request_id)
            lease.claim(conn)

        with lease.heartbeat():
            return self._inspect_submitted(lease, actor_id, text, policy)

    def _inspect_submitted(self, lease, actor_id, text, policy):
        request_id = lease.item_id
        started = time.monotonic_ns()
        timings: dict[str, int | None] = {name: None for name in audit.LATENCY_FIELDS}
        state, decision, reasons, payload, spans, redactions, risk = 'INTERNAL_ERROR', 'BLOCK', ['inspection_error'], None, [], {}, None
        busy = False
        classifier_mode = 'not-run'
        try:
            stage = time.monotonic_ns()
            document = policy['document']
            deny = injection.detect_injection(text, custom_keywords=document['custom_deny_keywords'], sensitive_detector=dlp.contains_sensitive)
            found = dlp.inspect(text, enabled_categories=set(document['enabled_categories']),
                                threshold=document['max_entropy_threshold'], strict_numeric=document['strict_numeric'])
            timings['preprocess_ms'] = _ms(stage)
            spans, redactions = found.spans, found.redactions
            if deny or found.blocked:
                state, decision, reasons = 'BLOCKED_PRECHECK', 'BLOCK', sorted(set(deny + found.reasons))
            elif len(text) > document['max_payload_length']:
                state, decision, reasons = 'BLOCKED_POLICY', 'BLOCK', ['payload_limit_exceeded']
            else:
                payload = found.sanitized_payload
                try:
                    assessment = _assess(self.classifier, payload)
                    risk, classifier_mode = assessment.risk, assessment.mode
                    timings['ollama_ms'] = assessment.ollama_ms
                except ClassificationBusy:
                    busy = True
                    state, decision, reasons, payload = 'INTERNAL_ERROR', 'BLOCK', ['busy'], None
                else:
                    stage = time.monotonic_ns()
                    if risk != 'safe':
                        state, decision, reasons, payload = 'BLOCKED_LOCAL_AI', 'BLOCK', ['local_ai_' + risk], None
                    elif not document['allow_cloud_egress']:
                        state, decision, reasons = 'BLOCKED_POLICY', 'BLOCK', ['cloud_egress_disabled']
                    else:
                        state, decision, reasons = 'PENDING_APPROVAL', 'REDACT' if redactions else 'ALLOW', []
                    timings['policy_ms'] = _ms(stage)
        except Exception:
            state, decision, reasons, payload = 'INTERNAL_ERROR', 'BLOCK', ['inspection_error'], None
        timings['total_inspection_ms'] = _ms(started)
        with db.transaction(self.path) as conn:
            self._integrity(conn)
            actor = self._actor(conn, actor_id)
            now = self.now_ms()
            result = conn.execute("UPDATE requests SET state=?,decision=?,sanitized_payload=?,payload_hash=?,spans_json=?,redactions_json=?,reasons_json=?,local_risk=?,latency_json=?,expires_at_ms=?,updated_at_ms=? WHERE id=? AND state='SUBMITTED'",
                (state, decision, payload, canonical_hash(payload) if payload is not None else None,
                 canonical_json(spans), canonical_json(redactions), canonical_json(reasons), risk,
                 canonical_json(timings), now + self.ttl_ms if state == 'PENDING_APPROVAL' else None, now, request_id))
            if result.rowcount != 1:
                raise WorkflowError('INVALID_STATE', 409)
            row = self._row(conn, request_id)
            self._receipt(conn, row, 'INSPECTION', actor=actor, classifier_mode=classifier_mode)
            lease.release(conn)
            view = self._view(conn, row)
        if state == 'INTERNAL_ERROR':
            raise WorkflowError('BUSY' if busy else 'INTERNAL_ERROR', 503)
        return view, False

    def _bound_receipt(self, conn: sqlite3.Connection, row: sqlite3.Row, event: str) -> bool:
        entries = {}
        for kind in ('SUBMISSION', 'INSPECTION', event):
            entry = conn.execute('SELECT canonical_body FROM audit_ledger WHERE request_id=? AND event_type=? ORDER BY seq DESC LIMIT 1', (row['id'], kind)).fetchone()
            if not entry:
                return False
            entries[kind] = json.loads(entry['canonical_body'])
        submission, inspection, body = entries['SUBMISSION'], entries['INSPECTION'], entries[event]
        if not (submission['actor_id'] == row['submitter_id']
                and submission['state'] == 'SUBMITTED' and submission['decision'] is None
                and submission['policy_id'] == row['policy_id'] and submission['policy_hash'] == row['policy_hash']
                and inspection['actor_id'] == submission['actor_id']
                and inspection['actor_role'] == submission['actor_role']
                and inspection['state'] == 'PENDING_APPROVAL' and inspection['decision'] == row['decision']
                and inspection['policy_id'] == row['policy_id'] and inspection['policy_hash'] == row['policy_hash']
                and inspection['payload_hash'] == row['payload_hash']
                and inspection['redactions'] == json.loads(row['redactions_json'])
                and inspection['reason_codes'] == json.loads(row['reasons_json'])
                and not inspection['cloud_called'] and not inspection['provider_response_received']):
            return False
        return (body['policy_id'] == row['policy_id'] and body['policy_hash'] == row['policy_hash']
                and body['payload_hash'] == row['payload_hash']
                and (event != 'APPROVAL' or (body['actor_id'] == row['reviewer_id']
                    and row['reviewer_id'] != row['submitter_id']
                    and body['actor_role'] == 'APPROVER' and body['state'] == 'APPROVED_ROUTING'
                    and body['decision'] == row['decision'] and not body['cloud_called']
                    and not body['provider_response_received'] and row['review_note'] is not None
                    and body['review_note_hash'] == canonical_hash(row['review_note']))))

    def decide(self, actor_id: str, request_id: str, approve: bool, note: str) -> dict[str, Any]:
        request_id = _canonical_uuid(request_id)
        if type(approve) is not bool or not isinstance(note, str) or not 10 <= len(note.strip()) <= 300:
            raise WorkflowError('VALIDATION_ERROR', 422)
        note = note.strip()
        expired = False
        with _bounded_egress():
            with db.transaction(self.path) as conn:
                self._integrity(conn)
                actor = self._actor(conn, actor_id)
                if actor['role'] != 'APPROVER':
                    raise WorkflowError('FORBIDDEN', 403)
                row = self._row(conn, request_id)
                from app.core.policy import get_policy
                try:
                    document = get_policy(conn, self.key, row['policy_id'])['document']
                except Exception as exc:
                    raise WorkflowError('POLICY_UNAVAILABLE', 503) from exc
                checked = dlp.inspect(note, threshold=document['max_entropy_threshold'],
                                      strict_numeric=document['strict_numeric'])
                if checked.blocked or checked.redactions or injection.detect_injection(
                        note, custom_keywords=document['custom_deny_keywords'], sensitive_detector=dlp.contains_sensitive):
                    raise WorkflowError('VALIDATION_ERROR', 422)
                if row['submitter_id'] == actor['id']:
                    raise WorkflowError('SELF_APPROVAL', 403)
                if row['state'] == 'PENDING_APPROVAL' and self.now_ms() >= row['expires_at_ms']:
                    self._expire_in_transaction(conn)
                    expired = True
                elif row['state'] != 'PENDING_APPROVAL':
                    raise WorkflowError('INVALID_STATE', 409)
                else:
                    if approve and self._active(conn)['policy_hash'] != row['policy_hash']:
                        raise WorkflowError('POLICY_CHANGED', 409)
                    if not row['sanitized_payload'] or canonical_hash(row['sanitized_payload']) != row['payload_hash'] or not self._bound_receipt(conn, row, 'INSPECTION'):
                        raise WorkflowError('AUDIT_INTEGRITY_FAILURE', 503)
                    now = self.now_ms()
                    state = 'APPROVED_ROUTING' if approve else 'REJECTED_BY_HUMAN'
                    changed = conn.execute("UPDATE requests SET state=?,reviewer_id=?,review_note=?,reviewed_at_ms=?,updated_at_ms=? WHERE id=? AND state='PENDING_APPROVAL'",
                                           (state, actor['id'], note, now, now, request_id))
                    if changed.rowcount != 1:
                        raise WorkflowError('INVALID_STATE', 409)
                    row = self._row(conn, request_id)
                    self._receipt(conn, row, 'APPROVAL' if approve else 'REJECTION', actor=actor, note_hash=canonical_hash(note))
                    if not approve:
                        return self._view(conn, row)
                    self._lease(request_id).claim(conn)
            if expired:
                raise WorkflowError('EXPIRED', 409)
            with self._lease(request_id).heartbeat():
                return self._route(request_id)

    def _route(self, request_id: str) -> dict[str, Any]:
        """Called under the shared policy/egress lock after committed approval."""
        lease = self._lease(request_id)
        with db.transaction(self.path) as conn:
            self._integrity(conn)
            row = self._row(conn, request_id)
            policy = self._active(conn)
            document = policy['document']
            inventory = [span['token'] for span in json.loads(row['spans_json'])]
            payload = row['sanitized_payload']
            if (row['state'] != 'APPROVED_ROUTING' or row['cloud_attempted'] or not row['reviewer_id']
                    or not self._bound_receipt(conn, row, 'APPROVAL') or not self._bound_receipt(conn, row, 'INSPECTION')
                    or policy['policy_hash'] != row['policy_hash'] or not document['allow_cloud_egress']
                    or payload is None or canonical_hash(payload) != row['payload_hash']
                    or not dlp.residual_scan(payload, inventory, threshold=document['max_entropy_threshold'], strict_numeric=document['strict_numeric'])
                    or injection.detect_injection(payload, custom_keywords=document['custom_deny_keywords'], sensitive_detector=dlp.contains_sensitive)):
                raise WorkflowError('EGRESS_GATE_REJECTED', 503)
            try:
                configured = self.cloud is not None and self.cloud_ready is not None and self.cloud_ready() is True
            except Exception:
                configured = False
            if not configured:
                conn.execute("UPDATE requests SET state='CLOUD_ERROR',reasons_json=?,updated_at_ms=? WHERE id=?", (canonical_json(['provider_not_configured']), self.now_ms(), request_id))
                row = self._row(conn, request_id)
                self._receipt(conn, row, 'CLOUD_EXECUTION')
                lease.release(conn)
                return self._view(conn, row)
            if not lease.renew(conn):
                raise WorkflowError('INVALID_STATE', 409)
            changed = conn.execute("UPDATE requests SET cloud_attempted=1,updated_at_ms=? WHERE id=? AND state='APPROVED_ROUTING' AND cloud_attempted=0", (self.now_ms(), request_id))
            if changed.rowcount != 1:
                raise WorkflowError('INVALID_STATE', 409)
            self._receipt(conn, self._row(conn, request_id), 'CLOUD_INTENT')

        started = time.monotonic_ns()
        received = False
        proposal = None
        guard_ms = None
        state, reasons = 'CLOUD_ERROR', ['provider_error']
        try:
            value = self.cloud(payload)
            received = True
            cloud_ms = _ms(started)
            guard_started = time.monotonic_ns()
            try:
                proposal = _proposal(value, inventory, document)
                state, reasons = 'COMPLETED', []
            except Exception:
                state, reasons = 'BLOCKED_OUTPUT_GUARDRAIL', ['output_guardrail_rejected']
            guard_ms = _ms(guard_started)
        except GeminiOutputError:
            received = True
            cloud_ms = _ms(started)
            state, reasons = 'BLOCKED_OUTPUT_GUARDRAIL', ['output_guardrail_rejected']
        except Exception as exc:
            received = getattr(exc, 'response_received', False) is True
            cloud_ms = _ms(started)
        with db.transaction(self.path) as conn:
            self._integrity(conn)
            row = self._row(conn, request_id)
            timings = json.loads(row['latency_json'])
            timings['cloud_ms'] = cloud_ms
            timings['output_guard_ms'] = guard_ms
            changed = conn.execute("UPDATE requests SET state=?,reasons_json=?,provider_response_received=?,proposal_json=?,output_hash=?,latency_json=?,updated_at_ms=? WHERE id=? AND state='APPROVED_ROUTING' AND cloud_attempted=1",
                (state, canonical_json(reasons), int(received), canonical_json(proposal) if proposal is not None else None,
                 canonical_hash(proposal) if proposal is not None else None, canonical_json(timings), self.now_ms(), request_id))
            if changed.rowcount != 1:
                raise WorkflowError('INVALID_STATE', 409)
            row = self._row(conn, request_id)
            self._receipt(conn, row, 'CLOUD_EXECUTION')
            lease.release(conn)
            return self._view(conn, row)

    def recover(self) -> None:
        """Mark interrupted work explicitly; never dispatch a recovered request."""
        with db.transaction(self.path) as conn:
            rows = conn.execute("""SELECT r.* FROM requests r LEFT JOIN workflow_leases l
                ON l.kind='gateway' AND l.item_id=r.id
                WHERE r.state IN ('SUBMITTED','APPROVED_ROUTING')
                AND (l.lease_expires_at_ms IS NULL OR l.lease_expires_at_ms<=?)
                ORDER BY r.id""", (self.now_ms(),)).fetchall()
            if not rows:
                return
            self._integrity(conn)
            for row in rows:
                state = 'INTERNAL_ERROR' if row['state'] == 'SUBMITTED' else 'CLOUD_ERROR'
                reason = 'inspection_interrupted' if row['state'] == 'SUBMITTED' else 'routing_outcome_unknown'
                conn.execute('UPDATE requests SET state=?,decision=COALESCE(decision,?),reasons_json=?,updated_at_ms=? WHERE id=?',
                             (state, 'BLOCK', canonical_json([reason]), self.now_ms(), row['id']))
                self._receipt(conn, self._row(conn, row['id']), 'RECOVERY')
                conn.execute("DELETE FROM workflow_leases WHERE kind='gateway' AND item_id=?", (row['id'],))
