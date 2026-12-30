"""Transactional, signed, hash-linked audit receipts.

Callers own the business transaction; appending never commits independently.
Independent retention of a signed checkpoint is required to detect truncation.
"""
from __future__ import annotations

from functools import lru_cache
import hashlib
import json
import re
import sqlite3
import time
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from app.core.canonical import canonical_hash, canonical_receipt
from app.core.crypto import (CHECKPOINT_DOMAIN, KID, RECEIPT_DOMAIN, VerificationKeys, b64url,
                             jwks, key_id, parse_jwks, public_bytes, sign_hash, signing_kid,
                             unb64url, verify_hash)

GENESIS = '0' * 64
LATENCY_FIELDS = ('preprocess_ms', 'ollama_ms', 'policy_ms', 'total_inspection_ms', 'cloud_ms', 'output_guard_ms')
BODY_FIELDS = {'seq', 'request_id', 'event_type', 'actor_id', 'actor_role', 'policy_id', 'policy_hash', 'decision', 'reason_codes', 'redactions', 'payload_hash', 'output_hash', 'cloud_called', 'provider_response_received', 'latency_breakdown_ms', 'timestamp_ns', 'previous_hash', 'key_id', 'review_note_hash', 'state'}
HASH_RE = re.compile(r'^[a-f0-9]{64}$')
EVENTS = {'SUBMISSION', 'INSPECTION', 'APPROVAL', 'REJECTION', 'EXPIRATION', 'CLOUD_INTENT', 'CLOUD_EXECUTION', 'RECOVERY', 'POLICY_UPDATE', 'POLICY_ACTIVATION', 'DEMO_ROLE_SWITCH', 'BENCHMARK_COMPLETION','PAYMENT_ISSUE','PAYMENT_VERIFY','PAYMENT_REVIEW'}
STATES = {'SUBMITTED', 'BLOCKED_PRECHECK', 'BLOCKED_LOCAL_AI', 'BLOCKED_POLICY', 'PENDING_APPROVAL', 'REJECTED_BY_HUMAN', 'EXPIRED', 'APPROVED_ROUTING', 'COMPLETED', 'BLOCKED_OUTPUT_GUARDRAIL', 'CLOUD_ERROR', 'INTERNAL_ERROR'}
CATEGORIES = {'AADHAAR', 'ACCOUNT', 'AWS_KEY', 'CARD', 'EMAIL', 'ENTROPY_SECRET', 'GITHUB_PAT', 'GOOGLE_KEY', 'IBAN', 'JWT', 'LABELED_SECRET', 'PAN', 'PHONE_IN', 'PRIVATE_KEY', 'SSN', 'UPI'}


MAX_ENTRIES = 100_000


class AuditCapacityReached(RuntimeError):
    '''Refuse the whole business transaction when the ledger is full.'''


def _validate_body(body: dict[str, Any]) -> None:
    if not isinstance(body, dict) or set(body) - {'classifier_mode', 'kid', 'tenant_id'} != BODY_FIELDS:
        raise ValueError('receipt fields')
    if 'kid' in body and (not isinstance(body['kid'], str) or not KID.fullmatch(body['kid'])):
        raise ValueError('receipt kid')
    if 'tenant_id' in body and (not isinstance(body['tenant_id'], str)
                                or not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', body['tenant_id'])):
        raise ValueError('receipt tenant')
    if 'classifier_mode' in body and body['classifier_mode'] not in {'deterministic-edge','ollama','hybrid','injected','not-run'}:
        raise ValueError('receipt classifier')
    if type(body['seq']) is not int or body['seq'] < 1 or body['event_type'] not in EVENTS:
        raise ValueError('receipt sequence or event')
    if body['actor_role'] not in {'EMPLOYEE', 'APPROVER', 'AUDITOR', 'SYSTEM'}:
        raise ValueError('receipt actor role')
    decisions = ({None, 'ALLOW', 'STEP_UP_HOLD', 'HARD_BLOCK'} if body['event_type'].startswith('PAYMENT_')
                 else {None, 'ALLOW', 'REDACT', 'BLOCK'})
    if body['decision'] not in decisions or body['state'] not in STATES | {None}:
        raise ValueError('receipt state')
    for name in ('request_id', 'actor_id', 'policy_id'):
        value = body[name]
        if value is not None:
            import uuid
            if not isinstance(value, str) or str(uuid.UUID(value)) != value:
                raise ValueError('receipt identifier')
    for name in ('policy_hash', 'payload_hash', 'output_hash', 'review_note_hash'):
        if body[name] is not None and (not isinstance(body[name], str) or not HASH_RE.fullmatch(body[name])):
            raise ValueError('receipt hash')
    for name in ('previous_hash', 'key_id'):
        if not isinstance(body[name], str) or not HASH_RE.fullmatch(body[name]):
            raise ValueError('receipt link')
    if any(type(body[name]) is not bool for name in ('cloud_called', 'provider_response_received')):
        raise ValueError('receipt boolean')
    reasons = body['reason_codes']
    if not isinstance(reasons, list) or any(not isinstance(v, str) or not re.fullmatch(r'[a-z][a-z0-9_]{0,79}', v) for v in reasons) or reasons != sorted(set(reasons)):
        raise ValueError('receipt reasons')
    redactions = body['redactions']
    if not isinstance(redactions, dict) or any(k not in CATEGORIES or type(v) is not int or v < 1 for k, v in redactions.items()):
        raise ValueError('receipt redactions')
    timings = body['latency_breakdown_ms']
    if not isinstance(timings, dict) or set(timings) != set(LATENCY_FIELDS) or any(v is not None and (type(v) is not int or v < 0) for v in timings.values()):
        raise ValueError('receipt timings')
    if not isinstance(body['timestamp_ns'], str) or not re.fullmatch(r'[0-9]{1,20}', body['timestamp_ns']):
        raise ValueError('receipt timestamp')
    canonical_receipt(body)


def append_receipt(conn: sqlite3.Connection, private_key: Ed25519PrivateKey, *, event_type: str, actor_role: str = 'SYSTEM', request_id: str | None = None, actor_id: str | None = None, policy_id: str | None = None, policy_hash: str | None = None, decision: str | None = None, reason_codes: list[str] | None = None, redactions: dict[str, int] | None = None, payload_hash: str | None = None, output_hash: str | None = None, cloud_called: bool = False, provider_response_received: bool = False, latency_breakdown_ms: dict[str, int | None] | None = None, review_note_hash: str | None = None, state: str | None = None, timestamp_ns: int | None = None, classifier_mode: str | None = None, tenant_id: str | None = None) -> dict[str, Any]:
    if not conn.in_transaction:
        raise RuntimeError('audit append requires caller transaction')
    active = conn.execute('SELECT key_id FROM settings WHERE singleton=1').fetchone()
    if active and active[0] != key_id(private_key.public_key()):
        raise RuntimeError('inactive signing key')
    last = conn.execute('SELECT seq,receipt_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1').fetchone()
    if last and last['seq'] >= MAX_ENTRIES:
        raise AuditCapacityReached('audit capacity reached')
    timings = {name: None for name in LATENCY_FIELDS}
    if latency_breakdown_ms is not None:
        if not set(latency_breakdown_ms).issubset(timings):
            raise ValueError('unknown latency field')
        timings.update(latency_breakdown_ms)
    body = {'seq': last['seq'] + 1 if last else 1, 'request_id': request_id, 'event_type': event_type, 'actor_id': actor_id, 'actor_role': actor_role, 'policy_id': policy_id, 'policy_hash': policy_hash, 'decision': decision, 'reason_codes': sorted(set(reason_codes or [])), 'redactions': redactions or {}, 'payload_hash': payload_hash, 'output_hash': output_hash, 'cloud_called': cloud_called, 'provider_response_received': provider_response_received, 'latency_breakdown_ms': timings, 'timestamp_ns': str(time.time_ns() if timestamp_ns is None else timestamp_ns), 'previous_hash': last['receipt_hash'] if last else GENESIS, 'key_id': key_id(private_key.public_key()), 'review_note_hash': review_note_hash, 'state': state}
    body['kid'] = signing_kid(private_key)
    if tenant_id is not None:
        body['tenant_id'] = tenant_id
    if classifier_mode is not None:
        body['classifier_mode'] = classifier_mode
    _validate_body(body)
    encoded = canonical_receipt(body)
    digest = hashlib.sha256(encoded.encode('utf-8')).hexdigest()
    signature = sign_hash(private_key, RECEIPT_DOMAIN, digest)
    conn.execute('INSERT INTO audit_ledger(seq,request_id,event_type,actor_id,policy_id,timestamp_ns,canonical_body,previous_hash,receipt_hash,ed25519_signature,key_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)', (body['seq'], request_id, event_type, actor_id, policy_id, body['timestamp_ns'], encoded, body['previous_hash'], digest, signature, body['key_id']))
    return {**body, 'receipt_hash': digest, 'ed25519_signature': signature}


def _json_unique(value: str) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in items:
            if key in result:
                raise ValueError('duplicate JSON key')
            result[key] = item
        return result
    return json.loads(value, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid number')))


def _result(valid: bool, verified: int, total: int, head: str, seq: int | None = None, findings: list[str] | None = None) -> dict[str, Any]:
    findings = findings or []
    return {'valid': valid, 'verified_entries': verified, 'total_entries': total, 'head_hash': head, 'first_broken_seq': seq, 'failure_type': findings[0] if findings else None, 'findings': findings}


_INDEXED_FIELDS = ('seq', 'request_id', 'event_type', 'actor_id', 'policy_id', 'timestamp_ns', 'previous_hash', 'key_id')


@lru_cache(maxsize=4096)
def _verified_body(public_raw: bytes, encoded: str, recorded_hash: str, signature: str):
    """Memoize only exact immutable signed inputs. Always recheck order, links and SQL metadata."""
    key = Ed25519PublicKey.from_public_bytes(public_raw)
    body = _json_unique(encoded)
    _validate_body(body)
    canonical = canonical_receipt(body)
    digest = hashlib.sha256(canonical.encode('utf-8')).hexdigest()
    flags = []
    if encoded != canonical or digest != recorded_hash:
        flags.append('HASH_MISMATCH')
    if (not verify_hash(key, RECEIPT_DOMAIN, digest, signature)
            or (digest != recorded_hash and not verify_hash(key, RECEIPT_DOMAIN, recorded_hash, signature))):
        flags.append('INVALID_SIGNATURE')
    return tuple(body[name] for name in _INDEXED_FIELDS), body['previous_hash'], tuple(flags), body.get('kid')


def _verify_rows(rows: list[Any], public_key: Ed25519PublicKey, *, indexed: bool) -> dict[str, Any]:
    head = GENESIS
    raw = public_bytes(public_key)
    if isinstance(public_key, VerificationKeys):
        trusted = {digest: (name, public_bytes(public_key.keys[name]))
                   for digest, name in public_key.by_fingerprint.items()}
    else:
        trusted_id = key_id(public_key)
        trusted = {trusted_id: (trusted_id, raw)}
    order = ('SEQUENCE_GAP', 'HASH_MISMATCH', 'PREV_LINK_BROKEN', 'INVALID_SIGNATURE', 'METADATA_MISMATCH')
    for index, row in enumerate(rows, 1):
        try:
            digest = row['key_id'] if indexed else _json_unique(row['canonical_body'])['key_id']
            expected_kid, verify_raw = trusted.get(digest, (None, raw))
            metadata, previous, findings, kid = _verified_body(
                verify_raw, row['canonical_body'], row['receipt_hash'], row['ed25519_signature'])
        except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
            return _result(False, index - 1, len(rows), head, index, ['MALFORMED_RECEIPT'])
        flags = set(findings)
        if metadata[0] != index or (indexed and row['seq'] != index):
            flags.add('SEQUENCE_GAP')
        if previous != head:
            flags.add('PREV_LINK_BROKEN')
        if (expected_kid is None or (kid is not None and kid != expected_kid)
                or (indexed and tuple(row[name] for name in _INDEXED_FIELDS) != metadata)):
            flags.add('METADATA_MISMATCH')
        if flags:
            return _result(False, index - 1, len(rows), head, index, [v for v in order if v in flags])
        head = row['receipt_hash']
    return _result(True, len(rows), len(rows), head)


def verify_ledger(conn: sqlite3.Connection, public_key: Ed25519PublicKey, checkpoint: dict[str, Any] | None = None) -> dict[str, Any]:
    started = not conn.in_transaction
    if started:
        conn.execute('BEGIN')
    try:
        rows = conn.execute('SELECT * FROM audit_ledger ORDER BY seq').fetchall()
        result = _verify_rows(rows, public_key, indexed=True)
        if result['valid'] and checkpoint is not None:
            ledger = conn.execute('SELECT ledger_id FROM settings WHERE singleton=1').fetchone()
            if not ledger or not _matches_checkpoint(rows, public_key, ledger['ledger_id'], checkpoint):
                return _result(False, result['verified_entries'], len(rows), result['head_hash'], None, ['CHECKPOINT_MISMATCH'])
        return result
    finally:
        if started:
            conn.rollback()


def _matches_checkpoint(rows: list[Any], public_key: Ed25519PublicKey, ledger_id: str, checkpoint: dict[str, Any]) -> bool:
    try:
        manifest = checkpoint['manifest']
        fields = {'schema_version', 'key_id', 'ledger_id', 'entry_count', 'head_hash', 'exported_at_ns'}
        if manifest['schema_version'] == 2:
            fields.update({'kid', 'jwks'})
        if set(manifest) != fields or manifest['schema_version'] not in (1, 2):
            return False
        if isinstance(public_key, VerificationKeys):
            name = public_key.by_fingerprint[manifest['key_id']]
            if manifest.get('kid', name) != name:
                return False
            public_key = public_key.keys[name]
        count = manifest['entry_count']
        if type(count) is not int or count < 0 or count > len(rows) or manifest['key_id'] != key_id(public_key) or manifest['ledger_id'] != ledger_id:
            return False
        if manifest['head_hash'] != (rows[count - 1]['receipt_hash'] if count else GENESIS):
            return False
        if not isinstance(manifest['exported_at_ns'], str) or not re.fullmatch(r'[0-9]{1,20}', manifest['exported_at_ns']):
            return False
        return verify_hash(public_key, CHECKPOINT_DOMAIN, canonical_hash(manifest), checkpoint['manifest_signature'])
    except (KeyError, TypeError, ValueError):
        return False


def export_bundle(conn: sqlite3.Connection, private_key: Ed25519PrivateKey, ledger_id: str) -> dict[str, Any]:
    started = not conn.in_transaction
    if started:
        conn.execute('BEGIN')
    try:
        recorded = conn.execute('SELECT ledger_id,key_id FROM settings WHERE singleton=1').fetchone()
        if not recorded or recorded['ledger_id'] != ledger_id or recorded['key_id'] != key_id(private_key.public_key()):
            raise ValueError('ledger identity mismatch')
        verified = verify_ledger(conn, private_key.public_key())
        if not verified['valid']:
            raise ValueError('audit integrity failure')
        rows = conn.execute('SELECT canonical_body,receipt_hash,ed25519_signature FROM audit_ledger ORDER BY seq').fetchall()
        manifest = {'schema_version': 1, 'key_id': key_id(private_key.public_key()), 'ledger_id': ledger_id, 'entry_count': len(rows), 'head_hash': verified['head_hash'], 'exported_at_ns': str(time.time_ns())}
        key_set = jwks(private_key)
        kid = signing_kid(private_key)
        if len(key_set['keys']) > 1 or kid != manifest['key_id']:
            # Bind historical verification keys to the externally pinned active signer.
            manifest.update(schema_version=2, kid=kid, jwks=key_set)
        return {'public_key': {'algorithm': 'Ed25519', 'key_id': manifest['key_id'], 'public_key_b64url': b64url(public_bytes(private_key.public_key())), 'ledger_id': ledger_id}, 'manifest': manifest, 'manifest_signature': sign_hash(private_key, CHECKPOINT_DOMAIN, canonical_hash(manifest)), 'entries': [dict(row) for row in rows]}
    finally:
        if started:
            conn.rollback()


def verify_bundle(bundle: dict[str, Any], trusted_key_id: str, checkpoint: dict[str, Any] | None = None) -> dict[str, Any]:
    """Verify an export against a separately trusted key fingerprint and anchor."""
    try:
        pub = bundle['public_key']
        if set(pub) != {'algorithm', 'key_id', 'public_key_b64url', 'ledger_id'} or pub['algorithm'] != 'Ed25519':
            raise ValueError('invalid public key')
        key = Ed25519PublicKey.from_public_bytes(unb64url(pub['public_key_b64url']))
        if key_id(key) != trusted_key_id or pub['key_id'] != trusted_key_id:
            raise ValueError('untrusted public key')
        rows = bundle['entries']
        if not isinstance(rows, list) or any(not isinstance(row, dict) or set(row) != {'canonical_body', 'receipt_hash', 'ed25519_signature'} for row in rows):
            raise ValueError('invalid entries')
        manifest = bundle['manifest']
        if manifest['schema_version'] == 2:
            if not _matches_checkpoint(rows, key, pub['ledger_id'], bundle):
                raise ValueError('untrusted key set')
            key = VerificationKeys(manifest['kid'], parse_jwks(manifest['jwks']))
            if key_id(key) != trusted_key_id:
                raise ValueError('untrusted active signer')
        result = _verify_rows(rows, key, indexed=False)
        if not result['valid']:
            return result
        if not _matches_checkpoint(rows, key, pub['ledger_id'], bundle) or bundle['manifest']['entry_count'] != len(rows):
            return _result(False, len(rows), len(rows), result['head_hash'], None, ['CHECKPOINT_MISMATCH'])
        if checkpoint is not None and not _matches_checkpoint(rows, key, pub['ledger_id'], checkpoint):
            return _result(False, len(rows), len(rows), result['head_hash'], None, ['CHECKPOINT_MISMATCH'])
        return result
    except (ValueError, TypeError, KeyError, RecursionError):
        return _result(False, 0, 0, GENESIS, None, ['CHECKPOINT_MISMATCH'])
