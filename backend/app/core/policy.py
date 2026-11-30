"""Immutable, versioned policy profiles and audited activation."""
from __future__ import annotations

import json
import math
import sqlite3
import time
import unicodedata
from contextlib import contextmanager
from decimal import Decimal
from typing import Any, Literal
from uuid import uuid4

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.audit import append_receipt, verify_ledger
from app.core.canonical import canonical_hash, canonical_json
from app.core.crypto import key_id
from app.core.dlp import CATEGORIES
from app.services.locks import policy_egress_lock


class PolicyError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class PolicyDocument(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    profile_name: str = Field(pattern=r'^[A-Za-z0-9][A-Za-z0-9-]{2,63}$')
    version: int = Field(ge=1)
    enabled_categories: list[str] = Field(max_length=16)
    custom_deny_keywords: list[str] = Field(max_length=50)
    max_payload_length: int = Field(ge=1, le=8000)
    require_human_approval: Literal['ALWAYS', 'REDACT_ONLY']
    allow_cloud_egress: bool
    max_entropy_threshold: float = Field(ge=3.0, le=5.0, allow_inf_nan=False)
    separation_of_duties: bool
    strict_numeric: bool

    @field_validator('enabled_categories')
    @classmethod
    def categories(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)) or any(item not in CATEGORIES for item in value):
            raise ValueError('invalid or duplicate categories')
        return sorted(value)

    @field_validator('custom_deny_keywords')
    @classmethod
    def keywords(cls, value: list[str]) -> list[str]:
        normalized = [unicodedata.normalize('NFKC', item).casefold().strip() for item in value]
        if any(not 2 <= len(item) <= 80 or '\x00' in item for item in normalized) or len(set(normalized)) != len(normalized):
            raise ValueError('invalid or duplicate deny keywords')
        return sorted(normalized)

    @field_validator('max_entropy_threshold')
    @classmethod
    def precision(cls, value: float) -> float:
        if not math.isfinite(value) or Decimal(str(value)) * 10 != int(Decimal(str(value)) * 10):
            raise ValueError('threshold must have at most one decimal place')
        return value

    @model_validator(mode='after')
    def mandatory_controls(self) -> 'PolicyDocument':
        if self.require_human_approval != 'ALWAYS' or self.separation_of_duties is not True:
            raise PolicyError('UNSAFE_POLICY')
        return self


def normalize_document(document: dict[str, Any]) -> dict[str, Any]:
    if isinstance(document, dict) and (document.get('require_human_approval') == 'REDACT_ONLY' or document.get('separation_of_duties') is False):
        raise PolicyError('UNSAFE_POLICY')
    return PolicyDocument.model_validate(document).model_dump(mode='json')


def _seed_documents() -> list[dict[str, Any]]:
    base = {'profile_name': 'Enterprise-Support-v1', 'version': 1, 'enabled_categories': list(CATEGORIES), 'custom_deny_keywords': [], 'max_payload_length': 2000, 'require_human_approval': 'ALWAYS', 'allow_cloud_egress': True, 'max_entropy_threshold': 3.8, 'separation_of_duties': True, 'strict_numeric': False}
    bfsi = {**base, 'profile_name': 'BFSI-Strict-v2', 'version': 2, 'max_payload_length': 1500, 'max_entropy_threshold': 3.5, 'strict_numeric': True, 'custom_deny_keywords': ['export customer database', 'bulk account export']}
    sovereign = {**base, 'profile_name': 'Zero-Cloud-Sovereign', 'version': 1, 'allow_cloud_egress': False}
    return [normalize_document(item) for item in (base, bfsi, sovereign)]


def _require_transaction(conn: sqlite3.Connection) -> None:
    if not conn.in_transaction:
        raise RuntimeError('caller must hold a write transaction')


def require_valid_audit(conn: sqlite3.Connection, key: Ed25519PrivateKey) -> None:
    settings = conn.execute('SELECT key_id FROM settings WHERE singleton=1').fetchone()
    if not settings or settings['key_id'] != key_id(key.public_key()) or not verify_ledger(conn, key.public_key())['valid']:
        raise PolicyError('AUDIT_INTEGRITY_FAILURE')


def _auditor(conn: sqlite3.Connection, actor_id: str) -> None:
    user = conn.execute('SELECT role,enabled FROM users WHERE id=?', (actor_id,)).fetchone()
    if not user or user['role'] != 'AUDITOR' or user['enabled'] != 1:
        raise PolicyError('FORBIDDEN')


def _view(conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
    try:
        document = normalize_document(json.loads(row['document_json']))
    except (ValueError, TypeError) as exc:
        raise PolicyError('POLICY_INTEGRITY_FAILURE') from exc
    if canonical_json(document) != row['document_json'] or canonical_hash(document) != row['policy_hash'] or document['profile_name'] != row['profile_name'] or document['version'] != row['version']:
        raise PolicyError('POLICY_INTEGRITY_FAILURE')
    signed = conn.execute("SELECT canonical_body FROM audit_ledger WHERE event_type='POLICY_UPDATE' AND policy_id=? ORDER BY seq DESC LIMIT 1", (row['id'],)).fetchone()
    if not signed or json.loads(signed['canonical_body'])['policy_hash'] != row['policy_hash']:
        raise PolicyError('POLICY_INTEGRITY_FAILURE')
    active = conn.execute('SELECT active_policy_id FROM settings WHERE singleton=1').fetchone()
    return {'id': row['id'], 'document': document, 'policy_hash': row['policy_hash'], 'active': bool(active and active['active_policy_id'] == row['id']), 'created_at_ms': row['created_at_ms']}


@contextmanager
def _read_snapshot(conn: sqlite3.Connection):
    started = not conn.in_transaction
    if started:
        conn.execute('BEGIN')
    try:
        yield
    finally:
        if started:
            conn.rollback()


def get_policy(conn: sqlite3.Connection, key: Ed25519PrivateKey, policy_id: str) -> dict[str, Any]:
    with _read_snapshot(conn):
        require_valid_audit(conn, key)
        row = conn.execute('SELECT * FROM policies WHERE id=?', (policy_id,)).fetchone()
        if not row:
            raise PolicyError('POLICY_NOT_FOUND')
        return _view(conn, row)


def get_active(conn: sqlite3.Connection, key: Ed25519PrivateKey) -> dict[str, Any]:
    with _read_snapshot(conn):
        require_valid_audit(conn, key)
        row = conn.execute('SELECT p.* FROM policies p JOIN settings s ON s.active_policy_id=p.id WHERE s.singleton=1').fetchone()
        if not row:
            raise PolicyError('POLICY_UNAVAILABLE')
        item = _view(conn, row)
        activation = conn.execute("SELECT canonical_body FROM audit_ledger WHERE event_type='POLICY_ACTIVATION' ORDER BY seq DESC LIMIT 1").fetchone()
        body = json.loads(activation['canonical_body']) if activation else {}
        if body.get('policy_id') != item['id'] or body.get('policy_hash') != item['policy_hash']:
            raise PolicyError('POLICY_INTEGRITY_FAILURE')
        return item


def seed_profiles(conn: sqlite3.Connection, key: Ed25519PrivateKey) -> dict[str, Any]:
    """Seed only an uninitialized DB under the caller's write transaction."""
    _require_transaction(conn)
    if conn.execute('SELECT 1 FROM settings').fetchone():
        require_valid_audit(conn, key)
        return get_active(conn, key)
    if conn.execute('SELECT 1 FROM policies LIMIT 1').fetchone() or conn.execute('SELECT 1 FROM audit_ledger LIMIT 1').fetchone():
        raise PolicyError('POLICY_INTEGRITY_FAILURE')
    items = []
    now = time.time_ns() // 1_000_000
    for doc in _seed_documents():
        policy_id, digest = str(uuid4()), canonical_hash(doc)
        conn.execute('INSERT INTO policies(id,profile_name,version,document_json,policy_hash,created_by,created_at_ms) VALUES (?,?,?,?,?,?,?)', (policy_id, doc['profile_name'], doc['version'], canonical_json(doc), digest, None, now))
        items.append((policy_id, digest))
    conn.execute('INSERT INTO settings(singleton,active_policy_id,ledger_id,key_id) VALUES (1,?,?,?)', (items[0][0], str(uuid4()), key_id(key.public_key())))
    for policy_id, digest in items:
        append_receipt(conn, key, event_type='POLICY_UPDATE', policy_id=policy_id, policy_hash=digest)
    append_receipt(conn, key, event_type='POLICY_ACTIVATION', policy_id=items[0][0], policy_hash=items[0][1])
    return get_active(conn, key)


def create_policy(conn: sqlite3.Connection, key: Ed25519PrivateKey, actor_id: str, document: dict[str, Any]) -> dict[str, Any]:
    _require_transaction(conn)
    _auditor(conn, actor_id)
    require_valid_audit(conn, key)
    doc = normalize_document(document)
    policy_id, digest = str(uuid4()), canonical_hash(doc)
    try:
        conn.execute('INSERT INTO policies(id,profile_name,version,document_json,policy_hash,created_by,created_at_ms) VALUES (?,?,?,?,?,?,?)', (policy_id, doc['profile_name'], doc['version'], canonical_json(doc), digest, actor_id, time.time_ns() // 1_000_000))
    except sqlite3.IntegrityError as exc:
        raise PolicyError('POLICY_VERSION_EXISTS') from exc
    append_receipt(conn, key, event_type='POLICY_UPDATE', actor_id=actor_id, actor_role='AUDITOR', policy_id=policy_id, policy_hash=digest)
    return get_policy(conn, key, policy_id)


def activate_policy(db_path: str, key: Ed25519PrivateKey, actor_id: str, policy_id: str) -> dict[str, Any]:
    """Hold the shared egress lock before opening and committing the write."""
    from app import db
    if not policy_egress_lock.acquire(timeout=2):
        raise PolicyError('BUSY')
    try:
        with db.transaction(db_path) as conn:
            _auditor(conn, actor_id)
            require_valid_audit(conn, key)
            item = get_policy(conn, key, policy_id)
            # Validate the prior active pointer before replacing it.
            get_active(conn, key)
            conn.execute('UPDATE settings SET active_policy_id=? WHERE singleton=1', (policy_id,))
            append_receipt(conn, key, event_type='POLICY_ACTIVATION', actor_id=actor_id, actor_role='AUDITOR', policy_id=policy_id, policy_hash=item['policy_hash'])
            return get_active(conn, key)
    finally:
        policy_egress_lock.release()


def import_yaml(text: str) -> dict[str, Any]:
    if not isinstance(text, str) or not 1 <= len(text.encode('utf-8')) <= 32768:
        raise PolicyError('INVALID_YAML')
    class UniqueLoader(yaml.SafeLoader):
        pass
    def mapping(loader: UniqueLoader, node: yaml.nodes.MappingNode, deep: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key_node, value_node in node.value:
            name = loader.construct_object(key_node, deep=deep)
            if not isinstance(name, str) or name in out:
                raise PolicyError('INVALID_YAML')
            out[name] = loader.construct_object(value_node, deep=deep)
        return out
    UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    try:
        for token in yaml.scan(text):
            if isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken, yaml.tokens.TagToken)):
                raise PolicyError('INVALID_YAML')
        document = yaml.load(text, Loader=UniqueLoader)
    except (yaml.YAMLError, UnicodeError) as exc:
        raise PolicyError('INVALID_YAML') from exc
    if not isinstance(document, dict):
        raise PolicyError('INVALID_YAML')
    return normalize_document(document)
