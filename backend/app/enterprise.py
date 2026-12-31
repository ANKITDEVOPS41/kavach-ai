"""Trusted operator provisioning and tenant-bound payment credentials."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import secrets
import time
from uuid import uuid4

from app import db, webhooks
from app.core.canonical import canonical_hash, canonical_json
from app.services.gateway import WorkflowError

SCOPES = frozenset({'payments:verify', 'mandates:issue', 'policies:write', 'audit:read', 'approvals:decide'})
MODES = ('ENFORCE', 'SHADOW', 'FAIL_OPEN_ON_TIMEOUT')


def migrate(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS tenants(
        id TEXT PRIMARY KEY, issuer_id TEXT NOT NULL UNIQUE,
        mode TEXT NOT NULL CHECK(mode IN ('ENFORCE','SHADOW','FAIL_OPEN_ON_TIMEOUT')),
        environment TEXT NOT NULL CHECK(environment IN ('test','live')))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS api_keys(
        id TEXT PRIMARY KEY REFERENCES users(id), tenant_id TEXT NOT NULL REFERENCES tenants(id),
        key_hash TEXT NOT NULL UNIQUE, prefix TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS idempotency_records(
        tenant_id TEXT NOT NULL, owner_id TEXT NOT NULL, operation TEXT NOT NULL, token TEXT NOT NULL,
        payload_hash TEXT NOT NULL, response TEXT NOT NULL, mac TEXT NOT NULL,
        PRIMARY KEY(tenant_id,owner_id,operation,token))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS nonces(
        tenant_id TEXT NOT NULL, nonce TEXT NOT NULL, tx_id TEXT NOT NULL UNIQUE,
        PRIMARY KEY(tenant_id,nonce))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS policy_shadow_logs(
        tenant_id TEXT NOT NULL REFERENCES tenants(id), tx_id TEXT PRIMARY KEY,
        would_decide TEXT NOT NULL, receipt_hash TEXT NOT NULL UNIQUE REFERENCES audit_ledger(receipt_hash))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS tamper_alerts(
        incident TEXT PRIMARY KEY)""")
    webhooks.migrate(conn)


def ensure_v3_extensions(conn):
    """Additive storage for both existing v3 databases and fresh installs."""
    conn.execute("""CREATE TABLE IF NOT EXISTS workflow_leases(
        kind TEXT NOT NULL, item_id TEXT NOT NULL, owner_id TEXT NOT NULL,
        lease_expires_at_ms INTEGER NOT NULL, PRIMARY KEY(kind, item_id))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS tenant_policies(
        tenant_id TEXT PRIMARY KEY REFERENCES tenants(id),
        policy_json TEXT NOT NULL CHECK(json_valid(policy_json)))""")


def create_tenant(conn, name, *, mode='ENFORCE', environment='live'):
    if name in ('sandbox', 'local') or not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,63}', name):
        raise ValueError('Use a distinct tenant identifier')
    if mode not in MODES or environment not in ('live', 'test'):
        raise ValueError('Invalid mode or environment')
    conn.execute('INSERT INTO tenants(id,issuer_id,mode,environment) VALUES (?,?,?,?)',
                 (name, str(uuid4()), mode, environment))


def create_key(conn, tenant_id, scopes):
    """One disabled, non-login audit actor per key. The issuer is stable across key rotation."""
    if not scopes or not set(scopes) <= SCOPES:
        raise ValueError('Invalid scopes')
    tenant = conn.execute('SELECT environment FROM tenants WHERE id=?', (tenant_id,)).fetchone()
    if not tenant:
        raise ValueError('Unknown tenant')
    actor = str(uuid4())
    prefix = 'kv_' + tenant['environment'] + '_' + secrets.token_hex(6)
    token = prefix + '_' + secrets.token_urlsafe(32)
    conn.execute("""INSERT INTO users(id,email,password_hash,role,enabled,created_at_ms)
                    VALUES (?,?,'disabled','EMPLOYEE',0,?)""",
                 (actor, actor+'@keys.invalid', time.time_ns()//1_000_000))
    conn.execute('INSERT INTO api_keys(id,tenant_id,key_hash,prefix,scopes) VALUES (?,?,?,?,?)',
                 (actor, tenant_id, hashlib.sha256(token.encode()).hexdigest(), prefix, canonical_json(sorted(scopes))))
    return token


def authenticate(conn, token, scope):
    digest = hashlib.sha256(token.encode()).hexdigest()
    row = conn.execute("""SELECT k.id,k.scopes,k.tenant_id,t.mode,t.issuer_id FROM api_keys k
        JOIN tenants t ON k.tenant_id=t.id WHERE k.key_hash=? AND k.enabled=1""", (digest,)).fetchone()
    if not row:
        raise WorkflowError('INVALID_TOKEN', 401)
    allowed = json.loads(row['scopes'])
    if isinstance(scope, tuple):
        scope = next((s for s in scope if s in allowed), None)
    if scope not in allowed:
        raise WorkflowError('FORBIDDEN', 403)
    role = {'approvals:decide':'APPROVER', 'audit:read':'AUDITOR', 'policies:write':'AUDITOR'}.get(scope, 'EMPLOYEE')
    return dict(row, role=role, scope=scope, key_hash=digest)


def refresh(conn, user):
    """Recheck revocation and policy inside the serialized business transaction."""
    if 'scope' in user:
        row = conn.execute("""SELECT k.scopes,t.mode FROM api_keys k JOIN tenants t ON k.tenant_id=t.id
            WHERE k.id=? AND k.key_hash=? AND k.tenant_id=? AND k.enabled=1""",
            (user['id'], user['key_hash'], user['tenant_id'])).fetchone()
        if not row or user['scope'] not in json.loads(row['scopes']):
            raise WorkflowError('FORBIDDEN', 403)
        user['mode'] = row['mode']


def once(conn, secret, user, operation, token, body, execute):
    if token is None:
        return execute()
    if not re.fullmatch(r'[!-~]{1,255}', token):
        raise WorkflowError('INVALID_IDEMPOTENCY_KEY', 422)
    where = (user['tenant_id'], user['issuer_id'], operation, token)
    digest = canonical_hash(body.model_dump(mode='json'))
    def mac(encoded):
        message = canonical_json(['kavach-idempotency-v1', *where, digest, encoded])
        return hmac.digest(secret, message.encode(), 'sha256').hex()
    cached = conn.execute("""SELECT payload_hash,response,mac FROM idempotency_records
        WHERE tenant_id=? AND owner_id=? AND operation=? AND token=?""", where).fetchone()
    if cached:
        if cached['payload_hash'] != digest:
            raise WorkflowError('IDEMPOTENCY_CONFLICT', 409)
        if not hmac.compare_digest(mac(cached['response']), cached['mac']):
            raise WorkflowError('PAYMENT_INTEGRITY_FAILURE', 503)
        return json.loads(cached['response'])
    result = execute()
    encoded = canonical_json(result)
    conn.execute('INSERT INTO idempotency_records VALUES (?,?,?,?,?,?,?)', (*where, digest, encoded, mac(encoded)))
    return result


def alert_tamper(path, key):
    """Queue one content-free notification per shared ledger incident, after rollback."""
    from app.core.audit import verify_ledger
    with db.transaction(path) as conn:
        result = verify_ledger(conn, key.public_key())
        if result['valid']:
            return
        incident = canonical_hash(result)
        if conn.execute('INSERT INTO tamper_alerts(incident) VALUES (?) ON CONFLICT DO NOTHING',
                        (incident,)).rowcount:
            for row in conn.execute('SELECT tenant_id FROM webhooks').fetchall():
                webhooks.enqueue(conn, row['tenant_id'], 'audit.tamper_detected', {'valid':False})


def main():
    parser = argparse.ArgumentParser(description='KAVACH offline tenant administration')
    parser.add_argument('action', choices=('create', 'key', 'revoke', 'webhook', 'disable-webhook'))
    parser.add_argument('tenant')
    parser.add_argument('--mode', choices=MODES, default='ENFORCE')
    parser.add_argument('--environment', choices=('live','test'), default='test')
    parser.add_argument('--scopes', choices=sorted(SCOPES), nargs='+')
    parser.add_argument('--prefix')
    parser.add_argument('--url')
    parser.add_argument('--secret-env')
    args = parser.parse_args()
    from app.config import Settings
    settings = Settings()
    if settings.kavach_demo_mode:
        parser.error('Use a production database with demo mode disabled')
    path = settings.database
    db.initialize(path)
    token = None
    with db.transaction(path) as conn:
        if args.action == 'create':
            create_tenant(conn, args.tenant, mode=args.mode, environment=args.environment)
        elif args.action == 'key':
            token = create_key(conn, args.tenant, args.scopes)
        elif args.action == 'revoke':
            if not conn.execute('UPDATE api_keys SET enabled=0 WHERE prefix=? AND tenant_id=?',
                                (args.prefix, args.tenant)).rowcount:
                parser.error('Unknown key prefix')
        elif args.action == 'webhook':
            if not args.url or not args.secret_env:
                parser.error('Set --url and --secret-env')
            webhooks.configure(conn, args.tenant, args.url, args.secret_env)
        else:
            webhooks.disable(conn, args.tenant)
    if token:
        print(token)


if __name__ == '__main__':
    main()
