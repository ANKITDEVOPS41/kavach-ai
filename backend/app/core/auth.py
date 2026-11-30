"""Local identity, short-lived JWTs and demo-only account switching."""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import ipaddress
import re
import secrets
import sqlite3
import threading
import time
from uuid import UUID, uuid4

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core.audit import append_receipt
from app.core.policy import require_valid_audit

ROLES = frozenset({'EMPLOYEE', 'APPROVER', 'AUDITOR'})
ITERATIONS = 600_000
DEMO_IDENTITIES = {'EMPLOYEE': 'employee@fusionx.local', 'APPROVER': 'approver@fusionx.local', 'AUDITOR': 'auditor@fusionx.local'}


class AuthError(ValueError):
    def __init__(self, code: str, retry_after: int | None = None):
        self.code = code
        self.retry_after = retry_after
        super().__init__(code)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _unb64(value: str) -> bytes:
    if not re.fullmatch(r'[A-Za-z0-9_-]+', value):
        raise ValueError('invalid base64url')
    return base64.b64decode(value + '=' * (-len(value) % 4), altchars=b'-_', validate=True)


def _email(value: str) -> str:
    value = value.strip().lower()
    if len(value) > 254 or not re.fullmatch(r'[a-z0-9.!#$%&\x27*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+', value, re.ASCII):
        raise ValueError('invalid email')
    local, domain = value.rsplit('@', 1)
    labels = domain.split('.')
    if len(local) > 64 or local.startswith('.') or local.endswith('.') or '..' in local or any(len(part) > 63 or part.startswith('-') or part.endswith('-') for part in labels) or len(labels[-1]) < 2:
        raise ValueError('invalid email')
    return value


def hash_password(password: str) -> str:
    if not isinstance(password, str) or not 12 <= len(password) <= 128:
        raise ValueError('password length must be 12 to 128 characters')
    salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, ITERATIONS, dklen=32)
    return f'pbkdf2_sha256${ITERATIONS}${_b64(salt)}${_b64(derived)}'


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations, salt, expected = encoded.split('$')
        if algorithm != 'pbkdf2_sha256' or iterations != str(ITERATIONS):
            return False
        salt_bytes, expected_bytes = _unb64(salt), _unb64(expected)
        if len(salt_bytes) != 16 or len(expected_bytes) != 32:
            return False
        actual = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt_bytes, ITERATIONS, dklen=32)
        return hmac.compare_digest(actual, expected_bytes)
    except (ValueError, TypeError, UnicodeError, AttributeError):
        return False


class LoginLimiter:
    """Single-worker fixed windows with a bounded, non-evicting live cache."""
    def __init__(self, *, clock=time.monotonic, max_entries: int = 10_000):
        self._clock = clock
        self._max_entries = max_entries
        self._entries: dict[tuple[str, str], tuple[float, int]] = {}
        self._lock = threading.Lock()

    def check(self, email: str, source_ip: str) -> None:
        now = self._clock()
        keys = (('email', email), ('ip', source_ip))
        with self._lock:
            for key, (start, _) in list(self._entries.items()):
                if now - start >= 60:
                    del self._entries[key]
            if len(self._entries) + sum(key not in self._entries for key in keys) > self._max_entries:
                raise AuthError('RATE_LIMIT', 60)
            for key, limit in zip(keys, (5, 30)):
                start, attempts = self._entries.get(key, (now, 0))
                if attempts >= limit:
                    raise AuthError('RATE_LIMIT', max(1, int(60 - (now - start) + 0.999)))
            for key in keys:
                start, attempts = self._entries.get(key, (now, 0))
                self._entries[key] = (start, attempts + 1)


_DUMMY_SALT = secrets.token_bytes(16)
_DUMMY_HASH = _b64(hashlib.pbkdf2_hmac('sha256', secrets.token_bytes(32), _DUMMY_SALT, ITERATIONS, dklen=32))
_DUMMY_PASSWORD = f'pbkdf2_sha256${ITERATIONS}${_b64(_DUMMY_SALT)}${_DUMMY_HASH}'


def _view(row: sqlite3.Row) -> dict[str, object]:
    return {'id': row['id'], 'email': row['email'], 'role': row['role'], 'is_demo': bool(row['is_demo'])}


def issue_token(secret_bytes: bytes, user: dict[str, object], *, now: int | None = None) -> str:
    if not isinstance(secret_bytes, bytes) or len(secret_bytes) < 32:
        raise ValueError('JWT secret is too short')
    if user.get('role') not in ROLES or str(UUID(str(user['id']))) != user['id']:
        raise ValueError('invalid user')
    now = int(time.time()) if now is None else now
    return jwt.encode({'sub': user['id'], 'role': user['role'], 'iss': 'kavach-local', 'aud': 'kavach-api', 'iat': now, 'nbf': now, 'exp': now + 900, 'jti': str(uuid4())}, secret_bytes, algorithm='HS256')


def authenticate_token(conn: sqlite3.Connection, secret_bytes: bytes, token: str) -> dict[str, object]:
    if not isinstance(secret_bytes, bytes) or len(secret_bytes) < 32:
        raise AuthError('INVALID_TOKEN')
    try:
        claims = jwt.decode(token, secret_bytes, algorithms=['HS256'], issuer='kavach-local', audience='kavach-api', options={'require': ['sub', 'role', 'jti', 'iss', 'aud', 'exp', 'iat', 'nbf']})
        if claims['aud'] != 'kavach-api' or any(type(claims[name]) is not int for name in ('iat', 'nbf', 'exp')) or claims['exp'] - claims['iat'] != 900 or claims['nbf'] != claims['iat']:
            raise ValueError('invalid token time claims')
        if claims['role'] not in ROLES or str(UUID(claims['sub'])) != claims['sub'] or str(UUID(claims['jti'])) != claims['jti']:
            raise ValueError('invalid token identity')
        row = conn.execute('SELECT id,email,role,is_demo,enabled FROM users WHERE id=?', (claims['sub'],)).fetchone()
        if not row or row['enabled'] != 1 or row['role'] != claims['role']:
            raise ValueError('disabled or changed user')
        return _view(row)
    except (jwt.PyJWTError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise AuthError('INVALID_TOKEN') from exc


def login(conn: sqlite3.Connection, secret_bytes: bytes, email: str, password: str, source_ip: str, limiter: LoginLimiter) -> dict[str, object]:
    normalized = email.strip().lower() if isinstance(email, str) else ''
    limiter.check(normalized[:254], source_ip)
    try:
        normalized = _email(normalized)
    except ValueError:
        normalized = ''
    row = conn.execute('SELECT id,email,password_hash,role,is_demo,enabled FROM users WHERE email=?', (normalized,)).fetchone()
    candidate = password if isinstance(password, str) and len(password) <= 128 else ''
    valid = verify_password(candidate, row['password_hash'] if row else _DUMMY_PASSWORD)
    if not row or row['enabled'] != 1 or not valid or not 12 <= len(candidate) <= 128:
        raise AuthError('INVALID_CREDENTIALS')
    user = _view(row)
    return {'access_token': issue_token(secret_bytes, user), 'token_type': 'bearer', 'expires_in': 900, 'user': user}


def _create_user(conn: sqlite3.Connection, email: str, role: str, password: str, *, demo: bool) -> dict[str, object]:
    if not conn.in_transaction:
        raise RuntimeError('user creation requires caller transaction')
    if role not in ROLES:
        raise ValueError('invalid role')
    user_id = str(uuid4())
    email = _email(email)
    conn.execute('INSERT INTO users(id,email,password_hash,role,is_demo,created_at_ms) VALUES (?,?,?,?,?,?)', (user_id, email, hash_password(password), role, int(demo), time.time_ns() // 1_000_000))
    return {'id': user_id, 'email': email, 'role': role, 'is_demo': demo}


def bootstrap_user(conn: sqlite3.Connection, key: Ed25519PrivateKey, email: str, role: str, password: str) -> dict[str, object]:
    """Local interactive operator action; there is no public registration."""
    if not conn.in_transaction:
        raise RuntimeError('bootstrap requires caller transaction')
    require_valid_audit(conn, key)
    return _create_user(conn, email, role, password, demo=False)


def seed_demo_users(conn: sqlite3.Connection, key: Ed25519PrivateKey, *, enabled: bool) -> dict[str, str]:
    if not enabled:
        return {}
    if not conn.in_transaction:
        raise RuntimeError('demo seed requires caller transaction')
    require_valid_audit(conn, key)
    rows = conn.execute('SELECT email,role,is_demo FROM users WHERE email IN (?,?,?)', tuple(DEMO_IDENTITIES.values())).fetchall()
    if rows:
        existing = {(row['email'], row['role'], row['is_demo']) for row in rows}
        if existing != {(email, role, 1) for role, email in DEMO_IDENTITIES.items()}:
            raise AuthError('DEMO_USER_CONFLICT')
        return {}
    credentials: dict[str, str] = {}
    for role, email in DEMO_IDENTITIES.items():
        password = secrets.token_urlsafe(24)
        while password in credentials.values():
            password = secrets.token_urlsafe(24)
        _create_user(conn, email, role, password, demo=True)
        credentials[email] = password
    return credentials


def demo_switch(conn: sqlite3.Connection, key: Ed25519PrivateKey, secret_bytes: bytes, actor_id: str, target_role: str, *, demo_enabled: bool, demo_token: str, expected_demo_token: str, client_host: str) -> dict[str, object]:
    if not conn.in_transaction:
        raise RuntimeError('demo switch requires caller transaction')
    try:
        loopback = ipaddress.ip_address(client_host).is_loopback
    except ValueError:
        loopback = False
    if not demo_enabled or not loopback:
        raise AuthError('DEMO_DISABLED')
    try:
        expected_ok = len(_unb64(expected_demo_token)) >= 32
    except (ValueError, TypeError):
        expected_ok = False
    if not expected_ok or not isinstance(demo_token, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', demo_token) or not hmac.compare_digest(demo_token, expected_demo_token):
        raise AuthError('DEMO_TOKEN_INVALID')
    current = conn.execute('SELECT id,email,role,is_demo,enabled FROM users WHERE id=?', (actor_id,)).fetchone()
    if not current or current['enabled'] != 1 or current['is_demo'] != 1 or target_role not in ROLES:
        raise AuthError('DEMO_DISABLED')
    target = conn.execute('SELECT id,email,role,is_demo,enabled FROM users WHERE email=? AND role=? AND is_demo=1 AND enabled=1', (DEMO_IDENTITIES[target_role], target_role)).fetchone()
    if not target:
        raise AuthError('DEMO_DISABLED')
    require_valid_audit(conn, key)
    append_receipt(conn, key, event_type='DEMO_ROLE_SWITCH', actor_id=actor_id, actor_role=current['role'], reason_codes=['target_' + UUID(target['id']).hex])
    user = _view(target)
    return {'access_token': issue_token(secret_bytes, user), 'token_type': 'bearer', 'expires_in': 900, 'user': user}


def _cli() -> None:
    parser = argparse.ArgumentParser(description='Local KAVACH identity bootstrap')
    parser.add_argument('action', choices=['bootstrap'])
    parser.add_argument('--email', required=True)
    parser.add_argument('--role', required=True, choices=sorted(ROLES))
    args = parser.parse_args()
    password = getpass.getpass('New password: ')
    if password != getpass.getpass('Confirm password: '):
        raise SystemExit('Passwords do not match')
    from app import db
    from app.config import Settings
    from app.core.crypto import load_or_create_key
    from app.core.policy import seed_profiles
    settings = Settings()
    db.initialize(settings.kavach_db_path)
    with db.transaction(settings.kavach_db_path) as conn:
        key = load_or_create_key(settings.kavach_key_path, conn)
        seed_profiles(conn, key)
        bootstrap_user(conn, key, args.email, args.role, password)
    print('Local user created.')


if __name__ == '__main__':
    _cli()
