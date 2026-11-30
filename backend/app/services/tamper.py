"""Auditor-only corruption experiments on isolated SQLite backup copies."""
from __future__ import annotations

from contextlib import closing
import hmac
import ipaddress
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Callable
from uuid import UUID, uuid4

from app import db
from app.core import audit
from app.core.canonical import canonical_json
from app.services.gateway import WorkflowError

_LOCK = threading.RLock()
_ACTIVE: dict[str, Any] | None = None
_PREFIX = 'kv-'
_MARKER = 'm'
_COPY = 'c.db'
_KNOWN_FILES = {_MARKER, _COPY, _COPY + '-wal', _COPY + '-shm', _COPY + '-journal'}


def _is_reparse(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return path.is_symlink() or bool(getattr(info, 'st_file_attributes', 0) & 0x400)


def _private_root(root: Path) -> None:
    if any(_is_reparse(p) for p in (root, *root.parents)):
        raise ValueError('tamper directory must not include links or reparse points')
    if os.name == 'nt':
        db._windows_private_storage(root / '__security_probe__', directory_only=True)
    else:
        root.mkdir(parents=True, mode=0o700, exist_ok=True)
        info = root.stat()
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('tamper directory must be private to the service identity')


def _remove_session(root: Path, directory: Path) -> None:
    """Remove only known files in one owned, dedicated demo directory."""
    if (_is_reparse(root) or _is_reparse(directory) or directory.parent != root
            or not directory.name.startswith(_PREFIX) or not directory.is_dir()):
        return
    marker = directory / _MARKER
    if _is_reparse(marker) or not marker.is_file():
        return
    try:
        if marker.read_text(encoding='ascii') != 'KAVACH isolated SQLite demo copy\n':
            return
        entries = list(directory.iterdir())
        if any(entry.name not in _KNOWN_FILES or _is_reparse(entry) or not entry.is_file() for entry in entries):
            return
        # Keep the marker until all database files were removed; if cleanup is
        # interrupted, a later startup can still recognize the abandoned copy.
        for entry in sorted(entries, key=lambda item: item.name == _MARKER):
            entry.unlink()
        directory.rmdir()
    except FileNotFoundError:
        return


class TamperLab:
    """Single active, expiring synthetic demonstration per process."""

    def __init__(self, primary_db: str | Path, signing_key: Any, demo_root: str | Path, *,
                 demo_enabled: bool, tamper_enabled: bool, demo_token: str,
                 now_ms: Callable[[], int] | None = None):
        self.primary = Path(primary_db).absolute()
        self.key = signing_key
        self.root = Path(demo_root).absolute()
        self.demo_enabled = demo_enabled is True
        self.tamper_enabled = tamper_enabled is True
        self.demo_token = demo_token
        self.now_ms = now_ms or (lambda: time.time_ns() // 1_000_000)
        self.owner = str(uuid4())
        if self.primary == self.root or self.primary.is_relative_to(self.root):
            raise ValueError('demo directory must not contain the primary database')
        if self.demo_enabled and self.tamper_enabled:
            _private_root(self.root)
            self.cleanup_abandoned()

    def _authorize(self, actor_id: str, token: str, client_host: str) -> None:
        try:
            local = ipaddress.ip_address(client_host).is_loopback
        except ValueError:
            local = False
        if not self.demo_enabled or not self.tamper_enabled or not local:
            raise WorkflowError('DEMO_DISABLED', 403)
        try:
            valid_token = (isinstance(token, str) and isinstance(self.demo_token, str) and bool(self.demo_token)
                           and hmac.compare_digest(token.encode('utf-8'), self.demo_token.encode('utf-8')))
        except UnicodeError:
            valid_token = False
        if not valid_token:
            raise WorkflowError('DEMO_TOKEN_INVALID', 403)
        with closing(db.connect(self.primary)) as conn:
            actor = conn.execute('SELECT role,enabled FROM users WHERE id=?', (actor_id,)).fetchone()
            if not actor or actor['enabled'] != 1:
                raise WorkflowError('INVALID_TOKEN', 401)
            if actor['role'] != 'AUDITOR':
                raise WorkflowError('FORBIDDEN', 403)

    def _verify_primary(self) -> dict[str, Any]:
        with closing(db.connect(self.primary)) as conn:
            return audit.verify_ledger(conn, self.key.public_key())

    def cleanup_abandoned(self) -> None:
        """Remove recognized abandoned copies under this dedicated root only."""
        with _LOCK:
            _private_root(self.root)
            self.sweep_expired()
            active_dir = _ACTIVE['directory'] if _ACTIVE else None
            for entry in self.root.iterdir():
                if entry != active_dir and entry.name.startswith(_PREFIX):
                    _remove_session(self.root, entry)

    def sweep_expired(self) -> None:
        global _ACTIVE
        with _LOCK:
            if _ACTIVE and _ACTIVE['clock']() >= _ACTIVE['expires_at_ms']:
                _remove_session(_ACTIVE['root'], _ACTIVE['directory'])
                _ACTIVE = None

    def close(self) -> None:
        global _ACTIVE
        with _LOCK:
            if _ACTIVE and _ACTIVE['owner'] == self.owner:
                _remove_session(self.root, _ACTIVE['directory'])
                _ACTIVE = None

    def simulate(self, actor_id: str, demo_token: str, client_host: str, seq: int, mode: str) -> dict[str, Any]:
        global _ACTIVE
        self._authorize(actor_id, demo_token, client_host)
        if type(seq) is not int or seq < 1 or mode not in ('body', 'link', 'signature'):
            raise WorkflowError('VALIDATION_ERROR', 422)
        with _LOCK:
            self.sweep_expired()
            if _ACTIVE is not None:
                raise WorkflowError('DEMO_SESSION_ACTIVE', 409)
            _private_root(self.root)
            if not self._verify_primary()['valid']:
                raise WorkflowError('AUDIT_INTEGRITY_FAILURE', 409)
            session_id = str(uuid4())
            directory = self.root / (_PREFIX + UUID(session_id).hex)
            copy_path = directory / _COPY
            try:
                # Create the ownership marker before the copy so interrupted
                # setup can be safely cleaned on the next startup.
                _private_root(directory)
                with (directory / _MARKER).open('x', encoding='ascii') as marker:
                    marker.write('KAVACH isolated SQLite demo copy\n')
                # backup uses the SQLite API and includes the WAL view.
                with closing(db.connect(copy_path)) as target:
                    with closing(db.connect(self.primary)) as source:
                        source.backup(target)
                    if not audit.verify_ledger(target, self.key.public_key())['valid']:
                        raise WorkflowError('AUDIT_INTEGRITY_FAILURE', 409)
                    row = target.execute('SELECT canonical_body,ed25519_signature FROM audit_ledger WHERE seq=?', (seq,)).fetchone()
                    if row is None:
                        raise WorkflowError('RECEIPT_NOT_FOUND', 404)
                    original_body, original_signature = row['canonical_body'], row['ed25519_signature']
                    if mode == 'signature':
                        signature = ('A' if original_signature[0] != 'A' else 'B') + original_signature[1:]
                        target.execute('UPDATE audit_ledger SET ed25519_signature=? WHERE seq=?', (signature, seq))
                    else:
                        body = json.loads(original_body)
                        if mode == 'body':
                            body['decision'] = 'ALLOW' if body['decision'] == 'BLOCK' else 'BLOCK'
                        else:
                            body['previous_hash'] = '1' * 64 if body['previous_hash'] != '1' * 64 else '0' * 64
                        target.execute('UPDATE audit_ledger SET canonical_body=? WHERE seq=?', (canonical_json(body), seq))
                    verification = audit.verify_ledger(target, self.key.public_key())
                primary_verification = self._verify_primary()
                expires = self.now_ms() + 300_000
                _ACTIVE = {'owner': self.owner, 'session_id': session_id, 'directory': directory, 'path': copy_path,
                           'root': self.root, 'clock': self.now_ms, 'seq': seq, 'body': original_body,
                           'signature': original_signature, 'expires_at_ms': expires}
                return {'session_id': session_id, 'scope': 'ISOLATED_DEMO_COPY', 'state': 'CORRUPTED',
                        'verification': verification, 'primary_verification': primary_verification, 'expires_at_ms': expires}
            except BaseException:
                _remove_session(self.root, directory)
                raise

    def restore(self, actor_id: str, demo_token: str, client_host: str, session_id: str) -> dict[str, Any]:
        global _ACTIVE
        self._authorize(actor_id, demo_token, client_host)
        try:
            if not isinstance(session_id, str) or str(UUID(session_id)) != session_id:
                raise ValueError
        except ValueError:
            raise WorkflowError('VALIDATION_ERROR', 422) from None
        with _LOCK:
            self.sweep_expired()
            if not _ACTIVE or _ACTIVE['owner'] != self.owner or _ACTIVE['session_id'] != session_id:
                raise WorkflowError('DEMO_SESSION_NOT_FOUND', 404)
            active = _ACTIVE
            with closing(db.connect(active['path'])) as target:
                target.execute('UPDATE audit_ledger SET canonical_body=?,ed25519_signature=? WHERE seq=?',
                               (active['body'], active['signature'], active['seq']))
                verification = audit.verify_ledger(target, self.key.public_key())
            primary_verification = self._verify_primary()
            _remove_session(self.root, active['directory'])
            _ACTIVE = None
            return {'session_id': session_id, 'scope': 'ISOLATED_DEMO_COPY', 'state': 'RESTORED',
                    'verification': verification, 'primary_verification': primary_verification, 'expires_at_ms': None}
