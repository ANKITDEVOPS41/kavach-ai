"""Ed25519 signing keys and domain-separated signature primitives."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sqlite3
import stat
from pathlib import Path
from types import MappingProxyType

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

RECEIPT_DOMAIN = b'KAVACH-RECEIPT-v1\0'
CHECKPOINT_DOMAIN = b'KAVACH-CHECKPOINT-v1\0'


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def unb64url(data: str) -> bytes:
    if not isinstance(data, str) or not data or any(c not in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_' for c in data):
        raise ValueError('invalid base64url')
    return base64.b64decode(data + '=' * (-len(data) % 4), altchars=b'-_', validate=True)


def public_bytes(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(public_key: Ed25519PublicKey) -> str:
    return hashlib.sha256(public_bytes(public_key)).hexdigest()


KID = re.compile(r'[A-Za-z0-9._-]{1,128}')


class VerificationKeys:
    """An active Ed25519 public key plus explicitly trusted historical keys."""
    def __init__(self, kid: str, keys: dict[str, Ed25519PublicKey]):
        if kid not in keys or any(not KID.fullmatch(name) for name in keys):
            raise ValueError('invalid signing kid')
        index = {key_id(key): name for name, key in keys.items()}
        if len(index) != len(keys):
            raise ValueError('duplicate public key')
        self.kid = kid
        self.keys = MappingProxyType(dict(keys))
        self.by_fingerprint = MappingProxyType(index)

    def public_bytes(self, encoding, format):
        return self.keys[self.kid].public_bytes(encoding, format)

    def verify(self, signature, data):
        return self.keys[self.kid].verify(signature, data)


class SigningKey:
    """Keep signing independent of the source of private key material."""
    def __init__(self, private: Ed25519PrivateKey, keys: VerificationKeys):
        self._private = private
        self._keys = keys

    def public_key(self) -> VerificationKeys:
        return self._keys

    def sign(self, message: bytes) -> bytes:
        return self._private.sign(message)


def signing_kid(key) -> str:
    public = key.public_key()
    return public.kid if isinstance(public, VerificationKeys) else key_id(public)


def verification_key(key, kid: str | None) -> Ed25519PublicKey:
    public = key.public_key()
    if isinstance(public, VerificationKeys):
        try:
            return public.keys[public.kid if kid is None else kid]
        except KeyError:
            raise ValueError('unknown verification kid') from None
    if kid is not None and kid != key_id(public):
        raise ValueError('unknown verification kid')
    return public


def jwks(key) -> dict:
    public = key.public_key()
    keys = public.keys if isinstance(public, VerificationKeys) else {key_id(public): public}
    return {'keys': [{'kty': 'OKP', 'crv': 'Ed25519', 'use': 'sig', 'alg': 'EdDSA',
                      'kid': name, 'x': b64url(public_bytes(value))} for name, value in keys.items()]}


def parse_jwks(document: dict) -> dict[str, Ed25519PublicKey]:
    if not isinstance(document, dict) or not isinstance(document.get('keys'), list):
        raise ValueError('invalid verification JWKS')
    keys = {}
    for entry in document['keys']:
        if (not isinstance(entry, dict) or entry.get('kty') != 'OKP' or entry.get('crv') != 'Ed25519'
                or entry.get('use', 'sig') != 'sig' or entry.get('alg', 'EdDSA') != 'EdDSA'
                or 'd' in entry or not isinstance(entry.get('kid'), str) or not KID.fullmatch(entry['kid'])):
            raise ValueError('invalid Ed25519 verification JWK')
        if entry['kid'] in keys:
            raise ValueError('duplicate verification kid')
        keys[entry['kid']] = Ed25519PublicKey.from_public_bytes(unb64url(entry.get('x')))
    return keys


def sign_hash(private_key: Ed25519PrivateKey, domain: bytes, digest: str) -> str:
    raw = bytes.fromhex(digest)
    if len(raw) != 32:
        raise ValueError('invalid hash')
    return b64url(private_key.sign(domain + raw))


def verify_hash(public_key: Ed25519PublicKey, domain: bytes, digest: str, signature: str) -> bool:
    try:
        raw = bytes.fromhex(digest)
        if len(raw) != 32:
            return False
        public_key.verify(unb64url(signature), domain + raw)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def _exclusive_key_file(path: Path) -> int:
    """Create a private file atomically, including a protected Windows DACL."""
    if os.name != 'nt':
        return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [('nLength', wintypes.DWORD), ('lpSecurityDescriptor', wintypes.LPVOID), ('bInheritHandle', wintypes.BOOL)]

    advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.LPVOID), ctypes.POINTER(wintypes.DWORD)]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(SecurityAttributes), wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel.LocalFree.restype = wintypes.HLOCAL
    descriptor = wintypes.LPVOID()
    # Protected DACL grants full control solely to the file owner and SYSTEM.
    if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW('D:P(A;;FA;;;OW)(A;;FA;;;SY)', 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        attrs = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        handle = kernel.CreateFileW(str(path), 0x40000000, 0, ctypes.byref(attrs), 1, 0x80, None)
        if handle == wintypes.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
    finally:
        kernel.LocalFree(descriptor)


def _check_windows_key_acl(path: Path) -> None:
    """Reject inherited or extra Windows key-file grants and wrong owners."""
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    advapi.GetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPVOID), ctypes.c_void_p, ctypes.POINTER(wintypes.LPVOID), ctypes.c_void_p, ctypes.POINTER(wintypes.LPVOID)]
    advapi.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(wintypes.DWORD)]
    advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
    advapi.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
    advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi.OpenProcessToken.restype = wintypes.BOOL
    advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi.GetTokenInformation.restype = wintypes.BOOL
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.LocalFree.argtypes = [wintypes.HLOCAL]
    descriptor = wintypes.LPVOID()
    owner = wintypes.LPVOID()
    dacl = wintypes.LPVOID()
    error = advapi.GetNamedSecurityInfoW(str(path), 1, 5, ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(descriptor))
    if error:
        raise ctypes.WinError(error)
    sid_string = wintypes.LPWSTR()
    sddl_string = wintypes.LPWSTR()
    token = wintypes.HANDLE()
    try:
        if not owner or not dacl or not advapi.ConvertSidToStringSidW(owner, ctypes.byref(sid_string)):
            raise ValueError('unsafe signing key owner or ACL')
        owner_sid = sid_string.value
        if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
            raise ctypes.WinError(ctypes.get_last_error())
        size = wintypes.DWORD()
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi.GetTokenInformation(token, 1, buffer, size, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        user_sid = ctypes.cast(buffer, ctypes.POINTER(wintypes.LPVOID)).contents
        process_sid_string = wintypes.LPWSTR()
        if not advapi.ConvertSidToStringSidW(user_sid, ctypes.byref(process_sid_string)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if process_sid_string.value != owner_sid:
                raise ValueError('signing key is not owned by current user')
        finally:
            kernel.LocalFree(process_sid_string)
        if not advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, 4, ctypes.byref(sddl_string), None):
            raise ctypes.WinError(ctypes.get_last_error())
        sddl = sddl_string.value
        aces = re.findall(r'\(([^()]*)\)', sddl)
        trustees = set()
        if not sddl.startswith('D:P') or not aces:
            raise ValueError('signing key ACL is not protected')
        for ace in aces:
            fields = ace.split(';')
            if len(fields) != 6 or fields[0] != 'A' or fields[1] or fields[5] not in {'OW', 'SY', 'S-1-5-18', owner_sid}:
                raise ValueError('signing key ACL grants unexpected access')
            trustees.add(fields[5])
        if not (trustees & {'SY', 'S-1-5-18'}) or not (trustees & {'OW', owner_sid}):
            raise ValueError('signing key ACL missing owner or SYSTEM')
    finally:
        if token:
            kernel.CloseHandle(token)
        if sid_string:
            kernel.LocalFree(sid_string)
        if sddl_string:
            kernel.LocalFree(sddl_string)
        kernel.LocalFree(descriptor)


def _validate_unix_directory(info: os.stat_result, uid: int, *, leaf: bool) -> None:
    """Reject paths an unrelated unprivileged identity can replace or modify.

    A root-owned sticky ancestor such as /tmp is safe for an already owned
    child, but the immediate key directory itself must not be shared-writable.
    """
    if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (uid, 0):
        raise ValueError('unsafe signing key directory owner')
    if leaf and info.st_uid != uid:
        raise ValueError('signing key directory must be owned by current user')
    if info.st_mode & 0o022 and (leaf or info.st_uid != 0 or not info.st_mode & stat.S_ISVTX):
        raise ValueError('unsafe signing key directory permissions')


def _validate_unix_key(info: os.stat_result, uid: int) -> None:
    if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1:
        raise ValueError('unsafe signing key ownership or type')
    if info.st_mode & 0o077:
        raise ValueError('unsafe signing key permissions')


def _prepare_unix_key_directory(path: Path) -> None:
    """Check existing ancestors before creating private descendants."""
    uid = os.geteuid()
    chain = list(reversed((path, *path.parents)))
    for directory in chain:
        if directory.is_symlink():
            raise ValueError('unsafe signing key path')
        try:
            info = directory.stat()
        except FileNotFoundError:
            directory.mkdir(mode=0o700)
            info = directory.stat()
        _validate_unix_directory(info, uid, leaf=directory == path)


def _file_key(path: str | Path, bound: bool) -> Ed25519PrivateKey:
    path = Path(path).absolute()
    if path.is_symlink() or any(part.is_symlink() for part in path.parents):
        raise ValueError('unsafe signing key path')
    if not path.exists() and bound:
        raise RuntimeError('signing key missing for existing ledger')
    if os.name == 'nt':
        # The database storage helper creates and validates the directory only;
        # a key file is still created exclusively by _exclusive_key_file.
        from app.db import _windows_private_storage
        _windows_private_storage(path, directory_only=True)
        if path.exists() and path.stat().st_file_attributes & 0x400:
            raise ValueError('unsafe signing key reparse point')
    else:
        _prepare_unix_key_directory(path.parent)
    if not path.exists():
        private = Ed25519PrivateKey.generate()
        pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        fd = _exclusive_key_file(path)
        try:
            with os.fdopen(fd, 'wb') as stream:
                if os.name != 'nt':
                    _validate_unix_key(os.fstat(stream.fileno()), os.geteuid())
                stream.write(pem)
                stream.flush()
                os.fsync(stream.fileno())
            if os.name == 'nt':
                _check_windows_key_acl(path)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
    else:
        if not path.is_file():
            raise ValueError('unsafe signing key path')
        if os.name == 'nt':
            _check_windows_key_acl(path)
            pem = path.read_bytes()
        else:
            fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
            with os.fdopen(fd, 'rb') as stream:
                _validate_unix_key(os.fstat(stream.fileno()), os.geteuid())
                pem = stream.read()
        private = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(private, Ed25519PrivateKey):
            raise ValueError('signing key is not Ed25519')
    return private


def _environment_key(value: str) -> Ed25519PrivateKey:
    try:
        data = value.strip().replace('\\n', '\n').encode('ascii')
        if not data.startswith(b'-----BEGIN'):
            data = base64.b64decode(data + b'=' * (-len(data) % 4), altchars=b'-_', validate=True)
            if len(data) == 32:
                return Ed25519PrivateKey.from_private_bytes(data)
        private = serialization.load_pem_private_key(data, password=None)
        if isinstance(private, Ed25519PrivateKey):
            return private
    except (ValueError, TypeError):
        pass
    raise ValueError('invalid signing key, expected Ed25519 PEM or base64')


def load_or_create_key(path: str | Path, conn: sqlite3.Connection) -> SigningKey:
    """Rotate only when the operator trusts the prior key and the ledger verifies.

    KAVACH_SIGNING_PRIVATE_KEY_PEM takes precedence over the protected external
    file. A supplied secret is never copied to disk or replaced after a parse error.
    """
    identity = conn.execute('SELECT key_id FROM settings WHERE singleton=1').fetchone()
    # Leave a damaged receipt's index inspectable on a normal startup.
    recorded = {identity[0]} if identity else {
        row[0] for row in conn.execute('SELECT DISTINCT key_id FROM audit_ledger')}
    value = os.getenv('KAVACH_SIGNING_PRIVATE_KEY_PEM')
    private = _environment_key(value) if value is not None else _file_key(path, bool(recorded))
    public = private.public_key()
    fingerprint = key_id(public)
    kid = os.getenv('KAVACH_SIGNING_KID', fingerprint)
    keys = parse_jwks(json.loads(os.getenv('KAVACH_VERIFY_JWKS', '{"keys":[]}')))
    if kid in keys and key_id(keys[kid]) != fingerprint:
        raise ValueError('duplicate signing kid')
    ring = VerificationKeys(kid, {kid: public, **keys})
    if not recorded.issubset(ring.by_fingerprint):
        raise RuntimeError('signing key does not match ledger')
    if identity and identity[0] != fingerprint:
        from app.core.audit import verify_ledger
        if not conn.in_transaction or not verify_ledger(conn, ring)['valid']:
            raise RuntimeError('rotation requires a verified ledger in a write transaction')
        conn.execute('UPDATE settings SET key_id=? WHERE singleton=1', (fingerprint,))
    return SigningKey(private, ring)
