"""Offline Sprint 1 receipt and webhook verification. No network access."""
import base64
import hashlib
import hmac
import json
import re
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .exceptions import KavachSignatureError


def digest(data: Any) -> str:
    raw = json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def decode(value: str, size: int) -> bytes:
    if not isinstance(value, str) or len(value) != (size * 8 + 5) // 6:
        raise ValueError('Invalid length')
    data = base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
    if len(data) != size or base64.urlsafe_b64encode(data).rstrip(b'=').decode() != value:
        raise ValueError('Noncanonical base64url')
    return data


def receipt_body(result: dict[str, Any]) -> dict[str, Any]:
    if isinstance(result, dict):
        body = result.get('receipt', result)
        if isinstance(body, dict) and isinstance(body.get('kid'), str) and body['kid']:
            return body
    raise KavachSignatureError('Missing receipt or signing key ID')


def check_payload(result: dict[str, Any]) -> None:
    """Check the original proof, excluding only the four unsigned presentation fields."""
    receipt = receipt_body(result)
    if receipt is result:
        return
    if receipt.get('event_type') == 'PAYMENT_ISSUE':
        if set(result) != {'receipt','mandate'}:
            raise KavachSignatureError('Unexpected mandate response fields')
        proof = result['mandate']
    else:
        proof = {k:v for k,v in result.items() if k not in {'receipt','latency_ms','integrity_ms','stages'}}
    if digest(proof) != receipt.get('payload_hash'):
        raise KavachSignatureError('Payment proof does not match receipt')


def verify_receipt_offline(receipt: dict[str, Any], jwks: dict[str, Any]) -> bool:
    """Pass the whole verification response to authenticate amount and payee too."""
    try:
        body = receipt_body(receipt)
        check_payload(receipt)
        matches = [j for j in jwks['keys'] if j['kid'] == body['kid']]
        if len(matches) != 1:
            raise ValueError('Missing or ambiguous key')
        jwk = matches[0]
        if (jwk['kty'] != 'OKP' or jwk['crv'] != 'Ed25519' or jwk.get('use','sig') != 'sig'
                or jwk.get('alg','EdDSA') != 'EdDSA' or 'd' in jwk):
            raise ValueError('Wrong key type')
        public = decode(jwk['x'], 32)
        unsigned = {k:v for k,v in body.items() if k not in {'receipt_hash','ed25519_signature'}}
        actual = digest(unsigned)
        if hashlib.sha256(public).hexdigest() != body['key_id'] or actual != body['receipt_hash']:
            raise ValueError('Receipt hash mismatch')
        Ed25519PublicKey.from_public_bytes(public).verify(
            decode(body['ed25519_signature'], 64), b'KAVACH-RECEIPT-v1\0' + bytes.fromhex(actual))
        return True
    except (InvalidSignature, KeyError, ValueError, TypeError, AttributeError, RecursionError) as exc:
        raise KavachSignatureError('Invalid Ed25519 receipt or public key') from exc


def verify_webhook_signature(raw_body: bytes, signature_header: str, secret: str | bytes,
                             tolerance_seconds: int = 300) -> bool:
    if (not isinstance(raw_body, bytes) or not isinstance(signature_header, str)
            or not isinstance(secret, (str, bytes)) or not secret
            or type(tolerance_seconds) is not int or tolerance_seconds < 0):
        raise KavachSignatureError('Invalid signature parameters')
    parts = [s.strip() for s in signature_header.split(',')]
    if (len(parts) < 2 or not re.fullmatch(r't=[0-9]{1,12}', parts[0])
            or any(not re.fullmatch(r'v1=[0-9a-f]{64}', p) for p in parts[1:])):
        raise KavachSignatureError('Malformed webhook header')
    stamp = parts[0][2:]
    if abs(int(time.time()) - int(stamp)) > tolerance_seconds:
        raise KavachSignatureError('Webhook outside replay window')
    key = secret.encode() if isinstance(secret, str) else secret
    expected = hmac.digest(key, stamp.encode() + b'.' + raw_body, 'sha256').hex()
    valid = False
    for part in parts[1:]:
        valid |= hmac.compare_digest(expected, part[3:])
    if not valid:
        raise KavachSignatureError('Webhook signature mismatch')
    return True

