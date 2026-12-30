"""Offline verification against a separately provisioned Ed25519 public key."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from app.core import audit, crypto


def trusted_key(path: Path, bundle: dict) -> str:
    raw = path.read_bytes()
    if raw.startswith(b'-----BEGIN PUBLIC KEY-----'):
        key = load_pem_public_key(raw)
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError('expected Ed25519 public key')
    else:
        pinned = audit._json_unique(raw.decode('utf-8-sig'))
        if pinned != bundle['public_key']:
            raise ValueError('unexpected ledger or key')
        key = Ed25519PublicKey.from_public_bytes(crypto.unb64url(pinned['public_key_b64url']))
    return crypto.key_id(key)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path)
    parser.add_argument('--public-key', required=True, type=Path, help='trusted /audit/public-key JSON or PEM')
    parser.add_argument('--checkpoint', type=Path, help='optional earlier signed export to anchor history')
    args = parser.parse_args()
    try:
        bundle = audit._json_unique(args.bundle.read_text(encoding='utf-8-sig'))
        if set(bundle) != {'public_key', 'manifest', 'manifest_signature', 'entries'}:
            raise ValueError('invalid export')
        checkpoint = audit._json_unique(args.checkpoint.read_text(encoding='utf-8-sig')) if args.checkpoint else None
        if args.checkpoint and not isinstance(checkpoint, dict):
            raise ValueError('invalid checkpoint')
        result = audit.verify_bundle(bundle, trusted_key(args.public_key, bundle), checkpoint)
    except (ValueError, TypeError, OSError, KeyError, RecursionError):
        result = {'valid': False, 'failure_type': 'UNTRUSTED_KEY_OR_INVALID_INPUT'}
    print(json.dumps(result))
    return 0 if result['valid'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
