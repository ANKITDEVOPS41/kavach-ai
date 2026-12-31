"""Offline verification against a separately provisioned Ed25519 public key."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from app.core import audit, crypto, merkle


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


def read(path):
    data = audit._json_unique(path.read_text(encoding='utf-8-sig'))
    if not isinstance(data, dict):
        raise ValueError('expected JSON object')
    return data


def pinned_signer(bundle, keys):
    manifest = bundle['manifest']
    if manifest['schema_version'] == 2:
        for name, key in crypto.parse_jwks(manifest['jwks']).items():
            if crypto.key_id(keys[name]) != crypto.key_id(key):
                raise ValueError('untrusted historical signer')
        return crypto.key_id(keys[manifest['kid']])
    return crypto.key_id(keys[manifest['key_id']])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', nargs='?', type=Path)
    trust = parser.add_mutually_exclusive_group(required=True)
    trust.add_argument('--public-key', type=Path, help='trusted /audit/public-key JSON or PEM')
    trust.add_argument('--jwks', type=Path, help='independently pinned Ed25519 key set')
    parser.add_argument('--proof', type=Path, help='signed inclusion proof containing the receipt')
    parser.add_argument('--checkpoint', type=Path, help='optional earlier signed export to anchor history')
    args = parser.parse_args()
    if not args.bundle and (not args.proof or args.checkpoint):
        parser.error('supply an export bundle or --proof alone')
    if args.proof and not args.jwks:
        parser.error('--proof requires --jwks')
    try:
        keys = crypto.parse_jwks(read(args.jwks)) if args.jwks else None
        result = {'valid': True}
        if args.bundle:
            bundle = read(args.bundle)
            if set(bundle) != {'public_key', 'manifest', 'manifest_signature', 'entries'}:
                raise ValueError('invalid export')
            checkpoint = read(args.checkpoint) if args.checkpoint else None
            pin = pinned_signer(bundle, keys) if args.jwks else trusted_key(args.public_key, bundle)
            result = audit.verify_bundle(bundle, pin, checkpoint)
        if args.proof and result['valid']:
            proof = read(args.proof)
            valid = merkle.verify_proof(proof, keys)
            if valid and args.bundle:
                valid = (proof['checkpoint']['ledger_id'] == bundle['manifest']['ledger_id']
                         and proof['checkpoint']['to_seq'] <= len(bundle['entries'])
                         and bundle['entries'][proof['seq']-1]['receipt_hash'] == proof['receipt']['receipt_hash'])
            result.update(valid=valid, proof_valid=valid)
    except (ValueError, TypeError, OSError, KeyError, RecursionError, IndexError):
        result = {'valid': False, 'failure_type': 'UNTRUSTED_KEY_OR_INVALID_INPUT'}
    print(json.dumps(result))
    return 0 if result['valid'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
