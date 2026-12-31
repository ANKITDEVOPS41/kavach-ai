"""On-demand signed checkpoints over verified tenant subsequences."""
import hashlib
import json
import re

from app.core import audit, crypto
from app.core.canonical import canonical_hash, canonical_receipt

BLOCK = 256
DOMAIN = b'KAVACH-MERKLE-v1\0'


def _leaf(seq, digest):
    return hashlib.sha256(b'\x00' + seq.to_bytes(8, 'big') + bytes.fromhex(digest)).digest()


def _parent(left, right):
    return hashlib.sha256(b'\x01' + left + right).digest()


def _tree(rows, index):
    level = [_leaf(row['seq'], row['receipt_hash']) for row in rows]
    siblings = []
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        if index is not None:
            siblings.append({'position': 'left' if index % 2 else 'right', 'hash': level[index ^ 1].hex()})
            index //= 2
        level = [_parent(level[i], level[i+1]) for i in range(0, len(level), 2)]
    return level[0].hex(), siblings


def snapshot(conn, signer, fallback, tenant, seq=None):
    """One ordered read for both verification and signing, including on READ COMMITTED."""
    identity = conn.execute('SELECT ledger_id,key_id FROM settings WHERE singleton=1').fetchone()
    rows = conn.execute('SELECT * FROM audit_ledger ORDER BY seq').fetchall()
    if (identity['key_id'] != crypto.key_id(signer.public_key())
            or not audit._verify_rows(rows, signer.public_key(), indexed=True)['valid']):
        raise ValueError('audit integrity failure')
    rows = [r for r in rows if json.loads(r['canonical_body']).get('tenant_id', fallback) == tenant]
    items = []
    for start in range(0, len(rows), BLOCK):
        block = rows[start:start+BLOCK]
        index = next((i for i, row in enumerate(block) if row['seq'] == seq), None)
        if seq is not None and index is None:
            continue
        root, path = _tree(block, index)
        payload = dict(schema_version=1, ledger_id=identity['ledger_id'], tenant_id=tenant,
                       from_seq=block[0]['seq'], to_seq=block[-1]['seq'], leaf_count=len(block),
                       kid=crypto.signing_kid(signer), root_hash=root)
        cid = canonical_hash(payload)
        signature = crypto.sign_hash(signer, DOMAIN, cid)
        checkpoint = dict(payload, checkpoint_id=cid, ed25519_signature=signature)
        if index is not None:
            row = block[index]
            receipt = dict(json.loads(row['canonical_body']), receipt_hash=row['receipt_hash'],
                           ed25519_signature=row['ed25519_signature'])
            return dict(seq=seq, receipt=receipt, leaf_index=index, leaf_hash=_leaf(seq, row['receipt_hash']).hex(),
                        siblings=path, root_hash=root, checkpoint_id=cid, kid=payload['kid'],
                        checkpoint_signature=signature, checkpoint=checkpoint)
        items.append(checkpoint)
    return {'items': items} if seq is None else None


def _verify(proof, keys):
    if (not isinstance(proof, dict)
            or set(proof) != {'seq', 'receipt', 'leaf_index', 'leaf_hash', 'siblings', 'root_hash',
                              'checkpoint_id', 'kid', 'checkpoint_signature', 'checkpoint'}
            or not isinstance(proof['receipt'], dict) or not isinstance(proof['checkpoint'], dict)):
        return False
    cp = dict(proof['checkpoint'])
    signature = cp.pop('ed25519_signature')
    cid = cp.pop('checkpoint_id')
    if (set(cp) != {'schema_version', 'ledger_id', 'tenant_id', 'from_seq', 'to_seq', 'leaf_count', 'kid', 'root_hash'}
            or cp['schema_version'] != 1 or cid != canonical_hash(cp) or proof['checkpoint_id'] != cid
            or proof['kid'] != cp['kid'] or proof['checkpoint_signature'] != signature
            or crypto.b64url(crypto.unb64url(signature)) != signature
            or not crypto.verify_hash(keys[cp['kid']], DOMAIN, cid, signature)):
        return False

    seq, i, n = proof['seq'], proof['leaf_index'], cp['leaf_count']
    first, last = cp['from_seq'], cp['to_seq']
    if (any(type(v) is not int for v in (seq, i, n, first, last))
            or not 0 <= i < n <= BLOCK or not 1 <= first <= seq <= last
            or (i == 0) != (first == seq) or (i == n-1) != (last == seq)):
        return False
    body = dict(proof['receipt'])
    digest, sig = body.pop('receipt_hash'), body.pop('ed25519_signature')
    ring = crypto.VerificationKeys(cp['kid'], keys)
    name = ring.by_fingerprint[body['key_id']]
    if (body['seq'] != seq or body.get('kid', name) != name
            or body.get('tenant_id', cp['tenant_id']) != cp['tenant_id']
            or crypto.b64url(crypto.unb64url(sig)) != sig):
        return False
    _, _, flags, _ = audit._verified_body(crypto.public_bytes(keys[name]), canonical_receipt(body), digest, sig)
    node = _leaf(seq, digest)
    if flags or proof['leaf_hash'] != node.hex() or not isinstance(proof['siblings'], list):
        return False
    for step in proof['siblings']:
        if (n <= 1 or set(step) != {'position', 'hash'} or not re.fullmatch('[a-f0-9]{64}', step['hash'])
                or step['position'] != ('left' if i % 2 else 'right')):
            return False
        other = bytes.fromhex(step['hash'])
        if (i ^ 1) >= n and other != node:
            return False
        node = _parent(other, node) if i % 2 else _parent(node, other)
        i, n = i // 2, (n+1) // 2
    return n == 1 and node.hex() == cp['root_hash'] == proof['root_hash']


def verify_proof(proof, keys):
    """Keys must come from an independently trusted JWKS."""
    try:
        return _verify(proof, keys)
    except (KeyError, ValueError, TypeError, OverflowError, RecursionError):
        return False
