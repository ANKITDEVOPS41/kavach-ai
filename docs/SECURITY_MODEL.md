# Security model and operator runbook

## Trust boundaries

The caller supplies proposed fields. The checkout host authenticates the payer, captures consent and resolves the original mandate. Treat model arguments, webhook requests and browser input as untrusted. The API signs as the service. Its key does not represent a payer's device. Keep provider credentials, private keys and the database outside the public demo.

In a private deployment, provision from `backend/` with demo mode disabled and the service's database settings. For example, run `python -m app.enterprise create pilot --environment test` and `python -m app.enterprise key pilot --scopes audit:read`. Capture the token once in a secret manager. Revoke by stored prefix with `python -m app.enterprise revoke pilot --prefix PREFIX`. Give `policies:write` only to authorized operators. Use distinct keys for `mandates:issue`, `payments:verify` and `approvals:decide`. Keep keys server-side. The tenant console is for trusted operator devices only.

Use HTTPS, explicit origins, a stable JWT secret and controlled network access to PostgreSQL. Protect backups and webhook secrets separately. Demo mode rejects scoped credentials. Anonymous roles, synthetic traffic and disposable local keys belong on a separate installation.

## Rotate Ed25519 from kid-1 to kid-2

1. Record the ledger ID, current head and a verified signed export where available. Back up the database and signing configuration together. Verify the current `GET /.well-known/jwks.json` against independent fingerprints. Preserve all historical public keys under their original IDs, including any fingerprint-derived IDs.
2. Provision a fresh Ed25519 keypair in an isolated operator environment. Use a new, unique `kid-2`. Distribute its independently verified public key alongside `kid-1` to offline auditors. Never put private `d` values into JWKS.
3. Drain all writers and background workers. In the service secret store set `KAVACH_SIGNING_PRIVATE_KEY_PEM` to the new unencrypted PKCS#8 PEM (or its base64 encoding), `KAVACH_SIGNING_KID=kid-2` and `KAVACH_VERIFY_JWKS` to the **JSON text** of the retained public ring. A minimal historical ring has this shape. Replace the placeholder with the base64url raw public key.

```json
{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"kid-1","x":"REPLACE_WITH_REAL_PUBLIC_KEY"}]}
```

4. Start one writer. [Key loading](../backend/app/core/crypto.py) adds the active public key, checks historical trust, verifies the ledger before changing the active fingerprint and rejects conflicting IDs. Confirm both keys at the JWKS endpoint, verify `GET /api/v1/audit/verify`, and verify an old receipt and a newly signed proof offline. Refresh client caches before resuming traffic.
5. If verification fails, keep writes paused. Check key IDs, fingerprints, database identity and the retained history. Before any transition, restore the known-good configuration. After new writes, any rollback must retain verification trust for both keys and pass a verified rotation. Never roll back only the database or discard new nonce claims. For suspected compromise, isolate the signer, freeze trust updates and reconcile against independently retained evidence.

## Offline audit

**Collection is online.** Authenticate the source, pin the expected ledger, tenant and public keys independently, and transfer the files to the auditor. A JWKS supplied solely by the party presenting evidence cannot establish trust by itself.

| File | Source |
|---|---|
| `jwks.json` | Approved public ring including all referenced signing IDs. The service publishes `GET /.well-known/jwks.json`. |
| `bundle.json` | Auditor JWT via `GET /api/v1/audit/export` for a single-tenant ledger. Scoped keys cannot export. Mixed ledgers require a trusted storage operator to use `audit.export_bundle` in a controlled environment. Never distribute an all-tenant bundle to a single tenant. |
| `proof.json` | Auditor JWT or `audit:read` key via `GET /api/v1/audit/{seq}/proof`. Contains one signed receipt and its signed checkpoint. Use the global sequence from the scoped audit list. |
| Retained roots | `GET /api/v1/audit/checkpoints` returns `items` for the credential's tenant. Store externally with collection time and provenance. |

**Verification is offline.** Provision Python and the backend requirements before disconnecting. Run from the repository root.

```sh
python scripts/verify_audit_chain.py bundle.json --jwks jwks.json
python scripts/verify_audit_chain.py --proof proof.json --jwks jwks.json
python scripts/verify_audit_chain.py bundle.json --jwks jwks.json --proof proof.json
python scripts/verify_audit_chain.py bundle.json --jwks jwks.json --checkpoint earlier-export.json
```

Expect exit 0 and `valid: true`. Proof checks also report `proof_valid: true`. Reject nonzero exit, a mismatched tenant, ledger ID, sequence, receipt digest or externally retained checkpoint ID. Combined verification checks the proof's receipt against the exported sequence and ledger. A bundle must extend through the checkpoint's final sequence. The older `--public-key` JSON or PEM mode still verifies full exports. `--checkpoint` takes an earlier signed **export**, distinct from the Merkle checkpoint inside a proof.

### Evidence format and limits

[Checkpoint generation](../backend/app/core/merkle.py) validates the shared chain, filters the authenticated tenant and splits ascending sequences into blocks of 256. Global sequence gaps can reveal activity. Untagged historical rows follow the existing local or sandbox fallback. No other tenant's receipt or sibling leaf enters the tree.

- A leaf is `SHA256(0x00 || uint64be(seq) || raw_receipt_hash)`. A parent is `SHA256(0x01 || left || right)`. Duplicate the last node on an odd level. The leaf index is zero-based.
- The checkpoint ID hashes canonical JSON containing `schema_version, ledger_id, tenant_id, from_seq, to_seq, leaf_count, kid, root_hash`. Ed25519 signs `KAVACH-MERKLE-v1\0` followed by the raw ID. A proof binds the signed receipt, ordered sibling directions and signed root.
- Snapshots are generated on demand. The final partial block changes as entries arrive. Rotation re-signs checkpoints under the active key. Archive evidence when observed. An inclusion proof alone cannot establish completeness, freshness or absence of a fork. A retained signed prefix helps detect rollback.

## In-scope guarantees vs. out-of-scope / future work

| In scope | Outside the guarantee or planned |
|---|---|
| Deterministic rules and synthetic demo mule graphs | Real bank data, verified mule attribution, validated fraud accuracy |
| Preauthorization, nonce claims and review decisions | Live bank settlement rails, payer consent, reconciliation or network certification |
| Tenant filtering over a global signed chain and one shared PostgreSQL advisory lock | Per-tenant audit chains, independent write throughput and active-active failover |
| Ed25519 file or injected keys, historical verification and signed checkpoints | Managed KMS/HSM signing, independent transparency witnesses and automated compromise recovery |
| ENFORCE decisions and explicit simulation | SHADOW as a security barrier, guaranteed downstream compliance or execution exactly once |
| Local benchmark and smoke coverage | Production latency targets, availability commitments and regulatory certification |
