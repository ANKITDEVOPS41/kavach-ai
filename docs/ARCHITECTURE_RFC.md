# RFC 003 · KAVACH v3 payment authorization

**Decision.** Keep payment verification synchronous and deterministic. Commit a signed decision before returning it. Keep delivery of notifications asynchronous. The system screens proposed operations. An external host owns consent, tool execution, settlement and reconciliation.

## System invariants

1. The host resolves an authenticated order and approved mandate independently of model output. FastAPI derives tenant and issuer from credentials. An actor ID supplied by a client does not prove ownership.
2. A writer rechecks the credential, chain, policy and prior signed events before evaluating the attempt. The tenant nonce claim, receipt, payment event, optional shadow log, outbox and idempotency record share the transaction. A failed commit grants no permission. A valid owned mandate can consume its nonce even on refusal.
3. A retry carrying the same idempotency key and identical payload returns the stored result. Conflicting reuse fails. A new attempt with a consumed nonce triggers the replay gate. The downstream executor still needs its own deduplication key.
4. Count spend by tenant, issuer and actor over the preceding 60 seconds, filtering amounts by currency and excluding effective hard blocks. Holds count. Compare amounts in integer minor units. Review must respect expiry, cooling time and separation of duties.
5. Policy edits through `POST /api/v1/payments/policy` produce signed receipts. Single-transaction replay uses history before the original check and the original clock. `POST /api/v1/policies/simulate` evaluates candidate policy without reserving nonces or writing live decisions. Neither dry run grants authority.

## Wire format

`POST /api/v1/payments/mandates/issue` accepts an intent. `POST /api/v1/payments/verify` accepts `{mandate, execution}`. The implementation in [payment_firewall.py](../backend/app/core/payment_firewall.py) is normative for these project-specific profiles.

| Protocol | Typical caller | What to bind at the host |
|---|---|---|
| `UPI` | Human payment app | Approved push or collect direction, beneficiary and INR amount |
| `FIDO_AP2` | Delegated checkout | Consent record, merchant and cart |
| `OPENAI_ACP` | Agent tool adapter | Authenticated order and authorized tool arguments |
| `X402_M2M` | Compute gateway | Resource, price and signed machine mandate in the KAVACH 402 profile |

The rail is a signed label. The core does not validate external network attestations or enforce every actor/rail pairing.

- **Mandate.** Sign `actor_type, actor_id, protocol, payee_id, currency, max_amount, ttl_seconds, cart_hash, intent, mandate_id, issuer_id, ledger_id, issued_at_ms, nonce, payee_hash, kid` and optional `issued_by`. The payee digest hashes the JSON string. The host supplies the cart digest. Exclude nulls and `signature`. The validity interval starts at issuance and excludes the expiry instant.
- **Execution.** Supply `amount, payee_id, currency, cart_hash, intent`. INR and USD allow at most two fractional digits. The service serializes integral amounts as integers. Changing direction feeds risk and requires at least a hold under default enforcement.
- **Decision.** The result includes `tx_id`, mandate, execution, context, reasons, factors, graph, velocity, timestamps, `decision`, `effective_action` and `receipt`. For the original payment decision, `payload_hash` commits to the result excluding `receipt`, `latency_ms`, `integrity_ms` and `stages`. Bind the receipt to the proposed operation before acting.
- **Signing.** Hash sorted compact UTF-8 JSON with SHA-256. Preserve Unicode, reject nonfinite values and exclude floats entirely in receipt bodies. Ed25519 signs the domain bytes followed by the raw 32-byte digest. Domains end with a NUL byte, written here as `KAVACH-PAYMENT-MANDATE-v1\0` and `KAVACH-RECEIPT-v1\0`. Signatures use unpadded base64url. See [canonical.py](../backend/app/core/canonical.py) and [audit.py](../backend/app/core/audit.py).
- **Receipts.** The signed body includes global `seq`, `previous_hash` (64 zeroes at genesis), `timestamp_ns` as a decimal string, event and actor metadata, decision, reasons, digest fields, key fingerprint, and where applicable tenant and `kid`. Append `receipt_hash` and `ed25519_signature` after signing. Preserve all null fields in the body. Separate signed tenant checkpoints authenticate inclusion as described in the [security model](SECURITY_MODEL.md).

## Enforcement and failure modes

| Mode | Contract |
|---|---|
| `ENFORCE` | Effective action follows the decision. Only ALLOW permits the next step. A scorer timeout blocks. |
| `SHADOW` | A completed evaluation records the hypothetical decision and sets effective action to ALLOW, even for a replay or invalid mandate. Keep an independent enforcement system in front of real execution. |
| `FAIL_OPEN_ON_TIMEOUT` | Only the optional risk scorer may time out without a mandatory block. Signature, ownership, nonce, expiry, limits and storage checks remain. A timeout can still hide risk. |

Malformed input, denied scopes, damaged history, a full ledger (100,000 entries), lock contention or storage failure can prevent a decision. On an unknown commit outcome, retry with the same idempotency key and reconcile. Never infer ALLOW from a missing response. Webhooks use a leased outbox and bounded retries. Consumers authenticate and deduplicate events, then reconcile missing deliveries against the ledger. Health probes test database availability only.

## Threat model

Apply [STRIDE](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats) at the client, API, database and webhook boundaries.

| Threat | Control and residual exposure |
|---|---|
| Spoofing | JWT roles and scoped keys authenticate callers. Stolen bearer credentials remain usable until expiry or revocation. |
| Tampering | Signed mandates, linked receipts and independently pinned checkpoints detect changes. Protect the signer and backup path separately. |
| Repudiation | Issuer and decision records support investigation. They cannot attest to human consent. |
| Information disclosure | Tenant-filtered reads and mixed-export refusal limit disclosure. Global sequence gaps reveal shared activity. Restrict logs, backups and audit readers. |
| Denial of service | Bounded scoring and timeouts limit scoring load. History scans and serialized writers still require capacity limits at ingress. |
| Elevation of privilege | Scope checks separate issuance, review and policy writes. Never grant an agent provisioning or policy authority. |

Map the [OWASP agentic application risks](https://genai.owasp.org/agentic-applications-2026/) to the host contract.

| Risk | Mitigation or owner |
|---|---|
| ASI01 Goal hijack | Compare proposed tool arguments with consent captured before the model call. |
| ASI02 Tool misuse | Guard every side-effecting tool. Unregistered tools can bypass middleware. |
| ASI03 Privilege abuse | Keep issuance and approval credentials away from the model. |
| ASI04 Supply chain | The host must vet tool servers, pin packages and review updates. |
| ASI05 Unexpected execution | Parse structured fields. Sandbox tool code separately. |
| ASI06 Context poisoning | Resolve the mandate from authoritative order state outside model memory. |
| ASI07 Agent communication | Authenticate peers and transport. Signed payment fields do not cover the whole conversation. |
| ASI08 Cascading failures | Bound retries and reconcile ambiguous outcomes before another debit. |
| ASI09 Human trust | Display the actual beneficiary and amount for independent approval. Public demo roles offer no identity assurance. |
| ASI10 Rogue agents | Enforce spend limits, monitor blocks and revoke keys. Other payment paths remain the host's responsibility. |

## Multi-region topology

Today one writable ledger owns all tenants. SQLite WAL suits one local instance. PostgreSQL uses one shared transaction advisory lock for ledger writes. A proof is small, but constructing it and checking history require scanning the shared ledger. The [engine benchmark](../benchmarks/BENCHMARK_REPORT.md) excludes those request-path scans.

For a regional rollout, route global TLS ingress to a single writer region with a PostgreSQL primary. Keep a fenced standby and separately retained signed exports in a second region. Serve no authorization from stale replicas. On failover, fence the old writer, reconcile replication gaps and externally anchored heads, verify the key ring and outstanding nonce claims, then enable writes. Halt if reconciliation fails. Cross-region failover and per-tenant chains remain design work. Measure recovery objectives before promising them.
