# Enterprise benchmark

2026-12-31T16:39:49.373418+00:00 · Windows-11-10.0.26300-SP0 · Intel64 Family 6 Model 186 Stepping 2, GenuineIntel · 12 logical CPUs · Python 3.12.14 · SQLite 3.53.1 WAL

| Requests | p50 ms | p95 ms | p99 ms | Max ms | req/s |
|---:|---:|---:|---:|---:|---:|
| 10000 | 1.9649 | 3.0414 | 12.7609 | 47.7117 | 440.87 |

Sequential engine calls, nearest-rank percentiles. Each timed request includes the writer lock, signature verification, nonce insert, live risk scorer, signed receipt, event persistence and FULL commit. One reused connection, unique actors, empty prior actor history, fixed clock and round-robin fixtures. Keys, IDs and nonces are fresh. Excludes mandate preparation, HTTP/auth, history loading and whole-chain verification (performed after each suite). These figures do not measure production API capacity.

| Rail | ALLOW | STEP_UP_HOLD | HARD_BLOCK |
|---|---:|---:|---:|
| UPI | 0 | 2500 | 0 |
| FIDO_AP2 | 0 | 0 | 2500 |
| X402_M2M | 0 | 0 | 2500 |
| OPENAI_ACP | 2500 | 0 | 0 |

## Adversarial checks

Separate ENFORCE ledger via FastAPI TestClient. A barrier releases each concurrent group. One initial spend and two INR 100,000 payments fit policy. Only excess submissions count as attacks. Unexpected denials, errors and missing reason codes fail the run.

| Case | Sent | Allowed by design | Bypasses / attacks | Expected block reason |
|---|---:|---:|---:|---|
| Fresh nonce race | 100 | 1 | 0/99 | nonce_replay |
| Spent nonce replays | 100 | 0 | 0/100 | nonce_replay |
| INR velocity burst | 16 | 2 | 0/14 | velocity_circuit_breaker |
| Expired TTL | 16 | 0 | 0/16 | mandate_expired |
| Altered ceiling | 16 | 0 | 0/16 | mandate_signature_invalid |
| Signed incorrect payee hash | 16 | 0 | 0/16 | payee_hash_mismatch |
| Execution payee swap | 16 | 0 | 0/16 | payee_hash_mismatch |

Run from the repository root with backend and dev dependencies installed.

`python benchmarks/run_enterprise_benchmark.py`
