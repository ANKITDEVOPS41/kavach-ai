# KAVACH v3.0 · Payment & Agent Firewall

**Check what was authorized against what will actually happen.** An agent can have permission to spend $1,850 on AWS and still attempt to pay a different merchant. KAVACH checks that difference before the payment tool runs, records its decision and returns a signed receipt.

Team FusionX · BIMTECH × Reskilll Build to Lead Challenge · Fintech & Digital Payments

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/ANKITDEVOPS41/kavach-ai)

| Who uses it | Decision before execution |
| --- | --- |
| Indian bank or UPI payment service provider | Flag a collect request presented as a push payment. Show the beneficiary's path to a suspected mule and require independent review. |
| Enterprise agent platform | Bind a tool call to an approved payee, cart, currency, ceiling and time window. Reject changed instructions and reused mandates. |
| Fleet or compute operator | Limit machine spending across a rolling minute and expose the exact circuit-breaker reason. |

This is a synthetic preauthorization demonstrator. It moves no money. Rail names describe the incoming payment context. The demo uses local rules and a seeded risk network, with no connection to NPCI, RBI, DPIP or merchant acquiring systems. Its thresholds are illustrative. It makes no certification or protocol-conformance claim.

## Try it in three minutes

Install Python 3.12, Node.js 22 and npm. From the repository root on Windows, run the launcher.

```powershell
.\start.ps1 -Install -Demo
```

On a fresh checkout the launcher creates a local environment and a private JWT secret. On subsequent starts use `.\start.ps1 -Demo`. The Vite console at [localhost:5173](http://127.0.0.1:5173) proxies to [FastAPI](http://127.0.0.1:8000/docs). Neither Ollama nor a Gemini account is needed. Use a dedicated synthetic database. If reusing a v2 installation, back up the SQLite database and existing signing key together before the first upgrade.

1. Select **Security Operator**. Run the four presets in **Payment & Agent Firewall**. Edit the execution amount or payee with the pencil button. The original mandate stays unchanged.
2. Select the UPI hold, then **CFO / Trusted Approver**. Check the graph, record an independent review note and release or reject. The same hold appears in **Approval Queue**.
3. Switch to **Compliance Auditor**. Open **Cryptographic Ledger**, verify signatures, export the bundle and try the isolated tamper lab locally. Verify that restoring the copy leaves the primary ledger intact.
4. Open **SDK & API Playground** as operator. Send an edited execution, inspect the returned JSON and download the transaction proof.

| Preset | Expected first result | Reason |
| --- | --- | --- |
| ₹24,500 UPI collect request | `STEP_UP_HOLD` | Direction mismatch, high-value new payee, two-hop mule path, shared device and concentrated flows |
| $1,850 agent checkout | `HARD_BLOCK` | The signed AWS payee differs from the proposed offshore payee |
| $3,200 GPU billing burst | `HARD_BLOCK` | The proposed debit alone exceeds the $2,500 rolling cap. Prior accepted and held debits also count. |
| ₹350 metro fare | `ALLOW` | Trusted payee, matching intent, normal velocity |

Results reflect prior traffic. Repeated submissions can trip the velocity rule. One-click roles simulate separate accounts, so a public judge demo cannot establish independent human identity.

## Integrate v3

Read the [architecture RFC](docs/ARCHITECTURE_RFC.md) and [security model](docs/SECURITY_MODEL.md) before enabling enforcement. The SDKs build from this checkout. Use a private, non-demo API with a scoped key. `KAVACH_URL` is the service origin and `KAVACH_API_KEY` stays on the server.

### Python · kavach-sdk and MCP 2026-07-28

Install with `python -m pip install ./sdk/python`. The host supplies the approved `mandate`, the incoming `request` and its `dispatch` callback. Register every payment tool that needs a guard. Unprotected tools pass through.

```python
import os
from kavach_sdk import KavachClient, MCPPaymentGuard
with KavachClient(os.environ["KAVACH_API_KEY"], base_url=os.environ["KAVACH_URL"]) as client:
    guard = MCPPaymentGuard(client, mandate_provider=mandate, rail="OPENAI_ACP", verify_receipt=True)
    response = guard.handle(request, dispatch)
```

### TypeScript · @kavach/sdk checkout and x402

Run `npm ci && npm run build` in `sdk/typescript` and install that directory into the Node host. Supply `approvedOrderMandate` from authenticated order state. Mount the exported middleware on the corresponding routes. The x402 profile challenges for authorization only.

```ts
import { KavachClient, createCheckoutGuard, createX402Guard } from '@kavach/sdk'
const apiKey = process.env.KAVACH_API_KEY!
const client = new KavachClient({ apiKey, baseUrl: process.env.KAVACH_URL! })
export const checkout = createCheckoutGuard(client, { mandateProvider: approvedOrderMandate })
export const compute = createX402Guard(client, { amount: 5, currency: 'USD', payee: 'merchant:gpu-compute' })
```

### Offline Merkle and JWKS verification

Collect the bundle, proof and separately authenticated key ring as described in the [audit guide](docs/SECURITY_MODEL.md#offline-audit). Use a bundle that includes the checkpoint. Disconnect before running these commands with backend dependencies installed.

```sh
python scripts/verify_audit_chain.py --help
python scripts/verify_audit_chain.py bundle.json --jwks jwks.json
python scripts/verify_audit_chain.py --proof proof.json --jwks jwks.json
python scripts/verify_audit_chain.py bundle.json --jwks jwks.json --proof proof.json
python scripts/verify_audit_chain.py bundle.json --jwks jwks.json --checkpoint earlier-export.json
```

## Measured engine performance

[Run report](benchmarks/BENCHMARK_REPORT.md) · [Machine-readable results](benchmarks/results.json) · [Reproduction script](benchmarks/run_enterprise_benchmark.py)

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

### Adversarial checks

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

## Architecture

```mermaid
flowchart LR
  UI[Console or payment adapter] --> Auth[FastAPI, JWT roles and scoped keys]
  Auth --> M[Issue signed mandate]
  M --> Gate[Verify signature, TTL, nonce, payee, cart and limits]
  Gate --> Risk[Score intent drift, graph, trust and velocity]
  Risk --> Decision{Enforce}
  Decision -->|Hold| Q[Review queue]
  Q -->|Independent reviewer| Ledger
  Decision -->|Allow or block| Ledger[Ed25519 signed audit chain]
  Ledger --> Proof[Decision and exportable evidence]
  Auth --> Text[Text inspection and DLP]
  Text --> Policy[Versioned policy and approval]
  Policy --> Ledger
  Policy -->|Approved sanitized text only| Cloud[Optional Gemini draft]
```

The original six SOC views remain available by role. Payment controls live in `backend/app/core/payment_firewall.py`. Policy Studio versions the **text gateway** rules. Payment thresholds are separate. SQLite WAL is single-instance storage. Startup extends the known v2 audit event constraint in a transaction and preserves signed receipt bytes. It adds `payment_events` for the proof, measurements and single-use nonce.

## Mandates and integration

Use a scoped tenant key via `X-API-Key` or Bearer authorization, or an eligible role JWT. The demo uses `POST /api/v1/auth/demo-launch` and rejects tenant keys. Private tenant provisioning is covered in the [operator runbook](docs/SECURITY_MODEL.md).

| Under `/api/v1/payments` | Use |
| --- | --- |
| `GET /scenarios` and `GET /mule-graph` | Synthetic intents, proposed executions and example network |
| `POST /mandates/issue` | Operator signs the approved intent |
| `POST /verify` | Same operator submits `{"mandate": ..., "execution": ...}` once |
| `GET /transactions` | Filter by `tx_id`, `decision`, `offset` and `limit`. Employees see their own checks. |
| `POST /transactions/{tx_id}/decision` | A different approver submits `{"approve":true,"note":"Confirmed by callback"}` |
| `GET /metrics` | Screened volume by currency, counts, rail distribution, measured p50/p95 and chain status |
| `GET /policy` and `POST /policy` | Inspect tenant rules and apply a scoped, signed policy update |
| `POST /transactions/{tx_id}/replay` | Re-evaluate one historical check with an auditor key |

Outside the payments prefix, `POST /api/v1/policies/simulate` compares policies without changing live decisions. In **Policy replay**, try the built-in stress batch before enabling live controls. Under SHADOW an evaluated block or hold has effective action ALLOW. Keep real enforcement independent during observation.

The signed intent includes `mandate_id`, authenticated `issuer_id`, `ledger_id`, `actor_type` (human UPI, AI agent or M2M node), `actor_id`, `protocol` (`UPI`, `FIDO_AP2`, `OPENAI_ACP`, `X402_M2M`), `payee_id`, `payee_hash`, `cart_hash`, `intent` (push/collect), `max_amount`, `currency` (INR/USD), `issued_at_ms`, `ttl_seconds` and a random nonce. KAVACH signs the SHA-256 digest of its canonical JSON with an Ed25519 payment domain. The service signs on behalf of the authenticated issuer. A real adapter must establish the payer's consent and ownership of the declared actor **before** requesting issuance.

Use the original signed mandate when checking a tool call. Never issue a new mandate from the tool's proposed execution. Allow execution only on `ALLOW`. Stop on transport errors, holds or blocks. Query an existing hold by transaction ID instead of replaying its nonce. A held payment has a two-second cooling period in demo mode and 60 seconds otherwise. Review is refused after expiry. Amount comparisons use integer paise or cents. A new beneficiary above ₹10,000 or $500 adds 40 risk points. The 60-second rolling limits are eight attempts that count toward spend, ₹200,000 or $2,500 per issuer and actor.

Protected volume is the sum of screened attempts, including blocked attempts. A block is a policy decision. It does not establish fraud or loss. `latency_ms` covers stages A–C including receipt signing and append. `integrity_ms` covers the preceding ledger and history checks. HTTP time additionally includes authentication, database connections, commit and transport. The current history scan grows with ledger size. Load-test representative volumes before setting latency targets.

## Text classifier and offline verification

`KAVACH_CLASSIFIER_MODE=deterministic` is the default. It uses local injection, redaction, residual and heuristic checks. `ollama` requires the configured model and fails closed on failure. `hybrid` runs local rules first and falls back only on a connection failure after those checks pass. Signed inspection receipts record the actual engine. The historical Ollama run blocked sanitized PAN/Aadhaar and two secret fixtures (P02, S01, S02). The deterministic run passes those cases while still rejecting raw or mixed sensitive input.

The [CI workflow](.github/workflows/ci-cd.yml) runs backend tests with SQLite and PostgreSQL, both SDK suites, frontend type checking, unit tests, build and Playwright smoke tests. For local browser checks, install the backend dependencies, run `npm ci` in `frontend`, then `npx playwright install chromium` and `npm run test:e2e`. The smoke tests use disposable loopback APIs. Set `KAVACH_TEST_PYTHON` to choose the interpreter.

The audit CLI also accepts `--public-key trusted-key.json` or PEM for a full export. The transaction download in the console differs from `GET /api/v1/audit/{seq}/proof`. Retain independent signed exports to detect rollback.

## Deploy the evaluation build in five steps

1. **Configure the deployment gate.** Protect `main` with required `backend`, `sdks` and `frontend` checks. For an existing service, turn off Render auto-deploy before merging. Configure GitHub secret `RENDER_DEPLOY_HOOK_URL` and variable `RENDER_SERVICE_URL` (HTTPS origin). After the three jobs pass on a push to `main`, CI invokes the [Render deploy hook](https://render.com/docs/deploy-hooks) for that SHA. It checks `/healthz` and `/.well-known/jwks.json` against the [running revision](https://render.com/docs/environment-variables). Without the hook the deploy step reports a skip. For a new service configure these values after initial provisioning.

2. **Choose the frontend domain.** From the repository root run `npx vercel link --cwd frontend`. Select a Vite project and its production domain in Vercel. For example, a project assigned `kavach-demo.vercel.app` uses the origin `https://kavach-demo.vercel.app`. No trailing slash.

3. **Create the [Render Blueprint](https://dashboard.render.com/blueprints).** Apply `render.yaml` to reviewed `main`. Use the exact frontend origin for `KAVACH_CORS_ORIGINS`. Render generates the JWT secret. Verify `curl.exe -fsS https://YOUR-SERVICE.onrender.com/healthz` and complete step 1. Check the [Blueprint settings](https://render.com/docs/blueprint-spec) for automatic deploys. The included Docker image also serves the console directly.

4. **Deploy the console.** Replace the service URL with the actual one. From the repository root, run these commands.

   ```powershell
   npx vercel env add VITE_API_BASE_URL production --cwd frontend
   # Enter https://YOUR-SERVICE.onrender.com/api/v1 at the prompt.
   npx vercel --prod --cwd frontend
   ```

   The build uses `npm run build`, output `dist` and [SPA rewrites](https://vercel.com/docs/frameworks/frontend/vite#using-vite-to-make-spas) in `frontend/vercel.json`. Rebuild whenever the public API URL changes. For a same-origin reverse proxy set `VITE_API_BASE_URL=/api` and forward `/api/v1` to FastAPI.

5. **Check the deployed pair.** Run the following in PowerShell with the actual domains. Confirm that the browser can reload `/firewall` and run the four scenarios. If the assigned domain changed, update Render's origin list.

   ```powershell
   curl.exe -i -H "Origin: https://YOUR-PROJECT.vercel.app" https://YOUR-SERVICE.onrender.com/api/v1/auth/demo-status
   Start-Process https://YOUR-PROJECT.vercel.app/firewall
   ```

## Operating boundaries

- The included Blueprint intentionally creates a **public synthetic demo**. Anyone can select an auditor or approver. The tamper lab requires loopback and both demo flags. Gemini dispatch is disabled in demo mode. Use no real data or provider credentials there.
- For a private installation, set both demo flags false, use a separate database and provision distinct people with `python -m app.core.auth bootstrap --email name@example.com --role EMPLOYEE` from `backend/`. Repeat with `APPROVER` and `AUDITOR`. Each command prompts for a password. Add a server-side Gemini key only if approved text drafting is required.
- The Docker image uses Python 3.12, UID 10001 and one Uvicorn worker. It reads `PORT` (default 8000). With no disk, SQLite and the signing key live under `/tmp/kavach-runtime` and may disappear on restart or redeploy. For persistence mount a private, service-owned directory, set `KAVACH_STORAGE_ROOT` to it, and back up both `db/` and `keys/`. Never silently replace a missing key for an existing ledger. Railway can run this Dockerfile with the same variables.
- Use exact HTTPS origins separated by commas. `KAVACH_ALLOW_VERCEL_PREVIEWS=true` permits all single-label Vercel subdomains. Leave it off for private installations. Never expose JWT secrets, provider credentials or private keys as Vite variables.
- A bank or enterprise pilot needs authenticated actor enrollment, independently managed signing keys and checkpoints, real risk feeds, capacity testing, a review of data retention, and payment-provider integration. The demo graph cannot identify a real mule account.

The [v2 specification](PRD_KAVACH_AI.md) documents the original text controls. The preserved prototypes under `legacy/` are excluded from launch, tests and Docker.

Built by Team FusionX · C. V. Raman Global University, Bhubaneswar
