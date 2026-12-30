# KAVACH v2.5 · Payment & Agent Firewall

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

## Architecture

```mermaid
flowchart LR
  UI[Console or payment adapter] --> Auth[FastAPI and JWT roles]
  Auth --> M[Issue signed mandate]
  M --> Gate[Verify signature, TTL, nonce, payee, cart and limits]
  Gate --> Risk[Score intent drift, graph, trust and velocity]
  Risk --> Decision{Enforce}
  Decision -->|Hold| Q[SQLite review queue]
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

All payment endpoints require `Authorization: Bearer <JWT>`. Use the server-side `POST /api/v1/auth/login` endpoint for provisioned identities. In demo mode only, `POST /api/v1/auth/demo-launch` accepts `{"role":"EMPLOYEE"}`. Use `GET /api/v1/auth/demo-status` to discover availability. Tokens expire after 15 minutes.

| Under `/api/v1/payments` | Use |
| --- | --- |
| `GET /scenarios` and `GET /mule-graph` | Synthetic intents, proposed executions and example network |
| `POST /mandates/issue` | Operator signs the approved intent |
| `POST /verify` | Same operator submits `{"mandate": ..., "execution": ...}` once |
| `GET /transactions` | Filter by `tx_id`, `decision`, `offset` and `limit`. Employees see their own checks. |
| `POST /transactions/{tx_id}/decision` | A different approver submits `{"approve":true,"note":"Confirmed by callback"}` |
| `GET /metrics` | Screened volume by currency, counts, rail distribution, measured p50/p95 and chain status |

The signed intent includes `mandate_id`, authenticated `issuer_id`, `ledger_id`, `actor_type` (human UPI, AI agent or M2M node), `actor_id`, `protocol` (`UPI`, `FIDO_AP2`, `OPENAI_ACP`, `X402_M2M`), `payee_id`, `payee_hash`, `cart_hash`, `intent` (push/collect), `max_amount`, `currency` (INR/USD), `issued_at_ms`, `ttl_seconds` and a random nonce. KAVACH signs the SHA-256 digest of its canonical JSON with an Ed25519 payment domain. The service signs on behalf of the authenticated issuer. A real adapter must establish the payer's consent and ownership of the declared actor **before** requesting issuance.

Use the original signed mandate when checking a tool call. Never issue a new mandate from the tool's proposed execution. Allow execution only on `ALLOW`. Stop on transport errors, holds or blocks. Query an existing hold by transaction ID instead of replaying its nonce. A held payment has a two-second cooling period in demo mode and 60 seconds otherwise. Review is refused after expiry. Amount comparisons use integer paise or cents. A new beneficiary above ₹10,000 or $500 adds 40 risk points. The 60-second rolling limits are eight attempts that count toward spend, ₹200,000 or $2,500 per issuer and actor.

Protected volume is the sum of screened attempts, including blocked attempts. A block is a policy decision. It does not establish fraud or loss. `latency_ms` covers stages A–C including receipt signing and append. `integrity_ms` covers the preceding ledger and history checks. HTTP time additionally includes authentication, database connections, commit and transport. The current history scan grows with ledger size. Load-test representative volumes before setting latency targets.

## Text classifier and offline verification

`KAVACH_CLASSIFIER_MODE=deterministic` is the default. It uses local injection, redaction, residual and heuristic checks. `ollama` requires the configured model and fails closed on failure. `hybrid` runs local rules first and falls back only on a connection failure after those checks pass. Signed inspection receipts record the actual engine. The historical Ollama run blocked sanitized PAN/Aadhaar and two secret fixtures (P02, S01, S02). The deterministic run passes those cases while still rejecting raw or mixed sensitive input.

Run the release checks from the root.

```powershell
.\.venv-isolated\Scripts\python.exe -m pytest -v -rs
.\.venv-isolated\Scripts\python.exe scripts/smoke_payments.py
Set-Location frontend
npx tsc --noEmit
npm run test
npm run build
```

If the launcher created `.venv`, use its interpreter instead. The smoke test starts an isolated local API and checks all four scenarios, approval, twelve benchmark fixtures, tamper/restore and both outcomes of offline verification. It never touches the operational database.

Obtain the trusted public key separately from the auditor endpoint `GET /api/v1/audit/public-key`, verify its fingerprint through an independent channel and retain it with the ledger ID. Export `GET /api/v1/audit/export` using the ledger page. Run this command from the repository root.

```powershell
.\.venv-isolated\Scripts\python.exe scripts/verify_audit_chain.py kavach-audit.json --public-key trusted-key.json
```

The verifier also accepts an Ed25519 public PEM. Add `--checkpoint previous-export.json` to require a previously retained signed prefix. Exit code 0 means the chain, signatures and signed manifest verified. Keep checkpoints off the service to detect rollback. The per-transaction download contains the decision and receipt, while this CLI expects the complete ledger export. Timings are measured separately from the signed decision.

## Deploy the evaluation build in five steps

1. **Publish the reviewed branch.** From the repository root, inspect the staged paths and push the commit to the GitHub repository you control. The deployment badge uses the original repository. For a fork, select your fork in Render.

   ```powershell
   git add -- .dockerignore Dockerfile render.yaml .env.example README.md start.ps1 backend/app frontend scripts tests
   git diff --cached --check
   git diff --cached --stat
   git commit -m "Ship KAVACH v2.5 payment intent firewall and verification console"
   git push -u origin HEAD
   ```

2. **Choose the frontend domain.** From the repository root run `npx vercel link --cwd frontend`. Select a Vite project and its production domain in Vercel. For example, a project assigned `kavach-demo.vercel.app` uses the origin `https://kavach-demo.vercel.app`. No trailing slash.

3. **Create the [Render Blueprint](https://dashboard.render.com/blueprints).** Connect the pushed branch and apply `render.yaml`. Enter the exact frontend origin for `KAVACH_CORS_ORIGINS`. Render generates the signing secret for JWTs. Copy the resulting service URL. Verify it with `curl.exe -fsS https://YOUR-SERVICE.onrender.com/healthz`. The [Blueprint reference](https://render.com/docs/blueprint-spec) describes generated values and the initial prompt.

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
