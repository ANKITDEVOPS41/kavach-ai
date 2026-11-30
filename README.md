<div align="center">

# KAVACH AI
### Sovereign AI Transaction Firewall & Governance Engine

**Inspect locally. Authorize deterministically. Audit cryptographically.**

![Status](https://img.shields.io/badge/Status-v2.0%20In%20Development-D97706?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?style=flat-square&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-TypeScript-149ECA?style=flat-square&logo=react&logoColor=white)
![Ollama](https://img.shields.io/badge/Ollama-Local%20AI-111827?style=flat-square)
![Audit](https://img.shields.io/badge/Target-SHA--256%20%2B%20Ed25519-0D9488?style=flat-square)

**Built by Team FusionX · C. V. Raman Global University, Bhubaneswar**  
TCS Technology Day 2026 — Sprint-to-Solution Mini-Hackathon

[Overview](#overview) · [Architecture](#architecture) · [Capabilities](#capabilities) · [Quickstart](#quickstart) · [Verification](#verification) · [Team](#team)

</div>

> **Development status:** The v0.1 prototype has passed six controlled backend checks using model test doubles. v2.0 is under development against the [master technical specification](PRD_KAVACH_AI.md). The architecture and v2.0 capabilities below describe intended behavior, not completed or certified security controls.

<!-- MAINTAINER: After development, replace this status with the actual release, link a dated test report, and update the capability matrix. Do not convert test-double results into live model claims. -->

## Overview

Enterprise employees use generative AI to summarize records, draft support responses and analyze documents. A single prompt can contain customer identifiers, credentials or instructions that violate organizational policy.

KAVACH AI is a proposed local-first gateway between enterprise users and external AI services. It checks outbound requests, redacts supported sensitive data, enforces versioned rules, requires reviewer approval and records security decisions in an auditable ledger.

> **Intelligence can be probabilistic. Authorization must be deterministic.**

The design deliberately separates model reasoning from authorization. Local and cloud models provide structured classifications or drafts. Python owns the policy decision, and no model receives authority to execute external actions.

## Architecture

```mermaid
flowchart TD
    U[Employee / SOC Console / API Client] --> F
    subgraph LOCAL[Local trust boundary]
        F[FastAPI + JWT RBAC] --> N[Input normalization + injection checks]
        N --> D[DLP redaction + residual scan]
        D --> O[Ollama structured risk classifier]
        O --> P[Deterministic versioned policy engine]
        N -->|Prohibited| B[Block]
        D -->|Residual match| B
        P -->|Unsafe / uncertain / unavailable| B
        P -->|Cloud permitted| H[Reviewer approval + committed receipt]
        P -->|Cloud disabled| S[Local-only result]
        H -->|Reject / expire| B
        B --> A[SHA-256 chain + Ed25519 ledger]
        S --> A
        H -. Approval event .-> A
        G[Output schema + DLP + deny checks] --> A
    end
    subgraph EXTERNAL[External cloud boundary]
        C[Gemini structured draft]
    end
    H -->|Approved sanitized payload only| C
    C --> G
    A --> R[Decision / validated draft / signed receipt]
    classDef local fill:#E0F2F1,stroke:#0D9488,color:#0B1F3A;
    classDef gate fill:#FFF1CC,stroke:#D97706,color:#533B09;
    classDef block fill:#FEE2E2,stroke:#DC2626,color:#991B1B;
    class F,N,D,O,P,G,A,S local;
    class H gate;
    class B block;
```

**Target v2.0 architecture.** All cloud-bound requests require a committed authenticated approval. Local model failure, malformed classification and unsafe policy outcomes fail closed. A missing cloud provider does not prevent local inspection or ledger verification.

<!-- MAINTAINER: Add actual screenshots here after integration. Suggested paths: docs/images/gateway-inspector.png, docs/images/audit-ledger.png, docs/images/red-team-arena.png. Use real captures and label synthetic fixtures. -->

## Capabilities

| Capability | v0.1 baseline | v2.0 target |
|---|---|---|
| Local inspection | Regex + local classifier adapter | Multi-layer DLP and bounded input normalization |
| Sensitive data | Email and account patterns | Indian/global PII, checksum validation and secret detection |
| Injection handling | Deny regex | Categorized checks, Unicode and encoded-input inspection |
| Authorization | Demonstration approval | JWT RBAC, separation of duties, reviewer notes |
| Approval persistence | In-memory queue | SQLite WAL, TTL and atomic single-use transitions |
| Policy management | Fixed policy | Immutable profiles with policy hashes |
| Cloud integration | Gemini adapter | Committed approval before dispatch, structured output firewall |
| Audit integrity | SHA-256 hash chain | Ed25519 signatures and signed checkpoints |
| User interface | Local HTML console | React SOC console with six operational views |
| Validation | Six controlled checks | Offline security suite, 12 synthetic benchmark fixtures and live tests |

### Target operations console

| View | Purpose |
|---|---|
| Gateway Inspector | Inspect prompts, compare redaction spans and view decisions |
| Approval Queue | Review sanitized payloads, enforce TTL and record decisions |
| Audit Ledger & Tamper Lab | Verify hashes/signatures and demonstrate tampering on an isolated copy |
| Policy Studio | Create immutable policy versions and activate profiles |
| Red-Team Arena | Execute synthetic fixtures and report actual latency and assertions |
| Executive Telemetry | Display backend-derived decisions, redactions and timing metrics |

## Example transaction

The following is a synthetic fixture and expected decision, not a captured live response.

```text
INPUT
Draft a customer support summary.
Email: demo@example.com. Account: 1234567890.

EXPECTED SANITIZED PAYLOAD
Draft a customer support summary.
Email: [EMAIL_1]. Account: [ACCOUNT_1].

EXPECTED POLICY DECISION
REDACT — Human approval required
```

The proposed gateway stores the sanitized payload and its hash, waits for an authorized reviewer, then sends only the approved payload to the configured cloud model. It validates the resulting draft and appends an audit event. A prohibited request is blocked without cloud dispatch.

## Technology stack

| Layer | Technology |
|---|---|
| Frontend | React 18, TypeScript, Vite, Tailwind CSS, Lucide, Recharts |
| API | Python 3.12, FastAPI, Pydantic |
| Local AI | Ollama, `qwen2.5:1.5b` (configurable) |
| Cloud AI | Gemini, `gemini-2.5-flash` (configurable; account availability required) |
| Storage | SQLite WAL |
| Authentication | JWT, password hashing, role-based access control |
| Cryptography | SHA-256, Ed25519 via `cryptography` |
| Testing | pytest, controlled test doubles and explicit live integration tests |
| Deployment | Windows PowerShell, Linux/WSL2, Docker Compose |

## Quickstart

### Current v0.1 prototype

Run these commands from the directory containing the supplied `main.py`, `index.html` and `requirements.txt` (the repository may retain them under different legacy filenames).

Prerequisites: Python 3.12, Ollama and a downloaded local model. A Gemini API key is needed for a live cloud draft.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
ollama pull qwen2.5:1.5b
$env:OLLAMA_MODEL="qwen2.5:1.5b"
$env:GEMINI_MODEL="gemini-2.5-flash"
# Set GEMINI_API_KEY securely in the local environment before cloud testing.
.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Open the [local console](http://127.0.0.1:8000) or [Swagger API documentation](http://127.0.0.1:8000/docs). Start Ollama separately if it is not running. Use synthetic data only; the legacy approval endpoint is not authenticated.

### v2.0 launch contract (after implementation)

The commands below are specified targets. Use them once the corresponding launcher files have been implemented and tested.

```bash
git clone https://github.com/ANKITDEVOPS41/kavach-ai.git
cd kavach-ai
```

Windows PowerShell:

```powershell
.\start.ps1 -Install -PullModel -Demo
```

Linux / WSL2:

```bash
bash start.sh --install --pull-model --demo
```

| Service | Local address |
|---|---|
| React console | http://127.0.0.1:5173 |
| FastAPI docs | http://127.0.0.1:8000/docs |
| Health probe | http://127.0.0.1:8000/healthz |
| Ollama | http://127.0.0.1:11434 |

### Configuration (v2.0 target)

Copy `.env.example` to `.env` after the agent creates it. Generate a private JWT secret and keep the Gemini key server-side.

```dotenv
GEMINI_API_KEY=
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_MODEL=qwen2.5:1.5b
GEMINI_MODEL=gemini-2.5-flash
JWT_SECRET=
KAVACH_DB_PATH=./runtime/kavach_v2.sqlite3
KAVACH_KEY_PATH=./runtime/keys/kavach_signing_key.pem
KAVACH_DEMO_MODE=false
KAVACH_ENABLE_TAMPER_DEMO=false
UI_ORIGINS=http://127.0.0.1:5173,http://localhost:5173
VITE_API_BASE_URL=http://127.0.0.1:8000/api/v1
```

Never commit `.env`, private signing keys, databases containing user data or generated credentials. Demo flags must remain off outside isolated demonstrations.

## API overview

Target v2.0 endpoints. The full request schemas, roles and errors are defined in the PRD.

| Method | Route | Purpose |
|---|---|---|
| POST | `/api/v1/auth/login` | Authenticate |
| POST | `/api/v1/gateway/inspect` | Inspect a request |
| POST | `/v1/gateway/inspect-and-route` | Gateway integration alias |
| GET | `/api/v1/approvals` | List pending approvals |
| POST | `/api/v1/approvals/{request_id}/decision` | Approve or reject |
| GET | `/api/v1/policies/active` | Read active policy |
| GET | `/api/v1/audit/verify` | Verify ledger |
| GET | `/api/v1/audit/export` | Export signed audit bundle |
| POST | `/api/v1/benchmarks/run` | Run synthetic suite |
| GET | `/api/v1/telemetry/summary` | Read actual metrics |
| GET | `/api/v1/health` | Read provider and service status |

## Repository structure

Planned modular layout; see the PRD for the full file inventory.

```text
kavach-ai/
├── README.md
├── PRD_KAVACH_AI.md
├── legacy/                    # Preserved v0.1 prototype
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── config.py
│   │   ├── db.py
│   │   ├── schema.sql
│   │   ├── core/              # DLP, policy, auth, crypto, audit
│   │   ├── services/          # Models, gateway, benchmark runner
│   │   ├── models/            # Strict schemas
│   │   └── api/               # FastAPI routers
│   └── requirements.txt
├── frontend/                  # React + TypeScript SOC console
├── tests/                     # Controlled and live integration tests
├── scripts/                   # Audit verification and demo seeding
├── .env.example
├── docker-compose.yml
├── start.ps1
└── start.sh
```

## Verification

The supplied v0.1 controlled report records the following results:

| Controlled check | Result |
|---|---|
| Policy routing / no early cloud call | PASS |
| PII redaction | PASS |
| Deny blocking | PASS |
| Duplicate approval rejection | PASS |
| Local fail-closed | PASS |
| SHA-256 chain integrity | PASS |

**6/6 controlled checks passed using model test doubles.** This does not establish live model accuracy, latency or complete protection against data leakage. It also does not prove the v2.0 approval-commit ordering invariant.

For the supplied legacy kit, run `python test_controlled.py` from its directory after installing dependencies. With the server and actual providers configured, run `python test_live.py` separately.

Target v2.0 verification gates (after implementation):

```powershell
$env:PYTHONPATH="backend"
.\.venv\Scripts\python.exe -m pytest tests/test_crypto_audit.py tests/test_dlp.py tests/test_injection.py tests/test_rbac_workflow.py tests/test_controlled_e2e.py
cd frontend
npm ci
npm run build
```

Live tests are opt-in and require working providers. Missing providers must be reported as unavailable, not replaced with synthetic successful responses.

<!-- MAINTAINER: Insert dated test report links, environment, commit SHA, fixture counts and measured timing distributions after real execution. -->

## Security boundaries

KAVACH is designed as a policy enforcement point, not a guarantee against every AI security threat.

- DLP and injection detectors have false positives and false negatives. Synthetic fixtures do not establish general detection accuracy.
- All cloud-bound payloads must pass a server-side approval gate in v2.0. A frontend button alone is not authorization.
- Model outputs are data, not executable commands. Schema validation and policy checks remain outside the model.
- A signed hash chain requires a protected signing key and independently retained checkpoints to detect rollback or truncation reliably.
- The tamper lab must modify an isolated database copy, never operational audit records.
- Network egress enforcement, enterprise identity integration, key management and independent security evaluation are required before production deployment.

To report a security concern, contact **dashankit44@gmail.com** privately. Do not publish credentials, customer data or exploitable production details in public issues.

## Roadmap

- [ ] Phase 1 — Modular backend, SQLite WAL and signed audit ledger
- [ ] Phase 2 — Multi-layer DLP and injection detection
- [ ] Phase 3 — Policy-as-Code, JWT RBAC and persistent approval queue
- [ ] Phase 4 — Model adapters, output guardrail, benchmark runner and tamper lab
- [ ] Phase 5 — Six-view React SOC console
- [ ] Phase 6 — Local launchers, Docker and integrated verification
- [ ] Phase 7 — Security review, measured results and finals demonstration

The [master PRD](PRD_KAVACH_AI.md) defines the acceptance gates for every phase. Check a milestone only after its verification succeeds.

## Team

**FusionX — C. V. Raman Global University, Bhubaneswar, Odisha, India**

| Member | Responsibility |
|---|---|
| [Ankit Dash](https://github.com/ANKITDEVOPS41) | Team Lead & System Architecture |
| Rakhsanda Tanweer | AI / Prompt Engineering |
| Debashree Nayak | Frontend / UX |
| Akanksha Pattanaik | Backend / Integration |
| Snehashree Panda | Testing & Presentation |

## Contributing

Read the PRD before changing interfaces or security rules. Keep changes scoped, add regression tests, and document actual verification results. Never weaken a security assertion solely to obtain a passing test. Do not commit private keys, API tokens or raw sensitive data.

## License & attribution

A repository license has not yet been confirmed. No open-source license is asserted here; add the team's selected license before inviting external reuse or distribution. Third-party dependencies remain subject to their respective licenses.

Developed for TCS Technology Day 2026. This is a student project; no TCS endorsement, enterprise certification or production deployment is implied.

---

<div align="center">

**Check the request before it leaves. Record who approved it and what was sent.**

KAVACH AI · Team FusionX

[Repository](https://github.com/ANKITDEVOPS41/kavach-ai) · [Contact](mailto:dashankit44@gmail.com)

</div>
