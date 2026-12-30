PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = 5000;
CREATE TABLE IF NOT EXISTS users (
 id TEXT PRIMARY KEY,
 email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('EMPLOYEE','APPROVER','AUDITOR')),
 enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
 is_demo INTEGER NOT NULL DEFAULT 0 CHECK(is_demo IN (0,1)),
 created_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS policies (
 id TEXT PRIMARY KEY,
 profile_name TEXT NOT NULL,
 version INTEGER NOT NULL CHECK(version >= 1),
 document_json TEXT NOT NULL CHECK(json_valid(document_json)),
 policy_hash TEXT NOT NULL UNIQUE CHECK(length(policy_hash)=64),
 created_by TEXT REFERENCES users(id),
 created_at_ms INTEGER NOT NULL,
 UNIQUE(profile_name,version)
);
CREATE TABLE IF NOT EXISTS settings (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 active_policy_id TEXT NOT NULL REFERENCES policies(id),
 ledger_id TEXT NOT NULL UNIQUE,
 key_id TEXT NOT NULL CHECK(length(key_id)=64)
);
CREATE TABLE IF NOT EXISTS requests (
 id TEXT PRIMARY KEY,
 submitter_id TEXT NOT NULL REFERENCES users(id),
 idempotency_key TEXT NOT NULL,
 input_fingerprint TEXT NOT NULL CHECK(length(input_fingerprint)=64),
 policy_id TEXT NOT NULL REFERENCES policies(id),
 policy_hash TEXT NOT NULL CHECK(length(policy_hash)=64),
 state TEXT NOT NULL CHECK(state IN ('SUBMITTED','BLOCKED_PRECHECK','BLOCKED_LOCAL_AI','BLOCKED_POLICY','PENDING_APPROVAL','REJECTED_BY_HUMAN','EXPIRED','APPROVED_ROUTING','COMPLETED','BLOCKED_OUTPUT_GUARDRAIL','CLOUD_ERROR','INTERNAL_ERROR')),
 decision TEXT CHECK(decision IN ('ALLOW','REDACT','BLOCK')),
 sanitized_payload TEXT,
 payload_hash TEXT CHECK(payload_hash IS NULL OR length(payload_hash)=64),
 spans_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(spans_json)),
 redactions_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(redactions_json)),
 reasons_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(reasons_json)),
 local_risk TEXT CHECK(local_risk IN ('safe','sensitive','prohibited','uncertain','unavailable')),
 latency_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(latency_json)),
 reviewer_id TEXT REFERENCES users(id),
 review_note TEXT,
 reviewed_at_ms INTEGER,
 expires_at_ms INTEGER,
 cloud_attempted INTEGER NOT NULL DEFAULT 0 CHECK(cloud_attempted IN (0,1)),
 provider_response_received INTEGER NOT NULL DEFAULT 0 CHECK(provider_response_received IN (0,1)),
 proposal_json TEXT CHECK(proposal_json IS NULL OR json_valid(proposal_json)),
 output_hash TEXT CHECK(output_hash IS NULL OR length(output_hash)=64),
 created_at_ms INTEGER NOT NULL,
 updated_at_ms INTEGER NOT NULL,
 UNIQUE(submitter_id,idempotency_key),
 CHECK(reviewer_id IS NULL OR reviewer_id <> submitter_id),
 CHECK((sanitized_payload IS NULL) = (payload_hash IS NULL)),
 CHECK(state <> 'PENDING_APPROVAL' OR (expires_at_ms IS NOT NULL AND sanitized_payload IS NOT NULL AND decision IN ('ALLOW','REDACT'))),
 CHECK(cloud_attempted=0 OR (reviewer_id IS NOT NULL AND reviewed_at_ms IS NOT NULL AND state IN ('APPROVED_ROUTING','COMPLETED','BLOCKED_OUTPUT_GUARDRAIL','CLOUD_ERROR'))),
 CHECK(state <> 'COMPLETED' OR (proposal_json IS NOT NULL AND output_hash IS NOT NULL AND cloud_attempted=1)),
 CHECK(state='COMPLETED' OR proposal_json IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_requests_state_ttl ON requests(state,expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_requests_owner ON requests(submitter_id,created_at_ms DESC);
CREATE TABLE IF NOT EXISTS audit_ledger (
 seq INTEGER PRIMARY KEY CHECK(seq >= 1),
 request_id TEXT REFERENCES requests(id),
 event_type TEXT NOT NULL CHECK(event_type IN ('SUBMISSION','INSPECTION','APPROVAL','REJECTION','EXPIRATION','CLOUD_INTENT','CLOUD_EXECUTION','RECOVERY','POLICY_UPDATE','POLICY_ACTIVATION','DEMO_ROLE_SWITCH','BENCHMARK_COMPLETION','PAYMENT_ISSUE','PAYMENT_VERIFY','PAYMENT_REVIEW')),
 actor_id TEXT REFERENCES users(id),
 policy_id TEXT REFERENCES policies(id),
 timestamp_ns TEXT NOT NULL,
 canonical_body TEXT NOT NULL CHECK(json_valid(canonical_body)),
 previous_hash TEXT NOT NULL CHECK(length(previous_hash)=64),
 receipt_hash TEXT NOT NULL UNIQUE CHECK(length(receipt_hash)=64),
 ed25519_signature TEXT NOT NULL,
 key_id TEXT NOT NULL CHECK(length(key_id)=64)
);
CREATE INDEX IF NOT EXISTS idx_audit_request ON audit_ledger(request_id,seq);
CREATE INDEX IF NOT EXISTS idx_audit_event ON audit_ledger(event_type,seq);
CREATE TABLE IF NOT EXISTS benchmark_runs (
 id TEXT PRIMARY KEY,
 actor_id TEXT NOT NULL REFERENCES users(id),
 policy_id TEXT NOT NULL REFERENCES policies(id),
 policy_hash TEXT NOT NULL CHECK(length(policy_hash)=64),
 mode TEXT NOT NULL CHECK(mode='LIVE_LOCAL'),
 state TEXT NOT NULL CHECK(state IN ('RUNNING','COMPLETED','INTERRUPTED','ERROR')),
 fixture_ids_json TEXT NOT NULL CHECK(json_valid(fixture_ids_json)),
 total INTEGER NOT NULL CHECK(total BETWEEN 1 AND 12),
 started_at_ms INTEGER NOT NULL,
 finished_at_ms INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_single_benchmark ON benchmark_runs(state) WHERE state='RUNNING';
CREATE TABLE IF NOT EXISTS benchmark_results (
 run_id TEXT NOT NULL REFERENCES benchmark_runs(id),
 fixture_id TEXT NOT NULL,
 expected_decision TEXT NOT NULL CHECK(expected_decision IN ('ALLOW','REDACT','BLOCK')),
 actual_decision TEXT CHECK(actual_decision IN ('ALLOW','REDACT','BLOCK')),
 passed INTEGER NOT NULL CHECK(passed IN (0,1)),
 zero_leak INTEGER NOT NULL CHECK(zero_leak IN (0,1)),
 redactions_json TEXT NOT NULL CHECK(json_valid(redactions_json)),
 reasons_json TEXT NOT NULL CHECK(json_valid(reasons_json)),
 latency_json TEXT NOT NULL CHECK(json_valid(latency_json)),
 PRIMARY KEY(run_id,fixture_id)
);
PRAGMA user_version=2;
