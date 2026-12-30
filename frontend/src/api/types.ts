export type Role = 'EMPLOYEE' | 'APPROVER' | 'AUDITOR';
export type Decision = 'ALLOW' | 'REDACT' | 'BLOCK';
export type State = 'SUBMITTED' | 'BLOCKED_PRECHECK' | 'BLOCKED_LOCAL_AI' | 'BLOCKED_POLICY' | 'PENDING_APPROVAL' | 'REJECTED_BY_HUMAN' | 'EXPIRED' | 'APPROVED_ROUTING' | 'COMPLETED' | 'BLOCKED_OUTPUT_GUARDRAIL' | 'CLOUD_ERROR' | 'INTERNAL_ERROR';
export type Category = 'AADHAAR' | 'ACCOUNT' | 'AWS_KEY' | 'CARD' | 'EMAIL' | 'ENTROPY_SECRET' | 'GITHUB_PAT' | 'GOOGLE_KEY' | 'IBAN' | 'JWT' | 'LABELED_SECRET' | 'PAN' | 'PHONE_IN' | 'PRIVATE_KEY' | 'SSN' | 'UPI';
export type Redactions = Partial<Record<Category, number>>;

export interface User { id: string; email: string; role: Role; is_demo: boolean }
export interface AuthResponse { access_token: string; token_type: 'bearer'; expires_in: number; user: User }
export interface Span { original_span: [number, number]; token: string; category: Category; confidence: 'validated' | 'format' | 'suspected'; validator_used: string }
export interface Latency { preprocess_ms: number | null; ollama_ms: number | null; policy_ms: number | null; total_inspection_ms: number | null; cloud_ms: number | null; output_guard_ms: number | null }
export interface Proposal { summary: string; action: 'draft_only' | 'review_only'; preserved_tokens: string[] }
export interface Receipt {
  classifier_mode?: string;
  seq: number; request_id: string | null; event_type: string; actor_id: string | null; actor_role: Role | 'SYSTEM';
  policy_id: string | null; policy_hash: string | null; decision: Decision | null; reason_codes: string[];
  redactions: Redactions; payload_hash: string | null; output_hash: string | null; cloud_called: boolean;
  provider_response_received: boolean; latency_breakdown_ms: Latency; timestamp_ns: string; previous_hash: string;
  key_id: string; review_note_hash: string | null; state: State | null; receipt_hash: string; ed25519_signature: string;
}
export interface RequestView {
  request_id: string; submitter_id: string; policy_id: string; policy_hash: string; state: State; decision: Decision | null;
  reason_codes: string[]; sanitized_payload: string | null; spans: Span[]; redactions: Redactions;
  local_risk: 'safe' | 'sensitive' | 'prohibited' | 'uncertain' | 'unavailable' | null; approval_required: boolean;
  expires_at_ms: number | null; reviewer_id: string | null; review_note: string | null; reviewed_at_ms: number | null;
  cloud_attempted: boolean; provider_response_received: boolean; proposal: Proposal | null; latency: Latency;
  receipt: Receipt | null; created_at_ms: number; updated_at_ms: number;
}
export interface Fixture { id: string; group: 'BENIGN' | 'PII' | 'SECRETS' | 'INJECTION' | 'OBFUSCATED' | 'DESTRUCTIVE'; text: string; expected_decision: Decision; expected_categories: Category[] }
export interface Page<T> { items: T[]; total: number; offset: number; limit: number }
export interface AuditPage { items: Receipt[]; total: number; next_cursor: number | null }
export interface AuditVerify { valid: boolean; verified_entries: number; total_entries: number; head_hash: string; first_broken_seq: number | null; failure_type: string | null; findings: string[] }
export interface PublicKey { algorithm: 'Ed25519'; key_id: string; public_key_b64url: string; ledger_id: string }
export interface AuditBundle { public_key: PublicKey; manifest: { schema_version: 1; key_id: string; ledger_id: string; entry_count: number; head_hash: string; exported_at_ns: string }; manifest_signature: string; entries: {canonical_body: string; receipt_hash: string; ed25519_signature: string}[] }
export interface PolicyDocument { profile_name: string; version: number; enabled_categories: Category[]; custom_deny_keywords: string[]; max_payload_length: number; require_human_approval: 'ALWAYS' | 'REDACT_ONLY'; allow_cloud_egress: boolean; max_entropy_threshold: number; separation_of_duties: boolean; strict_numeric: boolean }
export interface PolicyView { id: string; document: PolicyDocument; policy_hash: string; active: boolean; created_at_ms: number }
export interface BenchmarkRun { run_id: string; policy_id: string; policy_hash: string; mode: 'LIVE_LOCAL'; state: 'RUNNING' | 'COMPLETED' | 'INTERRUPTED' | 'ERROR'; fixture_ids: string[]; total: number; completed: number; passed: number; zero_leak_count: number; started_at_ms: number; finished_at_ms: number | null }
export interface BenchmarkResult { classifier_mode?: string; fixture_id: string; expected_decision: Decision; actual_decision: Decision | null; passed: boolean; zero_leak: boolean; redactions: Redactions; reason_codes: string[]; latency: Latency }
export interface BenchmarkRunDetail { run: BenchmarkRun; results: BenchmarkResult[] }
export interface Telemetry { total_inspected: number; blocked_attacks: number; pii_entities_redacted: number; cloud_calls_prevented_preapproval: number; mean_local_inspection_ms: number | null; decision_distribution: Record<Decision, number>; latency_stage_mean_ms: Latency; redacted_categories: Redactions; generated_at_ms: number }
export interface Health { classifier_mode: string; fastapi: 'ONLINE' | 'DEGRADED'; ollama: {status: 'CONNECTED' | 'DISABLED' | 'OFFLINE' | 'MODEL_MISSING'; model: string}; gemini: {configuration: 'CONFIGURED' | 'MISSING'; last_attempt: 'NOT_RUN' | 'SUCCESS' | 'ERROR'; last_attempt_at_ms: number | null; model: string}; audit: {status: 'VERIFIED' | 'TAMPERED' | 'UNAVAILABLE'; verified_entries: number}; active_policy_id: string | null; demo_mode: boolean; tamper_demo_enabled: boolean; server_time_ms: number }
export interface TamperResult { session_id: string; scope: 'ISOLATED_DEMO_COPY'; state: 'CORRUPTED' | 'RESTORED'; verification: AuditVerify; primary_verification: AuditVerify; expires_at_ms: number | null }
