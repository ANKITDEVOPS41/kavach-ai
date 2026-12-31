export type Decision = 'ALLOW' | 'HARD_BLOCK' | 'STEP_UP_HOLD'
export type Mode = 'ENFORCE' | 'SHADOW' | 'FAIL_OPEN_ON_TIMEOUT'
export type Rail = 'UPI' | 'FIDO_AP2' | 'OPENAI_ACP' | 'X402_M2M'
export type Currency = 'INR' | 'USD'
export interface Recipient {
  currency: Currency
  payee_id: string
  cart_hash: string
  intent?: 'push' | 'collect'
}
export interface Intent extends Recipient {
  actor_id: string
  actor_type: 'human_upi' | 'ai_agent' | 'm2m_node'
  protocol: Rail
  max_amount: number
  ttl_seconds?: number
}
export interface Mandate extends Required<Intent> {
  mandate_id: string
  issuer_id: string
  issued_by?: string
  ledger_id: string
  kid: string
  issued_at_ms: number
  nonce: string
  payee_hash: string
  signature: string
}
export interface Execution extends Recipient { amount: number }
export interface Verification { mandate: Mandate; execution: Execution }
export interface Receipt {
  kid: string
  seq: number
  event_type: string
  tenant_id?: string
  timestamp_ns: string
  key_id: string
  decision: Decision | null
  receipt_hash: string
  previous_hash: string
  payload_hash: string | null
  ed25519_signature: string
  reason_codes: string[]
  actor_id: string | null
  actor_role: string
  classifier_mode?: string
  request_id: string | null
  policy_id: string | null
  policy_hash: string | null
  output_hash: string | null
  review_note_hash: string | null
  redactions: Record<string,number>
  cloud_called: boolean
  provider_response_received: boolean
  latency_breakdown_ms: Record<string,number|null>
  state: string | null
}
export interface IssuedMandate { mandate: Mandate; receipt: Receipt }
export interface Velocity { window_seconds: number; count: number; projected_minor: number; cap_minor: number }
export interface PaymentResult extends Verification, Execution {
  tx_id: string
  actor_id: string
  actor_type: Intent['actor_type']
  issuer_id: string
  protocol: Rail
  created_at_ms: number
  expires_at_ms: number
  release_after_ms: number
  consumed_nonce: string | null
  decision: Decision
  effective_action: Decision
  enforcement_mode: Mode
  shadow_decision?: Decision
  receipt: Receipt
  verified_by?: string
  reviewed_at_ms?: number
  reviewer_id?: string | null
  verification_receipt_hash?: string
  reason_codes: string[]
  risk_score: number
  velocity: Velocity
  factors: Partial<Record<'intent_drift_score'|'mule_graph_score'|'payee_trust_score'|'velocity_anomaly_score', number>>
  graph_path: {source: string; hops: number|null; nodes: {id:string;label:string;kind:string;risk:string}[];
    edges: {source:string;target:string;label:string}[]}
  latency_ms: number
  integrity_ms: number
  stages: {stage:'A'|'B'|'C'; latency_ms:number; status:'PASS'|'HOLD'|'BLOCK'|'TIMEOUT'}[]
}
export interface Jwks {
  keys: {kid:string; kty:'OKP'; crv:'Ed25519'; x:string; use?:'sig'; alg?:'EdDSA'}[]
}
export interface PaymentPolicy {
  enforcement_mode: Mode
  max_single_tx_amount_inr: number
  new_payee_step_up_threshold_inr: number
  m2m_rolling_60s_cap_usd: number
  step_up_risk_threshold: number
  hard_block_risk_threshold: number
  block_mule_graph_hops_lte: number
}
export type PolicyPatch = Partial<PaymentPolicy> & {mode?:Mode}
export interface PolicyUpdate { mode:Mode; policy:PaymentPolicy; receipt:Receipt }
export interface ReplayResult {
  tx_id:string; would_decide:Decision; reason_codes:string[]; velocity:Velocity; original_receipt_hash:string
}
export interface BatchItem {
  tx_id:string; rail:Rail; amount:number; currency:Currency
  expected_outcome?: 'ALLOW'|'BLOCK_OR_HOLD'|null
  payload: Verification | {intent:Intent; execution:Execution}
}
export type SimulationRequest = {baseline_policy?:PolicyPatch|null; candidate_policy:PolicyPatch} & (
  {use_stored_history:true; history_limit?:number; transactions?:never} |
  {use_stored_history?:false; transactions:BatchItem[]})
export interface Deltas {
  unchanged:number; newly_blocked:number; newly_allowed:number; newly_held:number
  transition_matrix:Record<string,number>
}
export interface SimulationRow {
  tx_id:string; rail:Rail; amount:number; currency:Currency
  baseline_decision:Decision; candidate_decision:Decision; changed:boolean
  baseline_effective_action:Decision; candidate_effective_action:Decision; effective_action_changed:boolean
  baseline_risk_score:number; candidate_risk_score:number
  added_reason_codes:string[]; removed_reason_codes:string[]
}
export interface SimulationResult {
  simulation_id:string; tenant_id:string; evaluated_at:string; total_evaluated:number
  baseline_policy_snapshot:PaymentPolicy; candidate_policy_snapshot:PaymentPolicy
  baseline_counts:Record<Decision,number>; candidate_counts:Record<Decision,number>
  decision_deltas:Deltas; effective_action_changed:number; effective_action_deltas:Deltas
  impact_metrics:{estimated_volume_newly_protected:Record<Currency,number>; has_ground_truth_labels:boolean;
    false_positive_delta:number|null; fraud_catch_delta:number|null}
  results:SimulationRow[]
}
export type ReceiptInput = Receipt | PaymentResult | IssuedMandate | PolicyUpdate
