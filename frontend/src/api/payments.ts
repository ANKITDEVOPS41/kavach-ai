import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useAuth } from '../store/AuthContext';
import { api } from './client';

type Currency = 'INR' | 'USD';
type Rail = 'UPI' | 'FIDO_AP2' | 'OPENAI_ACP' | 'X402_M2M';
interface Recipient {
  intent: 'push' | 'collect';
  currency: Currency;
  payee_id: string;
  cart_hash: string;
}
interface Intent extends Recipient {
  actor_id: string;
  actor_type: 'human_upi' | 'ai_agent' | 'm2m_node';
  protocol: Rail;
  ttl_seconds: number;
  max_amount: number;
}
export interface Execution extends Recipient { amount: number }
export interface Scenario {
  id: 'upi' | 'agent' | 'm2m' | 'clean';
  title: string;
  intent: Intent;
  execution: Execution;
}
export interface RiskGraph {
  nodes: { id: string; label: string; risk: 'low' | 'medium' | 'high'; kind: 'payer' | 'payee' | 'relay' | 'mule' }[];
  edges: { source: string; target: string; label: string }[];
}
export interface Transaction {
  tx_id: string; actor_id: string; protocol: Rail; payee_id: string; currency: Currency; amount: number;
  created_at_ms: number; expires_at_ms: number; release_after_ms: number;
  decision: 'ALLOW' | 'STEP_UP_HOLD' | 'HARD_BLOCK'; latency_ms: number;
  integrity_ms: number; reviewed_at_ms?: number; reviewer_id?: string | null;
  stages: { stage: 'A' | 'B' | 'C'; latency_ms: number; status: 'PASS' | 'BLOCK' | 'HOLD' }[];
  risk_score: number;
  factors: { intent_drift_score: number; mule_graph_score: number; payee_trust_score: number; velocity_anomaly_score: number };
  reason_codes: string[]; graph_path: RiskGraph;
  receipt: { ed25519_signature: string; seq: number; receipt_hash: string };
  mandate: Intent & { signature: string };
  execution: Execution;
}
export interface Metrics {
  total: number; protected_volume: Record<Currency, number>; blocked: number; held: number; allowed: number;
  p50_ms: number | null; p95_ms: number | null; by_rail: Record<Rail, number>; audit_valid: boolean;
}
export type Transactions = { items: Transaction[]; total: number };

export function usePayments<T>(path: string, refetchInterval: number | false = false, enabled = true) {
  const { token, user } = useAuth();
  return useQuery({
    queryKey: ['payments', user?.id, path],
    queryFn: ({ signal }) => api<T>(token, '/payments/' + path, { signal }),
    enabled: !!token && enabled, refetchInterval,
  });
}

export async function verifyScenario(token: string, scenario: Scenario) {
  const { mandate } = await api<{mandate: Transaction['mandate']}>(token, '/payments/mandates/issue', { body: scenario.intent });
  return api<Transaction>(token, '/payments/verify', { body: { mandate, execution: scenario.execution } });
}

export function useVerification() {
  const { token } = useAuth();
  const client = useQueryClient();
  return useMutation({
    mutationFn: (scenario: Scenario) => verifyScenario(token!, scenario),
    onSettled: () => { void client.invalidateQueries({ queryKey: ['payments'] }); },
    retry: false,
  });
}

export const rails: Record<Rail, string> = { UPI: 'UPI', FIDO_AP2: 'AP2', OPENAI_ACP: 'ACP', X402_M2M: 'x402' };
export const money = (amount: number, currency: Currency) => new Intl.NumberFormat(
  currency === 'INR' ? 'en-IN' : 'en-US',
  { style: 'currency', currency, minimumFractionDigits: Number.isInteger(amount) ? 0 : 2 },
).format(amount);

export function saveProof(tx: Transaction) {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([JSON.stringify(tx, null, 2)], { type: 'application/json' }));
  link.download = 'kavach-' + tx.tx_id + '.json';
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}
