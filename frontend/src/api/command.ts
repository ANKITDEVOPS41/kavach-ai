import type { Scenario, Transaction } from './payments'

export const modes = ['ENFORCE','SHADOW','FAIL_OPEN_ON_TIMEOUT'] as const
export type Mode = typeof modes[number]
export const thresholds = [
  ['max_single_tx_amount_inr','Single payment limit (INR)',.01,100000000,.01],
  ['new_payee_step_up_threshold_inr','New payee step-up (INR)',.01,100000000,.01],
  ['m2m_rolling_60s_cap_usd','Machine limit (USD / 60s)',.01,100000000,.01],
  ['step_up_risk_threshold','Step-up risk score',0,100,1],
  ['hard_block_risk_threshold','Block risk score',1,100,1],
  ['block_mule_graph_hops_lte','Block within hops',0,20,1],
] as const
export type Policy = {enforcement_mode:Mode} & Record<typeof thresholds[number][0],number>
type Decision = Transaction['decision']
interface Delta {
  unchanged:number; newly_blocked:number; newly_held:number; newly_allowed:number
  transition_matrix:Record<string,number>
}
export interface Simulation {
  tenant_id:string; total_evaluated:number
  baseline_policy_snapshot:Policy; candidate_policy_snapshot:Policy
  decision_deltas:Delta; effective_action_changed:number; effective_action_deltas:Delta
  impact_metrics:{estimated_volume_newly_protected:{INR:number;USD:number}}
  results:{
    tx_id:string;rail:string;amount:number;currency:'INR'|'USD'; changed:boolean;effective_action_changed:boolean
    baseline_decision:Decision;candidate_decision:Decision
    baseline_effective_action:Decision;candidate_effective_action:Decision
    baseline_risk_score:number;candidate_risk_score:number
    added_reason_codes:string[];removed_reason_codes:string[]
  }[]
}

export function samePolicy(a:Policy,b:Policy) {
  return a.enforcement_mode===b.enforcement_mode && thresholds.every(([key])=>a[key]===b[key])
}

// Standalone fixtures also work for policy-only credentials without payments:verify.
function sample(id:string,protocol:Scenario['intent']['protocol'],amount:number,payee:string,
                recipient=payee, direction:'push'|'collect'='push') {
  const currency = protocol==='UPI'?'INR':'USD'
  const shared = {currency,cart_hash:'a'.repeat(64)}
  const actor_type = protocol==='UPI'?'human_upi':protocol==='FIDO_AP2'?'ai_agent':'m2m_node'
  const intent = {...shared,protocol,actor_id:'sample:'+id,actor_type,payee_id:payee,max_amount:amount,intent:'push'}
  const execution = {...shared,amount,payee_id:recipient,intent:direction}
  return {tx_id:id,rail:protocol,amount,currency,payload:{intent,execution}}
}

export const stressBatch = [
  sample('upi-mule','UPI',24500,'rewards-desk@demo','rewards-desk@demo','collect'),
  sample('agent-swap','FIDO_AP2',1850,'merchant:aws-cloud-in','merchant:rogue-offshore-99'),
  sample('compute-burst','X402_M2M',3200,'merchant:gpu-compute'),
  sample('metro','UPI',350,'metro@demo'),
  sample('at-threshold','UPI',10000,'new@merchant'),
  sample('above-threshold','UPI',10000.01,'new@merchant'),
  sample('near-machine-cap','X402_M2M',2499,'merchant:gpu-compute'),
]

export async function verifyLocalHook(body:string, header:string, secret:string) {
  const [stamp,...tags]=header.split(',').map(x=>x.trim())
  if (!secret || !/^t=\d{1,12}$/.test(stamp) || !tags.length || tags.some(t=>!/^v1=[0-9a-f]{64}$/.test(t)))
    throw Error('Provide the secret and an intact t=…,v1=… header.')
  const timestamp=stamp.slice(2)
  if (Math.abs(Math.floor(Date.now()/1000)-Number(timestamp))>300) throw Error('Timestamp outside the five-minute window.')
  if (!crypto.subtle) throw Error('Web Crypto needs HTTPS or localhost.')
  const encoder=new TextEncoder()
  const key=await crypto.subtle.importKey('raw',encoder.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['verify'])
  const message=encoder.encode(timestamp+'.'+body)
  const matches=await Promise.all(tags.map(tag=>{
    const bytes=Uint8Array.from(tag.slice(3).match(/../g)!,hex=>parseInt(hex,16))
    return crypto.subtle.verify('HMAC',key,bytes,message)
  }))
  return matches.some(Boolean)
}
