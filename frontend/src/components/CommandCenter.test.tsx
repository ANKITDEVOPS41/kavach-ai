import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { CommandCenter } from './CommandCenter'

afterEach(()=>{ cleanup(); vi.unstubAllGlobals() })
const active={enforcement_mode:'ENFORCE',max_single_tx_amount_inr:50000,new_payee_step_up_threshold_inr:10000,
  m2m_rolling_60s_cap_usd:2500,step_up_risk_threshold:40,hard_block_risk_threshold:100,block_mule_graph_hops_lte:1}

function setup(demo=false) {
  const writes:object[]=[]
  const simulations:Record<string,unknown>[]=[]
  let saved=active
  vi.stubGlobal('fetch',vi.fn(async(url:string,options:RequestInit)=>{
    const body=JSON.parse(String(options.body ?? '{}'))
    if (url.endsWith('/payments/transactions/Metro%20pass/replay'))
      return Response.json({would_decide:'ALLOW',reason_codes:['within_mandate'],original_receipt_hash:'1234567890abcd'})
    if(url.endsWith('/payments/policy')){
      if(options.method==='GET') return Response.json(saved)
      writes.push(body)
      saved={...saved,...body}
      return Response.json({mode:saved.enforcement_mode,policy:saved,receipt:{receipt_hash:'abc'}})
    }
    simulations.push(body)
    const deltas={unchanged:0,newly_blocked:1,newly_held:0,newly_allowed:0,transition_matrix:{'ALLOW->HARD_BLOCK':1}}
    return Response.json({tenant_id:demo?'sandbox':'alpha',baseline_policy_snapshot:active,candidate_policy_snapshot:body.candidate_policy,
      total_evaluated:1,decision_deltas:deltas,effective_action_changed:1,effective_action_deltas:deltas,
      impact_metrics:{estimated_volume_newly_protected:{INR:350,USD:0}},results:[
        {tx_id:'Metro pass',rail:'UPI',amount:350,currency:'INR',baseline_decision:'ALLOW',candidate_decision:'HARD_BLOCK',
         baseline_effective_action:'ALLOW',candidate_effective_action:'HARD_BLOCK',effective_action_changed:true,changed:true,
         baseline_risk_score:0,candidate_risk_score:40,added_reason_codes:['single_payment_limit'],removed_reason_codes:[]}]})
  }))
  render(<CommandCenter token="fixture" tenant={demo?'sandbox':'alpha'} writable={!demo}/>)
  return {writes,simulations}
}

it('hydrates enforcement and confirms live SHADOW changes',async()=>{
  const {writes}=setup()
  const select=await screen.findByLabelText('Live enforcement mode')
  fireEvent.change(select,{target:{value:'SHADOW'}})
  expect(writes).toHaveLength(0)
  fireEvent.click(screen.getByRole('button',{name:'Confirm live change'}))
  expect(await screen.findByText(/SHADOW active/)).toBeTruthy()
  expect(writes).toEqual([{enforcement_mode:'SHADOW'}])
})

it('previews stress data and applies only the reviewed snapshot',async()=>{
  const {writes,simulations}=setup()
  fireEvent.change(await screen.findByLabelText('Single payment limit (INR)'),{target:{value:'300'}})
  fireEvent.click(screen.getByRole('button',{name:'Built-In Stress Batch'}))
  fireEvent.click(screen.getByRole('button',{name:'Run simulation'}))
  expect(await screen.findByText(/single_payment_limit/)).toBeTruthy()
  expect(screen.getByText(/DRY RUN/)).toBeTruthy()
  expect(simulations[0].transactions).toHaveLength(7)
  fireEvent.click(screen.getByRole('button',{name:'Apply Candidate Policy Live'}))
  expect(writes).toHaveLength(0)
  fireEvent.click(screen.getByRole('button',{name:'Confirm live change'}))
  await screen.findByText(/Policy saved/)
  expect(writes).toEqual([{...active,max_single_tx_amount_inr:300}])
})

it('replays a single stored transaction without a policy write',async()=>{
  const {writes}=setup()
  fireEvent.click(await screen.findByRole('button',{name:'Run simulation'}))
  fireEvent.click(await screen.findByRole('button',{name:'Replay Metro pass'}))
  expect(await screen.findByText(/within_mandate/)).toBeTruthy()
  expect(writes).toHaveLength(0)
})

it('keeps the demo read-only and discards stale simulation output',async()=>{
  const {writes,simulations}=setup(true)
  expect((await screen.findByLabelText('Live enforcement mode') as HTMLSelectElement).disabled).toBe(true)
  fireEvent.click(screen.getByRole('button',{name:'Run simulation'}))
  await screen.findByText(/single_payment_limit/)
  expect(simulations[0].use_stored_history).toBe(true)
  expect((screen.getByRole('button',{name:'Apply Candidate Policy Live'}) as HTMLButtonElement).disabled).toBe(true)
  fireEvent.change(screen.getByLabelText('Single payment limit (INR)'),{target:{value:'310'}})
  expect(screen.queryByText(/single_payment_limit/)).toBeNull()
  expect(writes).toHaveLength(0)
})
