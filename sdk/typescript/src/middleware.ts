import { createHash } from 'node:crypto'
import type { KavachClient } from './client.js'
import type { Currency, Execution, Mandate, PaymentResult, Verification } from './types.js'
import { KavachValidationError } from './errors.js'

type Headers = Record<string,string>
export interface GuardRequest {
  body?:unknown
  headers: Record<string,string|string[]|undefined>
  kavach?:PaymentResult
}
export interface GuardResponse {
  setHeader(name:string,value:string):unknown
  status(code:number):{json(body:unknown):unknown}
}
export interface GuardResult {
  status:number
  headers:Headers
  body:Record<string,unknown>
  transaction?:PaymentResult
}
export interface CheckoutOptions<R extends GuardRequest = GuardRequest> {
  operation?:'checkout'|'refund'|'payout'
  /** Resolve only from authenticated server-side order state. */
  mandateProvider:(request:R)=>Mandate|Promise<Mandate>
  verifyReceipt?:boolean
}
export interface X402Options {
  amount:number
  currency:Currency
  payee:string
  scheme?:string
  ttlSeconds?:number
  cartHash?:string
  verifyReceipt?:boolean
}

const reserved=new Set(['bypass','mandate','mandateoverride','mandateprovider','apikey','policy','mode',
  'enforcementmode','authorization','failclosed','failopen','verifyreceipt','enforcedecision','tenantid',
  'credentials','decision','effectiveaction','kavach','override','skipverification','proto','constructor','prototype'])
function rejectControls(input:unknown,depth=0) {
  if (!input || typeof input!=='object') return
  if (depth>20) throw new KavachValidationError('Invalid nesting')
  const seen=new Set<string>()
  for (const [key,value] of Object.entries(input)) {
    const name=key.replace(/[\s_-]/g,'').toLowerCase()
    if (reserved.has(name) || seen.has(name)) throw new KavachValidationError('Reserved control parameter rejected')
    seen.add(name)
    rejectControls(value,depth+1)
  }
}

function object(v:unknown):v is Record<string,unknown> {
  return !!v && typeof v==='object' && !Array.isArray(v)
}
function validAmount(n:unknown):n is number {
  return typeof n==='number' && n>0 && n<=100000000 && /^\d+(\.\d{1,2})?$/.test(String(n))
}
function refuse(status:number,error:string):GuardResult {return {status,headers:{},body:{error}}}
function failure(error:unknown) {
  return error instanceof KavachValidationError ? refuse(422,'Invalid payment input') : refuse(503,'Verification unavailable')
}
async function decide(client:KavachClient, payment:Verification, verify:boolean):Promise<GuardResult> {
  const tx=await client.verifyPayment(payment.mandate,payment.execution,{enforceDecision:false})
  // Middleware always requires an authoritative receipt, even with an opt-in fail-open client.
  if (!tx.receipt) return refuse(503,'Missing receipt')
  if (verify) await client.verifyReceiptOffline(tx)
  const action=tx.effective_action
  return {
    status:action==='ALLOW'?200:action==='STEP_UP_HOLD'?202:403,
    headers:{'X-Kavach-Decision':tx.decision,'X-Kavach-Effective-Action':action,
      'X-Kavach-Mode':tx.enforcement_mode,'X-Kavach-Receipt-Id':tx.receipt.receipt_hash},
    body:{decision:tx.decision,effective_action:action,reason_codes:tx.reason_codes,
      ...(action==='STEP_UP_HOLD'?{approval_id:tx.tx_id}:{})},
    transaction:tx,
  }
}

export async function evaluateCheckoutRequest<R extends GuardRequest>(
  client:KavachClient,request:R,options:CheckoutOptions<R>):Promise<GuardResult> {
  try {
    const body=request.body
    rejectControls(body)
    if (!object(body) || !validAmount(body.amount) || typeof body.payee_id!=='string' ||
        !body.payee_id || body.payee_id!==body.payee_id.trim() ||
        (body.currency!=='INR' && body.currency!=='USD') ||
        (body.intent!==undefined && body.intent!=='push' && body.intent!=='collect'))
      return refuse(422,'Invalid execution')
    const operation=options.operation ?? 'checkout'
    const direction=operation==='checkout'?'debit':'credit'
    if ((body.operation!==undefined && body.operation!==operation) ||
        (body.direction!==undefined && body.direction!==direction) ||
        (body.intent==='collect' && (operation!=='checkout'||String(body.method).toUpperCase()==='COD')))
      return refuse(422,'Payment direction conflict')
    const mandate=await options.mandateProvider(request)
    if (!mandate?.signature || (body.cart_hash!==undefined && typeof body.cart_hash!=='string'))
      return refuse(422,'Invalid order binding')
    const execution:Execution={amount:body.amount,payee_id:body.payee_id,currency:body.currency,
      intent:body.intent ?? 'push',cart_hash:body.cart_hash ?? mandate.cart_hash}
    return await decide(client,{mandate,execution},options.verifyReceipt ?? true)
  } catch(error) {return failure(error)}
}

function dispatch(result:GuardResult,req:GuardRequest,res:GuardResponse,next:()=>unknown) {
  for (const [key,value] of Object.entries(result.headers)) res.setHeader(key,value)
  if (result.status===200 && result.transaction) {
    req.kavach=result.transaction
    next()
  } else res.status(result.status).json(result.body)
}

export function createCheckoutGuard<R extends GuardRequest>(client:KavachClient,options:CheckoutOptions<R>) {
  return async (req:R,res:GuardResponse,next:()=>unknown)=>{
    dispatch(await evaluateCheckoutRequest(client,req,options),req,res,next)
  }
}

function encode(value:unknown) { return Buffer.from(JSON.stringify(value)).toString('base64') }

// KAVACH authorization profile: base64 JSON {mandate,execution}. This is not a settlement adapter.
export function createX402Guard(client:KavachClient,options:X402Options) {
  const {amount,currency,payee,scheme='exact',ttlSeconds=300,cartHash,verifyReceipt=true}=options
  if (!validAmount(amount) || !payee || !['INR','USD'].includes(currency) || !Number.isSafeInteger(ttlSeconds) || ttlSeconds<1)
    throw new KavachValidationError('Invalid x402 challenge')
  const challenge={amount,currency,payee,scheme,ttl_seconds:ttlSeconds}
  const required:GuardResult={status:402,headers:{'PAYMENT-REQUIRED':encode(challenge)},body:challenge}
  return async (req:GuardRequest,res:GuardResponse,next:()=>unknown)=>{
    const fields=Object.entries(req.headers).filter(([name])=>name.toLowerCase()==='payment-signature')
    const raw=fields[0]?.[1]
    let payment:Verification
    try {
      if (fields.length!==1 || typeof raw!=='string' || raw.length>16384 ||
          Buffer.from(raw,'base64').toString('base64')!==raw) throw Error()
      payment=JSON.parse(Buffer.from(raw,'base64').toString('utf8'))
      const {mandate:m,execution:x}=payment
      if (!m?.signature || m.protocol!=='X402_M2M' || m.actor_type!=='m2m_node' ||
          x?.amount!==amount || x.currency!==currency || x.payee_id!==payee ||
          m.currency!==currency || m.payee_id!==payee || amount>m.max_amount ||
          x.cart_hash!==m.cart_hash || (cartHash!==undefined && m.cart_hash!==cartHash) ||
          m.intent!=='push' || (x.intent ?? 'push')!=='push' ||
          Date.now()>=m.issued_at_ms+1000*Math.min(ttlSeconds,m.ttl_seconds)) throw Error()
    } catch { return dispatch(required,req,res,next) }
    let result:GuardResult
    try {
      result=await decide(client,payment,verifyReceipt)
      const tx=result.transaction
      if (tx && tx.decision==='ALLOW' && result.status===200) {
        result.headers['PAYMENT-RESPONSE']=encode({receipt_id:tx.receipt.receipt_hash,kid:tx.receipt.kid,
          decision:tx.decision,signature_digest:createHash('sha256').update(Buffer.from(tx.receipt.ed25519_signature,'base64url')).digest('hex')})
      } else if (tx) result.status=403
    } catch(error) {result=error instanceof KavachValidationError?required:failure(error)}
    dispatch(result,req,res,next)
  }
}
